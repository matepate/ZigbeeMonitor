import copy
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing

from backend.retention import DEFAULT, MIB, PcapRecorder, prune_pcaps, prune_database, validate_policy, check_free, page_usage
from backend.analyzer import StatsStore, DeviceResolver, normalize_packet
from backend.api import DashboardRepository
from backend.alerts import capture_snapshot, DEFAULT_CONFIG
from tests import test_production

ROOT=Path(__file__).resolve().parents[1]


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/"capture.sqlite3"
        self.cfg=copy.deepcopy(DEFAULT)

    def test_validate(self):
        self.assertFalse(validate_policy({})["enabled"])
        for raw in ({"enabled":1},{"pcap":{"rotate_mib":-1}},{"database":{"max_rows":True}},
                    {"enabled":True,"pcap":{"max_total_mib":1,"rotate_mib":2}},{"foo":1}):
            with self.assertRaises(ValueError):
                validate_policy(raw)

    def test_pcap_records_rotation_and_quota(self):
        for endian in ("<",">"):
            with self.subTest(endian=endian):
                directory=self.root/("le" if endian=="<" else "be")
                directory.mkdir()
                pcap=directory/"zigbee_20261229_120000_000001_ch11.pcap"
                policy={"enabled":True,"max_age_days":0,"max_total_mib":2,"rotate_mib":1,"rotate_minutes":0}
                header=struct.pack(endian+"IHHIIII",0xa1b2c3d4,2,4,0,0,900000,195)
                payload=b"x"*400000
                records=[struct.pack(endian+"IIII",i,0,len(payload),len(payload))+payload for i in range(7)]
                stream=header+b"".join(records)
                writer=PcapRecorder(pcap,policy,lambda msg:None,rotate=True)
                for pos in range(0,len(stream),32123):
                    writer.write(stream[pos:pos+32123])
                writer.close()
                files=sorted(directory.glob("*.pcap"))
                self.assertGreater(len(files),1)
                self.assertLessEqual(sum(f.stat().st_size for f in files),2*MIB)
                actual=[]
                for f in files:
                    data=f.read_bytes()
                    self.assertEqual(data[:24],header)
                    self.assertLessEqual(len(data),MIB)
                    pos=24
                    while pos<len(data):
                        length=struct.unpack_from(endian+"I",data,pos+8)[0]
                        actual.append(data[pos:pos+16+length])
                        pos+=16+length
                    self.assertEqual(pos,len(data))
                self.assertEqual(actual,records[-len(actual):])

    def test_age_prune_protect_active_unmanaged_symlink(self):
        files=[self.root/f"zigbee_20261229_12000{i}_ch11.pcap" for i in range(3)]
        manual=self.root/"keep.pcap"
        for p in [*files,manual]:
            p.write_bytes(b"pcap")
            os.utime(p,(1,1))
        symlink=self.root/"zigbee_20261229_120006_ch11.pcap"
        symlink.symlink_to(manual)
        n,_=prune_pcaps(self.root,{"max_age_days":1,"max_total_mib":0},active=files[2],now=200000)
        self.assertEqual(n,2)
        self.assertTrue(files[2].is_file())
        self.assertTrue(manual.is_file() and symlink.is_symlink())

    def add(self,store,ts):
        p=normalize_packet({"layers":{"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,
             "wpan.dst_pan":0x1234,"wpan.src16":1,"wpan.dst16":0,"wpan.fcs_ok":True}},11)
        store.add(p, DeviceResolver(None).resolve_packet(p))
        store.flush()

    def test_age_and_count_pruning_preserves_latest_session_and_id(self):
        now=time.time()
        a=StatsStore(self.path,11,None,None)
        self.add(a,now-200000)
        a.close()
        b=StatsStore(self.path,11,None,None,recover_abandoned=True)
        try:
            self.add(b,now-100000)
            self.add(b,now-2)
            self.add(b,now-1)
            alert=self.root/"capture_alerts.sqlite3"
            alert.write_bytes(b"do not touch")
            n,s=prune_database(b.db,{"max_age_days":1,"max_rows":1,"max_size_mib":0},now=now)
            self.assertEqual((n,s),(3,1))
            self.assertEqual(b.db.execute("SELECT id FROM packets").fetchall(),[(4,)])
            self.assertEqual(alert.read_bytes(),b"do not touch")
            repo=DashboardRepository(self.path)
            session=repo.latest_session()
            self.assertEqual(session["id"],b.session_id)
            self.assertIsNone(session["pcap_path"])
            self.assertGreater(session["retained_from"],now-100000)
            self.assertGreaterEqual(repo.network_health(0)["window_start"],min(time.time(),session["retained_from"]))
            # Delete every remaining packet. IDs must not restart at one.
            prune_database(b.db,{"max_age_days":1,"max_rows":0,"max_size_mib":0},now=now+100000)
            self.assertEqual(b.db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],0)
            self.add(b,now)
            self.assertGreater(b.db.execute("SELECT id FROM packets").fetchone()[0],4)
        finally:
            b.close()

    def test_size_budget_and_vacuum(self):
        store=StatsStore(self.path,11,None,None)
        try:
            self.assertEqual(store.db.execute("PRAGMA auto_vacuum").fetchone()[0],2)
            self.add(store,time.time())
            # Large capture metadata simulates decoded historical packet data.
            for i in range(25):
                self.add(store,time.time()+i)
                store.db.execute("UPDATE packets SET topology_metadata=? WHERE id=(SELECT MAX(id) FROM packets)",("x"*100000,))
            store.flush()
            old=page_usage(store.db)[0]
            self.assertGreater(old,MIB)
            prune_database(store.db,{"max_age_days":0,"max_rows":0,"max_size_mib":1},batch_size=5)
            self.assertLessEqual(page_usage(store.db)[0],MIB)
            self.assertLess(page_usage(store.db)[1],old)
        finally:
            store.close()

    def test_legacy_db_compaction_preserves_packets(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE legacy_marker (value INTEGER)")
            db.commit()
            self.assertEqual(db.execute("PRAGMA auto_vacuum").fetchone()[0],0)
        store=StatsStore(self.path,11,None,None)
        self.add(store,time.time())
        store.close()
        cfg=self.root/"retention.json"
        cfg.write_text(json.dumps({"enabled":False}))
        result=subprocess.run([sys.executable,str(ROOT/"scripts/maintain_storage.py"),"--database",str(self.path),
            "--output-dir",str(self.root/"captures"),"--retention-config",str(cfg),"--compact"],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA auto_vacuum").fetchone()[0],2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],1)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")

    def test_alert_window_crossing_retention_boundary_is_not_healthy(self):
        now=time.time()
        store=StatsStore(self.path,11,None,None)
        try:
            store.db.execute("UPDATE capture_sessions SET started_at=?,retained_from=?,heartbeat_at=? WHERE id=?",
                (now-3600,now-1,now,store.session_id))
            store.db.commit()
            outcome=capture_snapshot(self.path,DEFAULT_CONFIG,now)
            self.assertEqual(outcome["status"],"capture_retention_gap")
        finally:
            store.close()

    def test_no_pcap_cli_and_config(self):
        for cli in (True,False):
            with self.subTest(cli=cli):
                fixture=test_production.ProductionTests()
                fixture.setUp()
                try:
                    cmd=fixture.make_capture(finite=True)
                    idx=cmd.index("--pcap-file")
                    del cmd[idx:idx+2]
                    out=fixture.root/"captures"
                    cmd+=["--output-dir",str(out)]
                    if cli:
                        cmd+=["--no-pcap"]
                    else:
                        cfg=fixture.root/"retention.json"
                        cfg.write_text(json.dumps({"enabled":False,"pcap":{"enabled":False}}))
                        cmd+=["--retention-config",str(cfg)]
                    result=subprocess.run(cmd,capture_output=True,timeout=15)
                    self.assertEqual(result.returncode,1,result.stderr.decode())
                    self.assertFalse(out.exists())
                    with closing(sqlite3.connect(fixture.db)) as db:
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],1)
                        self.assertIsNone(db.execute("SELECT pcap_path FROM capture_sessions").fetchone()[0])
                        self.assertFalse(json.loads(db.execute("SELECT retention_settings FROM capture_sessions").fetchone()[0])["pcap"]["enabled"])
                finally:
                    fixture.doCleanups()

    def test_guard_stops_when_reserve_unachievable(self):
        with self.assertRaisesRegex(RuntimeError,"Disk reserve"):
            check_free([self.root],2_147_483_647)

    def test_exporter_unconditional_coordinator_label_and_instance(self):
        db=self.root/"shepherd.db"
        db.write_text(json.dumps({"ieeeAddr":"0x00124b0000000000","nwkAddr":0,
                                 "type":"Router","friendlyName":"Wrong label","modelId":"Wrong model"})+"\n")
        backup=self.root/"nvbackup.json"
        backup.write_text(json.dumps({"pan_id":"1234","extended_pan_id":"00124b0000000001"}))
        output=self.root/"devices.tsv"
        cmd=[sys.executable,str(ROOT/"exporter/export_zigbee_epid.py"),"--network","Home",str(db),str(backup),"--instance","Home","zigbee.5","--output",str(output)]
        subprocess.run(cmd,check=True,capture_output=True)
        self.assertEqual(output.read_text(),"00124b0000000001\t1234\t0000\tCoordinator [zigbee.5]\n")
        self.assertTrue(Path(str(output)+".types.tsv").read_text().endswith("\tcoordinator\n"))


if __name__=="__main__":
    unittest.main()
