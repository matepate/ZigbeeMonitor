"""Historical attribution, retention, paging, and backward compatibility."""
import json
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from fastapi.testclient import TestClient
from backend.activity_history import activity_history
from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import create_app

A="00124b0000000001"
B="00124b0000000002"
IEEE="00158d0000000011"
OTHER="00158d0000000022"
AKEY=A+":"+IEEE
BKEY=B+":"+IEEE
PK=0x1234
PK2=0x1235


class HistoryTests(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        self.path=self.root/"capture.sqlite3"
        self.map=self.root/"devices.tsv"
        self.now=time.time()
        self.store=None
        self.addCleanup(self.close)

    def close(self):
        if self.store is not None:
            self.store.close()
            self.store=None

    def start(self,address,begin,end=None,channel=11):
        self.close()
        rows=[]
        for epid,pan in ((A,PK),(B,PK2)):
            rows.extend([(epid,pan,0,"Coordinator "+epid[-1],OTHER),(epid,pan,address,"Sensor "+epid[-1],IEEE)])
        self.map.write_text("".join(f"{e}\t{p:04x}\t{n:04x}\t{name}\n" for e,p,n,name,_ in rows))
        Path(str(self.map)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":[
            {"extpanid":e,"pan_id":f"{p:04x}","nwk":f"{n:04x}","name":name,"ieee":ieee} for e,p,n,name,ieee in rows]}))
        self.resolver=DeviceResolver(self.map)
        self.store=StatsStore(self.path,channel,None,self.map,self.resolver,recover_abandoned=True)
        self.channel=channel
        self.sid=self.store.session_id
        self.store.db.execute("UPDATE capture_sessions SET started_at=?,heartbeat_at=?,ended_at=? WHERE id=?",
                              (begin,end or self.now,end,self.sid))
        self.store.db.commit()
        return self.sid

    def packet(self,ts,src,dst=0,pan=PK,**extra):
        fields={"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":pan,
                "wpan.src16":src,"wpan.dst16":dst,"wpan.fcs_ok":True,"zbee_nwk.src":src,"zbee_nwk.dst":dst,
                "frame.protocols":"wpan:zbee_nwk:zbee_aps","zbee_nwk.frame_type":0}
        fields.update(extra)
        p=normalize_packet({"layers":fields},self.channel,self.resolver)
        self.store.add(p,self.resolver.resolve_packet(p))
        self.store.db.commit()

    def history(self,scope="device",network=None,keys=(),search="",limit=100,offset=0,channel=11):
        self.store.db.row_factory=sqlite3.Row
        return activity_history(self.store.db,600,channel,scope,network,keys,search,limit,offset,self.now)

    def test_multi_session_rejoin_and_overlapping_nwk_across_networks(self):
        t=self.now
        sid1=self.start(0x1111,t-600)
        self.packet(t-550,0x1111)
        self.packet(t-540,0,0x1111)
        self.packet(t-530,0x1111,0x1111)  # two appearances, one involved frame
        self.packet(t-520,0x1111,pan=PK2)
        self.packet(t-510,0x1111,**{"wpan.fcs_ok":False})
        # A conflicting observed source and destination are excluded from
        # that endpoint rather than attributed to a different device.
        self.packet(t-500,0x1111,**{"zbee_nwk.src64":"00158d0000000099"})
        self.packet(t-490,0,0x1111,**{"zbee_nwk.dst64":"00158d0000000099"})
        self.packet(t-480,0x1111,0xFFFF)
        self.packet(t-470,0x1111,pan=0x9999)
        self.close()
        sid2=self.start(0x2222,t-300)
        self.packet(t-250,0x2222)
        # One explicit pre-migration packet: unchanged old frame has no
        # capture-time stable key even though a current map identifies it.
        self.packet(t-240,0x2222)
        self.store.db.execute("UPDATE packets SET src_activity_key=NULL,dst_activity_key=NULL WHERE timestamp=?",(t-240,))
        self.store.db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(t-450,sid1))
        self.store.db.execute("UPDATE capture_sessions SET heartbeat_at=? WHERE id=?",(t-60,sid2))
        self.store.db.commit()
        r=self.history(keys=(AKEY,BKEY))
        by={x["entity_key"]:x for x in r["entities"]}
        self.assertEqual(by[AKEY]["packets"],5)
        self.assertEqual(by[AKEY]["source"],4)
        self.assertEqual(by[AKEY]["destination"],2)
        self.assertEqual(by[AKEY]["session_count"],2)
        self.assertEqual(by[BKEY]["packets"],1)
        old=f"session:{sid2}:{A}:1234:2222"
        self.assertEqual(by[old]["packets"],1)
        self.assertEqual(by[old]["identity"],"session_address")
        self.assertNotIn(f"session:{sid1}:{A}:1234:ffff",by)
        self.assertEqual(r["series"][0]["packets"],5)
        self.assertEqual(r["series"][0]["source"],4)
        self.assertEqual(r["series"][0]["destination"],2)
        self.assertAlmostEqual(r["coverage_seconds"],390)
        self.assertTrue(any(x["packets"] is None for x in r["series"][0]["buckets"]))
        old_series=self.history(keys=(old,))["series"][0]
        self.assertTrue(all(b["packets"] is None for b in old_series["buckets"] if b["end"]<=t-300))
        self.assertEqual(r["unassigned_packets"],2)  # invalid FCS, foreign
        network=self.history("coordinator",keys=(A,B))
        self.assertEqual(network["series"][0]["packets"],8)
        self.assertEqual(network["series"][1]["packets"],1)
        self.assertTrue(all(x["epid"]==A for x in self.history(network=A)["entities"]))
        self.assertEqual(self.history(search="Sensor 2")["total_entities"],1)
        self.assertEqual(len(self.history(limit=1)["entities"]),1)
        self.assertGreater(self.history(limit=1)["total_entities"],1)
        self.assertNotEqual(self.history(limit=1)["entities"][0]["entity_key"],self.history(limit=1,offset=1)["entities"][0]["entity_key"])
        # API retains validated filters and issues one read-only response.
        with TestClient(create_app(self.path,enable_alert_monitor=False)) as client:
            response=client.get("/api/activity-history",params={"scope":"device","window_seconds":600,"keys":AKEY,"network_id":A})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()["series"][0]["packets"],5)
            self.assertEqual(client.get("/api/activity-history",params={"scope":"device","keys":"abcd"}).status_code,422)

    def test_retention_and_channel(self):
        t=self.now
        sid1=self.start(0x1111,t-500)
        self.packet(t-450,0x1111)
        self.packet(t-350,0x1111)
        self.close()
        sid2=self.start(0x1111,t-250,channel=15)
        self.packet(t-200,0x1111)
        self.store.db.execute("UPDATE capture_sessions SET ended_at=?,retained_from=? WHERE id=?",(t-300,t-400,sid1))
        self.store.db.execute("UPDATE capture_sessions SET heartbeat_at=? WHERE id=?",(t-100,sid2))
        self.store.db.commit()
        r=self.history(keys=(AKEY,))
        self.assertEqual(r["series"][0]["packets"],1)
        self.assertAlmostEqual(r["coverage_seconds"],100)
        self.assertEqual(r["channels"],[11,15])
        self.assertEqual(self.history(keys=(AKEY,),channel=None)["channel"],15)
        self.assertEqual(self.history(keys=(AKEY,),channel=15)["series"][0]["packets"],1)

    def test_unmapped_coverage_silent_inventory_and_retention(self):
        from backend.retention import prune_database
        t=self.now
        old=self.start(0x1111,t-600)
        self.packet(t-550,0x1111)
        self.close()
        new=self.start(0x2222,t-300)
        self.store.db.execute("UPDATE capture_sessions SET ended_at=? WHERE id=?",(t-400,old))
        self.store.db.execute("UPDATE capture_sessions SET heartbeat_at=? WHERE id=?",(t-30,new))
        self.store.db.execute("DELETE FROM activity_identity_inventory WHERE session_id=?",(old,))
        self.store.db.execute("UPDATE packets SET src_activity_key=NULL,dst_activity_key=NULL WHERE session_id=?",(old,))
        self.store.db.commit()
        r=self.history(keys=(AKEY,))
        row=next(a for a in r["entities"] if a["entity_key"]==AKEY)
        self.assertEqual(row["packets"],0)
        self.assertIsNone(row["last_seen"])
        self.assertEqual(row["name"],"Sensor 1")
        self.assertEqual(r["series"][0]["name"],"Sensor 1")
        # Old capture had frames but no frozen IEEE identity; a stable
        # chart cannot claim zero frames there. New mapped time can.
        self.assertTrue(all(b["packets"] is None for b in r["series"][0]["buckets"] if b["end"]<=t-300))
        self.assertTrue(any(b["packets"]==0 and b["coverage_seconds"]>0 for b in r["series"][0]["buckets"]))
        self.assertTrue(any(a["identity"]=="session_address" for a in r["entities"]))
        self.store.db.execute("INSERT INTO activity_identity_inventory VALUES(?,?,?)",(old,AKEY,"Sensor 1"))
        self.store.db.commit()
        prune_database(self.store.db,{"max_age_days":1,"max_rows":0,"max_size_mib":0},now=t+2*86400)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM activity_identity_inventory WHERE session_id=?",(old,)).fetchone()[0],0)
        self.assertGreater(self.store.db.execute("SELECT COUNT(*) FROM activity_identity_inventory WHERE session_id=?",(new,)).fetchone()[0],0)

    def test_old_schema_and_session_local_short_addresses(self):
        # A pre-upgrade capture lacks the two new columns entirely.
        db=sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory=sqlite3.Row
        db.executescript("""CREATE TABLE capture_sessions(id INTEGER PRIMARY KEY,started_at REAL,ended_at REAL,channel INTEGER);
          CREATE TABLE packets(session_id INTEGER,timestamp REAL,channel INTEGER,epid TEXT,coordinator_name TEXT,
          src_device_key TEXT,src_status TEXT,src_name TEXT,dst_device_key TEXT,dst_status TEXT,dst_name TEXT);
          INSERT INTO capture_sessions VALUES(1,0,100,11),(2,200,300,11);""")
        db.executemany("INSERT INTO packets VALUES(?,?,?,?,?,?,?,?,?,?,?)",[
            (sid,t,11,A,"Coordinator",A+":1234:1111","known","Sensor",None,None,None) for sid,t in ((1,60),(2,250))])
        r=activity_history(db,300,11,"device",None,(),"",100,0,300)
        self.assertEqual({e["entity_key"] for e in r["entities"]},{f"session:{sid}:{A}:1234:1111" for sid in (1,2)})
        self.assertEqual(r["total_packets"],2)
        self.assertEqual(activity_history(db,300,11,"coordinator",None,(),"",100,0,300)["entities"][0]["packets"],2)


if __name__=="__main__":
    unittest.main()
