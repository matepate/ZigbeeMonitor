import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from backend.analyzer import StatsStore
from backend.api import create_app
from backend.alerts import capture_snapshot, DEFAULT_CONFIG
from backend.capture import capture_lock
from backend.mqtt_alerts import read_mqtt_config, validate_mqtt, PahoTransport
from scripts.backup import backup_database

ROOT = Path(__file__).resolve().parents[1]


class ProductionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "capture.sqlite3"

    def test_api_ready_before_capture_and_websocket_origin(self):
        app = create_app(self.db, enable_alert_monitor=False, same_origin=True)
        with TestClient(app) as client:
            self.assertEqual(client.get("/healthz").status_code, 200)
            self.assertEqual(client.get("/readyz").status_code, 503)
            self.assertEqual(client.get("/api/status").json()["capture"], "not_started")
            self.assertEqual(client.get("/api/packets").json(), [])
            self.assertEqual(client.get("/api/history/sessions").status_code, 503)
            with self.assertRaises(WebSocketDisconnect):
                with client.websocket_connect("/ws/live", headers={"origin": "http://foreign.test"}):
                    pass
            with client.websocket_connect("/ws/live", headers={"origin": "http://testserver"}) as ws:
                self.assertEqual(ws.receive_json()["status"]["capture"], "not_started")
            ss = StatsStore(self.db, 11, self.root/"file.pcap", None, recover_abandoned=True)
            try:
                self.assertEqual(client.get("/readyz").status_code, 200)
                self.assertEqual(client.get("/api/status").json()["capture"], "running")
                ss.db.execute("UPDATE capture_sessions SET heartbeat_at=?", (time.time()-40,))
                ss.db.commit()
                self.assertEqual(client.get("/api/status").json()["capture"], "stale")
                self.assertEqual(capture_snapshot(self.db, DEFAULT_CONFIG, time.time())["status"], "capture_stale")
                ss.flush()
                self.assertEqual(client.get("/api/status").json()["capture"], "running")
            finally:
                ss.close()
            self.assertEqual(client.get("/api/status").json()["capture"], "stopped")
            self.assertNotIn("access-control-allow-origin", client.get("/api/status", headers={"origin":"http://foreign.test"}).headers)

    def test_capture_lock_and_abandoned_session(self):
        with capture_lock(self.db):
            with self.assertRaisesRegex(RuntimeError, "Another capture"):
                with capture_lock(self.db):
                    pass
            old = StatsStore(self.db, 11, self.root/"old.pcap", None, recover_abandoned=True)
            old.db.close()  # simulated crash, ended_at remains NULL
        with capture_lock(self.db):
            new = StatsStore(self.db, 11, self.root/"new.pcap", None, recover_abandoned=True)
            try:
                rows = new.db.execute("SELECT ended_at FROM capture_sessions ORDER BY id").fetchall()
                self.assertIsNotNone(rows[0][0])
                self.assertIsNone(rows[1][0])
            finally:
                new.close()

    def test_online_backup_contains_committed_wal_data(self):
        ss = StatsStore(self.db, 11, self.root/"file.pcap", None, recover_abandoned=True)
        try:
            target=self.root/"backup.sqlite3"
            manifest=backup_database(self.db,target)
            self.assertEqual(len(manifest["sha256"]),64)
            with closing(sqlite3.connect(target)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM capture_sessions").fetchone()[0],1)
                self.assertEqual(db.execute("PRAGMA quick_check").fetchone()[0],"ok")
            self.assertFalse(Path(str(target)+"-wal").exists())
        finally:
            ss.close()

    def test_password_file(self):
        path=self.root/"mqtt.json"
        path.write_text(json.dumps({"enabled":True,"username":"user","password_file":"password.txt"}))
        (self.root/"password.txt").write_text("private-password\n")
        cfg=read_mqtt_config(path)
        self.assertEqual(cfg["password_file"],str(self.root/"password.txt"))
        with self.assertRaises(ValueError):
            validate_mqtt({"username":"user","password_file":"x","password_env":"PW"})
        try:
            import paho.mqtt.client
        except ImportError:
            self.skipTest("Paho not installed")
        transport=PahoTransport(cfg,{"online":False})
        self.assertEqual(transport.client._password,b"private-password")
        transport.close()

    def make_capture(self, finite=False):
        sniffer=self.root/"whsniff"
        sniffer.write_text(f"#!{sys.executable}\nimport sys,time\nsys.stdout.buffer.write(b'raw-data');sys.stdout.buffer.flush()\n"+("" if finite else "time.sleep(60)\n"))
        sniffer.chmod(0o700)
        tshark=self.root/"tshark"
        ek={"layers":{"frame":{"frame_frame_number":"1","frame_frame_time_epoch":str(time.time()),"frame_frame_len":"8","frame_frame_protocols":"wpan"},"wpan":{"wpan_wpan_src16":"0x1234","wpan_wpan_dst_pan":"0x5678"}}}
        tshark.write_text(f"#!{sys.executable}\nimport sys,time,os\nos.read(0,8)\nprint({json.dumps(json.dumps(ek))},flush=True)\n"+("" if finite else "time.sleep(60)\n"))
        tshark.chmod(0o700)
        return [sys.executable,str(ROOT/"backend/capture.py"),"--no-sudo","--whsniff",str(sniffer),"--tshark",str(tshark),"--database",str(self.db),"--pcap-file",str(self.root/"test.pcap"),"--keys-file",str(self.root/"missing.json"),"--device-map",str(self.root/"missing.tsv"),"--stats-interval","0.1"]

    def test_capture_quiet_flush_and_graceful_stop(self):
        cmd=self.make_capture()
        with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                deadline=time.monotonic()+8
                count=0
                while time.monotonic()<deadline and proc.poll() is None:
                    if self.db.exists():
                        try:
                            with closing(sqlite3.connect(self.db,timeout=.1)) as db:
                                count=db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
                        except sqlite3.Error:
                            pass
                    if count: break
                    time.sleep(.1)
                self.assertEqual(count,1)
                proc.send_signal(signal.SIGTERM)
                out,err=proc.communicate(timeout=15)
                self.assertEqual(proc.returncode,0,err.decode())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        self.assertEqual((self.root/"test.pcap").read_bytes(),b"raw-data")
        with closing(sqlite3.connect(self.db)) as db:
            self.assertIsNotNone(db.execute("SELECT ended_at FROM capture_sessions").fetchone()[0])

    def test_unexpected_eof_and_no_overwrite(self):
        cmd=self.make_capture(finite=True)
        result=subprocess.run(cmd,capture_output=True,timeout=15)
        self.assertEqual(result.returncode,1,result.stderr.decode())
        result=subprocess.run(cmd,capture_output=True,timeout=15)
        self.assertEqual(result.returncode,2,result.stderr.decode())
        self.assertEqual((self.root/"test.pcap").read_bytes(),b"raw-data")

    def test_compose_defaults(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        base=yaml.safe_load((ROOT/"compose.yml").read_text())
        extra=yaml.safe_load((ROOT/"compose.capture.yml").read_text())
        api,web=base["services"]["api"],base["services"]["web"]
        self.assertNotIn("ports", api)
        self.assertIn("127.0.0.1",web["ports"][0])
        for service in (api,web,extra["services"]["capture"]):
            self.assertTrue(service["read_only"])
            self.assertEqual(service["cap_drop"],["ALL"])
            self.assertFalse(service.get("privileged",False))
            self.assertNotIn("docker.sock",str(service))
        self.assertEqual(extra["services"]["capture"]["network_mode"],"none")


if __name__=="__main__":
    unittest.main()
