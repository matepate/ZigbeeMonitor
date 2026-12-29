import copy
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from fastapi.testclient import TestClient
from backend.analyzer import DeviceResolver,StatsStore,normalize_packet
from backend.device_monitor import extract_battery,read_activity,validate_device_rules
from backend.alerts import AlertMonitor,AlertStore,validate_config
from backend.retention import DEFAULT,prune_database
from backend.api import create_app

ROOT=Path(__file__).resolve().parents[1]
A="00124b0000000001:1a62:1111"
B="00124b0000000002:1a63:1111"
C="00124b0000000001:1a62:2222"
POWER="zbee_zcl_general.power_config.attr."


class DeviceMonitorTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=Path(td.name)
        self.map=self.root/"devices.tsv"
        self.path=self.root/"capture.sqlite3"
        self.now=time.time()+1
        self.map.write_text("00124b0000000001\t1a62\t0000\tCoordinator [zigbee.0]\n"
                            "00124b0000000001\t1a62\t1111\tSensor A\n"
                            "00124b0000000001\t1a62\t2222\tNever seen\n"
                            "00124b0000000002\t1a63\t1111\tSensor B\n")
        Path(str(self.map)+".types.tsv").write_text("00124b0000000001\t1a62\t1111\tend_device\n"
                                                        "00124b0000000001\t1a62\t2222\tend_device\n")
        Path(str(self.map)+".power.tsv").write_text("00124b0000000001\t1a62\t1111\tbattery\n"
                                                        "00124b0000000001\t1a62\t2222\tbattery\n")
        self.resolver=DeviceResolver(self.map)
        self.store=StatsStore(self.path,11,None,self.map,self.resolver,recover_abandoned=True,
                              retention_settings=DEFAULT)
        self.addCleanup(lambda:self.store.close() if self.store else None)
        self.heartbeat(self.now)
        self.store.db.execute("UPDATE capture_sessions SET started_at=?,activity_observed_since=?",(self.now-3600,self.now-3600))
        self.store.db.commit()
    def heartbeat(self,now):
        self.store.db.execute("UPDATE capture_sessions SET heartbeat_at=?",(now-.1,))
        self.store.db.commit()
    def packet(self,ts,pan=0x1a62,src=0x1111,dst=0,raw=None,voltage=None,**extra):
        f={"frame.time_epoch":ts,"frame.len":40,"frame.cap_len":40,"wpan.dst_pan":pan,"wpan.src16":src,
           "wpan.dst16":dst,"wpan.fcs_ok":True,"zbee_nwk.src":src,"zbee_nwk.dst":dst,
           "zbee_aps.cluster":1,"zbee_zcl.cmd.id":10,"zbee_zcl.type":0,"zbee_zcl.dir":True}
        if raw is not None:f[POWER+"batt_percentage"]=raw
        if voltage is not None:f[POWER+"batt_voltage"]=voltage
        f.update(extra)
        normalized=normalize_packet({"layers":f},11)
        self.store.add(normalized,self.resolver.resolve_packet(normalized))
        self.store.db.commit()
        return normalized
    def view(self,now=None,**kw):
        cfg=validate_device_rules({"inactivity_hours":.01,**kw})
        return read_activity(self.path,cfg,self.now if now is None else now)
    def row(self,key,**kw):
        return next(r for r in self.view(**kw)["devices"] if r["device_key"]==key)

    def test_exact_ek_fields_and_invalid_values(self):
        f={"zbee_aps":{"zbee_aps_zbee_aps_cluster":"0x0001"},
           "zbee_zcl":{"zbee_zcl_zbee_zcl_cmd_id":"0x0a","zbee_zcl_zbee_zcl_dir":True,"zbee_zcl_zbee_zcl_type":"0"},
           "zbee_zcl_general_power_config":{
               "zbee_zcl_general_power_config_zbee_zcl_general_power_config_attr_batt_percentage":"0x1f",
               "zbee_zcl_general_power_config_zbee_zcl_general_power_config_attr_batt_voltage":"29"}}
        self.assertEqual(extract_battery(f),{"battery_pct":15.5,"battery_voltage_v":2.9})
        self.assertEqual(self.packet(self.now-90,raw=0)["battery"]["battery_pct"],0)
        self.assertEqual(self.packet(self.now-89,raw=200)["battery"]["battery_pct"],100)
        self.assertIsNone(self.packet(self.now-88,raw=255)["battery"]["battery_pct"])
        self.assertIsNone(self.packet(self.now-87,raw=201)["battery"]["battery_pct"])
        self.assertEqual(self.packet(self.now-86,raw=[10,20])["battery"],{})
        for fields in ({"zbee_zcl.cmd.id":2},{"zbee_zcl.cmd.id":6},{"zbee_zcl.dir":False},
                       {"zbee_aps.cluster":2},{"zbee_zcl.type":1},{"zbee_zcl.ms":True}):
            self.assertEqual(self.packet(self.now-80,raw=10,**fields)["battery"],{})
        self.assertEqual(self.packet(self.now-79,raw=30,**{"zbee_zcl.cmd.id":1})["battery"]["battery_pct"],15)

    def test_independent_networks_source_only_bad_frames_and_out_of_order(self):
        self.packet(self.now-100,raw=30,voltage=29)
        self.packet(self.now-50,pan=0x1a63,raw=180)
        self.packet(self.now-20,src=0,dst=0x1111)
        self.packet(self.now-5,raw=199,**{"wpan.fcs_ok":False})
        self.packet(self.now-101,raw=199)
        a,b=self.row(A),self.row(B)
        self.assertEqual(a["battery_pct"],15)
        self.assertEqual(a["battery_voltage_v"],2.9)
        self.assertEqual(a["last_tx"],self.now-100)
        self.assertEqual(b["battery_pct"],90)
        self.assertEqual(a["inactivity_status"],"inactive")
        self.assertEqual(self.row(C)["inactivity_status"],"inactive") # same network observed
        self.packet(self.now-1,**{"zbee_nwk.src":None,"zbee_nwk.dst":None,"wpan.frame_type":3,"wpan.cmd":4})
        self.assertEqual(self.row(A)["last_tx"],self.now-1)

    def test_forwarding_updates_relay_activity_not_battery(self):
        self.packet(self.now-2,raw=40,**{"wpan.src16":0x2222})
        self.assertEqual(self.row(A)["battery_pct"],20)
        self.assertEqual(self.row(C)["last_tx"],self.now-2)
        self.assertIsNone(self.row(C)["battery_pct"])
        self.assertIsNone(self.row("00124b0000000001:1a62:0000")["last_tx"])

    def test_unseen_network_and_continuous_capture_guard(self):
        self.packet(self.now-100,raw=30)
        self.assertEqual(self.row(B)["inactivity_status"],"network_unobserved")
        self.store.db.execute("UPDATE capture_sessions SET activity_observed_since=?",(self.now-10,))
        self.store.db.commit()
        self.assertEqual(self.row(A)["inactivity_status"],"warming_up")
        self.heartbeat(self.now-40)
        self.assertEqual(self.row(A)["inactivity_status"],"capture_unavailable")
        self.store.last_heartbeat=time.time()-60
        self.store.flush()
        self.assertGreater(self.view()["observing_since"],self.now-10)

    def test_state_survives_packet_pruning_and_resets_next_capture(self):
        self.packet(self.now-100,raw=35,voltage=29)
        prune_database(self.store.db,{"max_age_days":1,"max_rows":0,"max_size_mib":0},now=self.now+100000)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM packets").fetchone()[0],0)
        self.assertEqual(self.row(A)["battery_pct"],17.5)
        self.assertEqual(self.row(A)["last_tx"],self.now-100)
        self.store.close()
        self.store=StatsStore(self.path,11,None,self.map,self.resolver,recover_abandoned=True)
        self.heartbeat(self.now)
        self.assertIsNone(self.row(A)["battery_pct"])
        self.assertIsNone(self.row(A)["last_tx"])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM device_activity").fetchone()[0],4)

    def test_freshness_and_overrides(self):
        self.packet(self.now-100,raw=20)
        self.assertEqual(self.row(A,battery_max_age_hours=.01)["battery_status"],"stale")
        self.assertEqual(self.row(A,devices={A:{"battery_low_pct":None,"inactivity_hours":None}})["inactivity_status"],"disabled")
        self.assertEqual(self.row(A,devices={A:{"battery_low_pct":5}})["battery_status"],"ok")
        self.packet(self.now-1,raw=255)
        self.assertEqual(self.row(A)["battery_status"],"unknown")
        for cfg in ({"battery_low_pct":100},{"inactivity_hours":0},{"devices":{"bad":{"battery_powered":True}}},
                    {"inactivity_scope":"foreign"},{"battery_max_age_hours":True}):
            with self.assertRaises(ValueError):validate_device_rules(cfg)

    def test_alerts_mqtt_low_direction_recovery_and_stale(self):
        self.packet(self.now-100,raw=20)
        alert=AlertStore(self.root/"alert.sqlite3")
        alert.mqtt_destination="broker";alert.mqtt_source_id="test"
        cfg=validate_config({"raise_after":1,"clear_after":1,"settle_seconds":0,"window_seconds":10,
            "device_monitoring":{"inactivity_hours":.01,"inactivity_scope":"battery","devices":{C:{"inactivity_hours":None}}},
            "thresholds":{k:None for k in validate_config({})["thresholds"]}})
        path=self.root/"alerts.json";path.write_text(json.dumps(cfg))
        monitor=AlertMonitor(self.path,alert,path)
        monitor.tick(self.now)
        active={i["metric"]:i for i in alert.view()["active"] if i["scope_id"]==A}
        self.assertEqual(set(active),{"battery_pct","inactivity_seconds"})
        self.assertEqual(active["battery_pct"]["last_value"],10)
        self.assertEqual(active["battery_pct"]["recovery_threshold"],25)
        self.assertEqual(active["battery_pct"]["direction"],"low")
        self.assertEqual(len(alert.mqtt_pending("broker")),2)
        future=self.now+10
        self.heartbeat(future)
        self.packet(future-1,raw=16)
        monitor.tick(future)
        low=next(i for i in alert.view()["active"] if i["metric"]=="battery_pct")
        self.assertEqual(low["peak_value"],8)
        self.assertTrue(any(i["metric"]=="inactivity_seconds" and i["status"]=="recovered" for i in alert.view()["history"]))
        future+=10;self.heartbeat(future-50)
        monitor.tick(future)
        self.assertFalse(next(i for i in alert.view()["active"] if i["metric"]=="battery_pct")["evidence_available"])
        future+=10;self.heartbeat(future);self.packet(future-1,raw=52)
        monitor.tick(future)
        self.assertEqual(alert.view()["active_count"],0)
        self.assertTrue(any(i["metric"]=="battery_pct" and i["status"]=="recovered" for i in alert.view()["history"]))
        payloads=[json.loads(p) for _,p in alert.mqtt_pending("broker")]
        self.assertEqual({p["event"] for p in payloads},{"raised","recovered"})

    def test_state_alerts_continue_despite_pruned_packet_window(self):
        self.packet(self.now-100,raw=10)
        self.store.db.execute("UPDATE capture_sessions SET retained_from=?",(self.now-1,))
        self.store.db.commit()
        alert=AlertStore(self.root/"alert.sqlite3")
        cfg=validate_config({"raise_after":1,"clear_after":1,"settle_seconds":0,"window_seconds":10,
            "device_monitoring":{"inactivity_hours":.01,"inactivity_scope":"battery","devices":{C:{"inactivity_hours":None}}}})
        path=self.root/"alerts.json";path.write_text(json.dumps(cfg))
        monitor=AlertMonitor(self.path,alert,path)
        monitor.tick(self.now)
        view=alert.view()
        self.assertEqual(view["monitor"]["status"],"capture_retention_gap")
        self.assertEqual({i["metric"] for i in view["active"]},{"battery_pct","inactivity_seconds"})
        future=self.now+10;self.heartbeat(future)
        self.packet(future-1,raw=100)
        self.store.db.execute("UPDATE capture_sessions SET retained_from=?",(future-1,))
        self.store.db.commit()
        monitor.tick(future)
        self.assertEqual(alert.view()["active_count"],0)
        self.assertTrue(all(i["status"]=="recovered" for i in alert.view()["history"]))

    def test_storage_and_device_api(self):
        captures=self.root/"captures";captures.mkdir()
        (captures/"zigbee_20261229_120000_ch11.pcap").write_bytes(b"x"*100)
        (captures/"manual.pcapng").write_bytes(b"x"*20)
        (captures/"link.pcap").symlink_to(captures/"manual.pcapng")
        config=self.root/"retention.json";config.write_text(json.dumps({**DEFAULT,"enabled":True}))
        app=create_app(self.path,enable_alert_monitor=False,capture_dir=captures,retention_config=config)
        with TestClient(app) as client:
            response=client.get("/api/storage")
            self.assertEqual(response.status_code,200)
            result=response.json()
            self.assertEqual(result["pcap"]["total_bytes"],120)
            self.assertEqual(result["pcap"]["managed_bytes"],100)
            self.assertEqual(result["pcap"]["unmanaged_bytes"],20)
            self.assertFalse(result["retention_matches_config"])
            self.assertEqual(result["applied_retention"],DEFAULT)
            self.assertGreater(result["database"]["in_use_bytes"],0)
            self.assertEqual(len(result["filesystems"]),1)
            self.assertGreater(result["filesystems"][0]["available_bytes"],0)
            d=client.get("/api/device-monitoring").json()
            self.assertTrue(d["available"])
            self.assertEqual(len(d["devices"]),4)
            self.assertFalse(d["alerts_enabled"])

    def test_storage_before_capture(self):
        app=create_app(self.root/"new"/"not_created.sqlite3",enable_alert_monitor=False)
        with TestClient(app) as client:
            result=client.get("/api/storage").json()
            self.assertEqual(result["database"]["total_bytes"],0)
            self.assertEqual(result["pcap"]["total_bytes"],0)
            self.assertFalse((self.root/"new").exists())
            self.assertEqual(client.get("/api/device-monitoring").json()["status"],"waiting_for_capture")

    def test_exporter_power_sidecar(self):
        db=self.root/"shepherd.db";db.write_text(json.dumps({"ieeeAddr":"0x00124b0000000001","nwkAddr":0x1111,"type":"EndDevice","powerSource":"Battery"})+"\n")
        backup=self.root/"nvbackup.json";backup.write_text(json.dumps({"pan_id":"1a62","extended_pan_id":"00124b0000000001"}))
        output=self.root/"export.tsv"
        subprocess.run([sys.executable,str(ROOT/"exporter/export_zigbee_epid.py"),"--network","zigbee.0",str(db),str(backup),"--output",str(output)],check=True,capture_output=True)
        self.assertEqual(Path(str(output)+".power.tsv").read_text(),"00124b0000000001\t1a62\t1111\tbattery\n")
        self.assertEqual(DeviceResolver(output).power_sources[("00124b0000000001",0x1a62,0x1111)],{"battery"})


if __name__=="__main__":
    unittest.main()
