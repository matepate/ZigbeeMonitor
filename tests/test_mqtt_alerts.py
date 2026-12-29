"""MQTT tests without an external broker; actual protocol test optional below."""
import json
from pathlib import Path
import tempfile
import unittest

from backend.alerts import AlertStore
from backend.api import create_app
from backend.mqtt_alerts import MQTTPublisher, destination_key, validate_mqtt, read_mqtt_config
from tests.test_alerts import config, snapshot
from tests import test_topology


class FakeTransport:
    def __init__(self,cfg,will):
        self.cfg=cfg
        self.will=will
        self.connected=False
        self.error=None
        self.messages=[]
        self.fail_events=False

    def start(self):
        self.connected=True

    def is_connected(self):
        return self.connected

    def publish(self,topic,payload,retain=False):
        self.messages.append((topic,json.loads(payload),retain))
        if self.fail_events and topic.endswith("/events"):
            raise TimeoutError("PUBACK timeout")

    def close(self):
        self.connected=False


class MQTTTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.store=AlertStore(self.root/"alerts.sqlite3")
        self.path=self.root/"mqtt.json"
        self.path.write_text(json.dumps({"enabled":True,"topic_prefix":"home/zigbee","username":"user","password_env":"MY_SECRET_PASSWORD"}))
        self.created=[]
        def factory(cfg,will):
            t=FakeTransport(cfg,will)
            self.created.append(t)
            return t
        self.factory=factory
        self.p=MQTTPublisher(self.store,self.path,transport_factory=factory)
        self.cfg=config(raise_after=1,clear_after=1)

    def apply(self,end,**kw):
        return self.store.apply(self.cfg,snapshot(end,**kw),end+5)

    def test_raise_recover_order_retained_state_and_no_duplicates(self):
        self.apply(60)
        self.apply(60)
        self.apply(120,repeat=0)
        self.assertEqual(self.store.mqtt_counts(self.p.destination),(2,0))
        self.p.tick(125)
        t=self.created[0]
        events=[(m,r) for topic,m,r in t.messages if topic.endswith("/events")]
        self.assertEqual([m["event"] for m,r in events],["raised","recovered"])
        self.assertEqual(events[0][0]["incident"]["id"],events[1][0]["incident"]["id"])
        self.assertNotEqual(events[0][0]["event_id"],events[1][0]["event_id"])
        self.assertFalse(any(r for m,r in events))
        self.assertTrue(any(topic=="home/zigbee/alerts/active_count" and m==0 and r for topic,m,r in t.messages))
        self.assertEqual(self.store.mqtt_counts(self.p.destination),(0,0))
        self.p.tick(126)
        self.assertEqual(sum(topic.endswith("/events") for topic,m,r in t.messages),2)
        self.p.close()
        self.assertEqual(t.messages[-1],("home/zigbee/status",{"schema_version":1,"source_id":"zigbee-monitor","online":False},True))

    def test_failure_after_publish_keeps_same_event_id_and_retries(self):
        self.apply(60)
        event_id,_=self.store.mqtt_pending(self.p.destination)[0]
        self.p.transport=self.factory(self.p.cfg,self.p._availability(False))
        self.p.transport.start()
        self.p.transport.fail_events=True
        self.p.tick(65)
        self.assertEqual(self.p.status()["state"],"retrying")
        self.assertEqual(self.store.mqtt_pending(self.p.destination)[0][0],event_id)
        self.apply(120,repeat=0)
        self.assertEqual(self.store.mqtt_counts(self.p.destination),(2,0))
        self.p.tick(71)
        t=self.created[-1]
        events=[m for topic,m,r in t.messages if topic.endswith("/events")]
        self.assertEqual(events[0]["event_id"],event_id)
        self.assertEqual(events[1]["event"],"recovered")
        self.assertEqual(self.store.mqtt_counts(self.p.destination),(0,0))

    def test_restart_and_destination_binding(self):
        self.apply(60)
        event_id,_=self.store.mqtt_pending(self.p.destination)[0]
        second=AlertStore(self.store.path)
        restarted=MQTTPublisher(second,self.path,transport_factory=self.factory)
        self.assertEqual(second.mqtt_pending(restarted.destination)[0][0],event_id)
        alt=self.root/"alternate.json"
        alt.write_text(json.dumps({"enabled":True,"topic_prefix":"another"}))
        other=MQTTPublisher(second,alt,transport_factory=self.factory)
        self.assertNotEqual(other.destination,restarted.destination)
        other.tick(65)
        self.assertEqual(other.status()["other_destination_pending"],1)
        self.assertFalse(any(topic.endswith("/events") for topic,m,r in self.created[-1].messages))
        restarted.tick(66)
        self.assertEqual(second.mqtt_counts(restarted.destination),(0,0))

    def test_closed_lifecycle_enqueued(self):
        self.apply(60)
        s=snapshot(120,status="capture_ended")
        s["session"]["ended_at"]=119
        self.store.apply(self.cfg,s,125)
        msgs=[json.loads(payload) for _,payload in self.store.mqtt_pending(self.p.destination)]
        self.assertEqual([m["event"] for m in msgs],["raised","closed"])
        self.assertEqual(msgs[-1]["incident"]["end_reason"],"capture_ended")

    def test_disabled_no_queue_and_existing_alert_in_snapshot(self):
        store=AlertStore(self.root/"disabled.sqlite3")
        disabled=MQTTPublisher(store,self.root/"missing.json",transport_factory=self.factory)
        self.assertFalse(disabled.enabled)
        store.apply(self.cfg,snapshot(60),65)
        self.assertEqual(store.mqtt_counts(self.p.destination),(0,0))
        now_enabled=MQTTPublisher(store,self.path,transport_factory=self.factory)
        now_enabled.tick(65)
        t=self.created[-1]
        self.assertTrue(any(topic.endswith("/active_count") and m==1 and r for topic,m,r in t.messages))
        self.assertFalse(any(topic.endswith("/events") for topic,m,r in t.messages))

    def test_invalid_configuration_does_not_break_alerts(self):
        self.path.write_text('{"enabled":true,"topic_prefix":"bad/#"}')
        store=AlertStore(self.root/"invalid.sqlite3")
        p=MQTTPublisher(store,self.path,transport_factory=self.factory)
        self.assertEqual(p.status()["state"],"configuration_error")
        store.apply(self.cfg,snapshot(60),65)
        self.assertEqual(store.view()["active_count"],1)
        self.assertFalse(p.enabled)

    def test_mqtt_config_validation_and_secrets(self):
        for bad in [{"enabled":"false"},{"host":"mqtt://host"},{"port":True},
                    {"topic_prefix":"bad/+"},{"topic_prefix":"bad//a"},{"password_env":"PW"},
                    {"ca_file":"root.pem"},{"password":"plaintext"},{"tls":"true"}]:
            with self.assertRaises(ValueError):
                validate_mqtt(bad)
        self.assertNotIn("MY_SECRET_PASSWORD",json.dumps(self.p.status()))
        self.assertNotIn("password_env",self.p.status())
        self.assertEqual(destination_key(self.p.cfg),destination_key({**self.p.cfg,"password_env":"ROTATED_PASSWORD"}))
        self.assertFalse(read_mqtt_config(self.root/"missing.json")["enabled"])

    @unittest.skipIf(test_topology.TestClient is None,"Install requirements-test.txt")
    def test_diagnostics_api_read_only(self):
        self.path.write_text(json.dumps({"enabled":False,"username":"user","password_env":"MY_SECRET_PASSWORD"}))
        app=create_app(self.root/"capture.sqlite3",alerts_database=self.store.path,
                       enable_alert_monitor=False,mqtt_config=self.path)
        with test_topology.TestClient(app) as c:
            r=c.get("/api/alerts")
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()["mqtt"]["state"],"disabled")
            self.assertNotIn("MY_SECRET_PASSWORD",r.text)
            self.assertEqual(c.post("/api/alerts",json={}).status_code,405)


if __name__=="__main__":
    unittest.main()
