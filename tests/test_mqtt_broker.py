"""Optional actual MQTT v3.1.1 wire-protocol test using a loopback broker.

Run with paho-mqtt and amqtt installed; neither is needed for routine tests.
"""
import asyncio
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from backend.alerts import AlertStore
from backend.mqtt_alerts import MQTTPublisher
from tests.test_alerts import config, snapshot

try:
    import paho.mqtt.client as mqtt
    from amqtt.broker import Broker
except ImportError:
    mqtt=Broker=None


@unittest.skipIf(mqtt is None or Broker is None,"Optional broker test: pip install paho-mqtt amqtt")
class MQTTBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_broker_qos1_events_and_retained_state(self):
        broker=Broker({"listeners":{"default":{"type":"tcp","bind":"127.0.0.1:0"}},
                       "plugins":{"amqtt.plugins.authentication.AnonymousAuthPlugin":{"allow_anonymous":True}}})
        await broker.start()
        self.addAsyncCleanup(broker.shutdown)
        port=broker._servers["default"].instance.sockets[0].getsockname()[1]
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        path=root/"mqtt.json"
        path.write_text(json.dumps({"enabled":True,"host":"127.0.0.1","port":port,"topic_prefix":"test/zigbee","client_id":"wire-publisher"}))
        store=AlertStore(root/"alerts.sqlite3")
        p=MQTTPublisher(store,path)
        self.addAsyncCleanup(asyncio.to_thread,p.close)
        cfg=config(raise_after=1,clear_after=1)
        clients=[]
        async def shutdown_clients():
            for client in clients:
                client.disconnect()
                await asyncio.to_thread(client.loop_stop)
        self.addAsyncCleanup(shutdown_clients)

        async def subscriber(label):
            ready=threading.Event()
            messages=[]
            client=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id=label,protocol=mqtt.MQTTv311)
            client.on_connect=lambda c,u,f,r,props:c.subscribe("test/zigbee/#",qos=1)
            client.on_subscribe=lambda c,u,mid,reasons,props:ready.set()
            client.on_message=lambda c,u,m:messages.append((m.topic,json.loads(m.payload),m.retain,m.qos))
            clients.append(client)
            client.connect_async("127.0.0.1",port)
            client.loop_start()
            self.assertTrue(await asyncio.to_thread(ready.wait,4))
            return messages

        async def until(predicate,timeout=6,drive=False):
            deadline=time.monotonic()+timeout
            while time.monotonic()<deadline:
                if predicate():
                    return
                if drive:
                    await asyncio.to_thread(p.tick)
                await asyncio.sleep(.05)
            self.fail(f"Timed out waiting for MQTT delivery; status={p.status()}")

        messages=await subscriber("wire-subscriber")
        # Alert captured before a broker connection is established.
        store.apply(cfg,snapshot(60),65)
        self.assertEqual(store.mqtt_counts(p.destination),(1,0))
        await until(lambda:any(t.endswith("/events") and b["event"]=="raised" for t,b,r,q in messages)
                    and store.mqtt_counts(p.destination)==(0,0),drive=True)
        raised=next(m for m in messages if m[0].endswith("/events"))
        self.assertEqual(raised[3],1)
        self.assertFalse(raised[2])
        store.apply(cfg,snapshot(120,repeat=0),125)
        await until(lambda:any(t.endswith("/events") and b["event"]=="recovered" for t,b,r,q in messages)
                    and store.mqtt_counts(p.destination)==(0,0),drive=True)
        recovered=next(m for m in messages if m[0].endswith("/events") and m[1]["event"]=="recovered")
        self.assertEqual(recovered[1]["incident"]["id"],raised[1]["incident"]["id"])
        self.assertNotEqual(recovered[1]["event_id"],raised[1]["event_id"])
        late=await subscriber("wire-late")
        await until(lambda:any(t.endswith("/active_count") and b==0 and r for t,b,r,q in late)
                    and any(t.endswith("/status") and b["online"] and r for t,b,r,q in late))
        self.assertTrue(any(t.endswith("/active") and b["active_count"]==0 and r for t,b,r,q in late))
        self.assertFalse(any(t.endswith("/events") for t,b,r,q in late))
        await asyncio.to_thread(p.close)
        await until(lambda:any(t.endswith("/status") and not b["online"] for t,b,r,q in messages))


if __name__=="__main__":
    unittest.main()
