"""Optional MQTT QoS 1 publishing for persistent alert lifecycle events.

No MQTT dependencies or connection are needed when disabled. Only this
worker performs network IO; outbox enqueue is part of the alert transaction.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import os
from pathlib import Path
import ssl
import threading
import time

LOG=logging.getLogger("uvicorn.error")
DEFAULT_MQTT={
    "enabled":False,"host":"127.0.0.1","port":1883,"client_id":"zigbee-monitor",
    "topic_prefix":"zigbee-monitor","username":None,"password_env":None,"password_file":None,
    "tls":False,"ca_file":None,
}


def validate_mqtt(raw):
    if not isinstance(raw,dict) or set(raw)-set(DEFAULT_MQTT):
        raise ValueError("Unknown or invalid MQTT settings")
    cfg={**DEFAULT_MQTT,**raw}
    for key in ("enabled","tls"):
        if type(cfg[key]) is not bool:
            raise ValueError(f"{key} must be a boolean")
    for key in ("host","client_id","topic_prefix"):
        val=cfg[key]
        if not isinstance(val,str) or not val or val.strip()!=val or len(val)>200 or any(ord(c)<32 for c in val):
            raise ValueError(f"Invalid {key}")
    if any(c in cfg["host"] for c in ("/"," ","#","+","@")):
        raise ValueError("host must be a broker hostname or IP address, not a URL")
    prefix=cfg["topic_prefix"]
    if prefix.startswith("/") or prefix.endswith("/") or "//" in prefix or any(c in prefix for c in ("#","+")):
        raise ValueError("topic_prefix must be a nonempty MQTT topic without wildcards or empty levels")
    if type(cfg["port"]) is not int or not 1<=cfg["port"]<=65535:
        raise ValueError("port must be 1–65535")
    for key in ("username","password_env","password_file","ca_file"):
        v=cfg[key]
        if v is not None and (not isinstance(v,str) or not v or "\0" in v):
            raise ValueError(f"{key} must be null or a nonempty string")
    if cfg["password_env"] and cfg["password_file"]:
        raise ValueError("Choose only one of password_env and password_file")
    if (cfg["password_env"] or cfg["password_file"]) and not cfg["username"]:
        raise ValueError("MQTT password requires username")
    if cfg["ca_file"] and not cfg["tls"]:
        raise ValueError("ca_file requires tls=true")
    return cfg


def read_mqtt_config(path,required=False):
    path=Path(path)
    if not path.exists() and not required:
        return copy.deepcopy(DEFAULT_MQTT)
    cfg=validate_mqtt(json.loads(path.read_text(encoding="utf-8")))
    for key in ("ca_file", "password_file"):
        if cfg[key]:
            resolved=Path(cfg[key]).expanduser()
            cfg[key]=str((path.parent/resolved).resolve()) if not resolved.is_absolute() else str(resolved)
    return cfg


def destination_key(cfg):
    """Keep queued events bound to the configured broker/topic identity."""
    fields={k:cfg[k] for k in ("host","port","client_id","topic_prefix","tls","username")}
    return hashlib.sha256(json.dumps(fields,sort_keys=True).encode()).hexdigest()


def encode(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)


class PahoTransport:
    """Small adapter, deliberately lazy-importing the optional library."""
    def __init__(self,cfg,will):
        import paho.mqtt.client as mqtt
        self.mqtt=mqtt
        self.cfg=cfg
        self.connected=threading.Event()
        self.error=None
        self.client=mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=cfg["client_id"],clean_session=True,protocol=mqtt.MQTTv311)
        self.client.on_connect=self._on_connect
        self.client.on_disconnect=self._on_disconnect
        self.client.on_connect_fail=self._on_connect_fail
        self.client.reconnect_delay_set(min_delay=1,max_delay=30)
        if cfg["username"]:
            password=None
            if cfg["password_env"]:
                password=os.environ.get(cfg["password_env"])
                if password is None:
                    raise ValueError("Configured MQTT password environment variable is not set")
            elif cfg["password_file"]:
                try:
                    password=Path(cfg["password_file"]).read_text(encoding="utf-8").rstrip("\r\n")
                except (OSError, UnicodeError):
                    raise ValueError("Configured MQTT password file is not readable") from None
                if not password:
                    raise ValueError("Configured MQTT password file is empty")
            self.client.username_pw_set(cfg["username"],password)
        if cfg["tls"]:
            self.client.tls_set_context(ssl.create_default_context(cafile=cfg["ca_file"]))
        self.client.will_set(cfg["topic_prefix"]+"/status",encode(will),qos=1,retain=True)

    def _on_connect(self,client,userdata,flags,reason_code,properties):
        if reason_code.is_failure:
            self.error="Broker rejected connection: "+str(reason_code)
            self.connected.clear()
        else:
            self.error=None
            self.connected.set()

    def _on_connect_fail(self,client,userdata):
        self.error="Unable to connect to MQTT broker"
        self.connected.clear()

    def _on_disconnect(self,client,userdata,disconnect_flags,reason_code,properties):
        self.connected.clear()
        if reason_code.is_failure:
            self.error="Broker connection lost: "+str(reason_code)

    def start(self):
        self.client.connect_async(self.cfg["host"],self.cfg["port"],keepalive=30)
        self.client.loop_start()

    def is_connected(self):
        return self.connected.is_set()

    def publish(self,topic,payload,retain=False):
        if not self.is_connected():
            raise ConnectionError("MQTT broker is not connected")
        info=self.client.publish(topic,payload,qos=1,retain=retain)
        if info.rc!=self.mqtt.MQTT_ERR_SUCCESS:
            raise ConnectionError("MQTT publish was not accepted")
        # Only remove durable events after receiving the broker's PUBACK.
        info.wait_for_publish(timeout=3)
        if not info.is_published():
            raise TimeoutError("MQTT PUBACK timed out")

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()
        self.connected.clear()


class MQTTPublisher:
    """Dedicated, non-blocking-to-alerts lifecycle and durable outbox drain."""
    def __init__(self,store,config_path,required=False,transport_factory=PahoTransport):
        self.store=store
        self.path=Path(config_path)
        self.transport_factory=transport_factory
        self.transport=None
        self.last_state=None
        self.last_status=None
        self.last_state_at=0
        self.last_status_at=0
        self.was_connected=False
        self.next_attempt=0
        self.last_published_at=None
        self.last_error=None
        self.state="disabled"
        self.cfg=copy.deepcopy(DEFAULT_MQTT)
        self.destination=None
        try:
            self.cfg=read_mqtt_config(self.path,required)
            if self.cfg["enabled"]:
                self.destination=destination_key(self.cfg)
                self.store.mqtt_destination=self.destination
                self.store.mqtt_source_id=self.cfg["client_id"]
                self.state="connecting"
        except (OSError,ValueError,TypeError) as exc:
            self.state="configuration_error"
            self.last_error=str(exc)
            LOG.warning("MQTT configuration unavailable: %s",self.last_error)
        self.pending=0
        self.other_pending=0

    @property
    def enabled(self):
        return self.destination is not None

    def _availability(self,online,monitor_status=None):
        data={"schema_version":1,"source_id":self.cfg["client_id"],"online":online}
        if monitor_status is not None:
            data["monitor_status"]=monitor_status
        return data

    def status(self):
        # No credentials, environment-variable names, or TLS paths exposed.
        return {"enabled":self.enabled,"state":self.state,"config_path":str(self.path),
                "host":self.cfg["host"] if self.enabled else None,
                "port":self.cfg["port"] if self.enabled else None,
                "topic_prefix":self.cfg["topic_prefix"],"client_id":self.cfg["client_id"],
                "tls":self.cfg["tls"],"pending":self.pending,"other_destination_pending":self.other_pending,
                "last_published_at":self.last_published_at,"error":self.last_error}

    def _drop_transport(self):
        t,self.transport=self.transport,None
        self.was_connected=False
        if t:
            try:
                t.close()
            except Exception:
                LOG.debug("MQTT transport close failed",exc_info=True)

    def _record_error(self,exc,now):
        error=str(exc)
        if error!=self.last_error:
            LOG.warning("MQTT alert delivery paused: %s",error)
        self.last_error=error
        self.state="retrying"
        self.next_attempt=now+5
        self._drop_transport()

    def tick(self,now=None):
        if not self.enabled:
            return
        now=time.time() if now is None else now
        try:
            self.pending,self.other_pending=self.store.mqtt_counts(self.destination)
            if now<self.next_attempt:
                return
            if self.transport is None:
                self.transport=self.transport_factory(self.cfg,self._availability(False))
                self.transport.start()
                self.state="connecting"
            if not self.transport.is_connected():
                self.state="connecting"
                self.was_connected=False
                self.last_error=self.transport.error
                return
            new_connection=not self.was_connected
            self.was_connected=True
            self.state="connected"
            self.last_error=None
            prefix=self.cfg["topic_prefix"]
            # Retained availability and snapshot are refreshed on reconnect,
            # when the snapshot changes, and periodically. Lifecycle events
            # are NOT retained; replay requires a still-undelivered outbox row.
            view=self.store.view(limit=1)
            mon=view["monitor"]
            monitor_status=mon.get("status","starting")
            status=self._availability(True,monitor_status)
            snapshot={"schema_version":1,"source_id":self.cfg["client_id"],
                      "active_count":view["active_count"],"active":view["active"]}
            state_payload=encode(snapshot)
            status_payload=encode(status)
            if new_connection or self.last_status!=status_payload or now-self.last_status_at>=30:
                self.transport.publish(prefix+"/status",status_payload,retain=True)
                self.last_status=status_payload
                self.last_status_at=now
            # Small batches ensure transport retry/shutdown remain bounded.
            # Prioritize the lifecycle queue over potentially large snapshots.
            for event_id,payload in self.store.mqtt_pending(self.destination,limit=10):
                self.transport.publish(prefix+"/alerts/events",payload,retain=False)
                self.store.mqtt_ack(self.destination,event_id)
                self.last_published_at=now
            # When the read fails, don't overwrite the last known retained
            # active list with a fabricated empty list.
            if monitor_status!="error" and (new_connection or self.last_state!=state_payload or now-self.last_state_at>=30):
                self.transport.publish(prefix+"/alerts/active_count",str(view["active_count"]),retain=True)
                self.transport.publish(prefix+"/alerts/active",state_payload,retain=True)
                self.last_state=state_payload
                self.last_state_at=now
            self.pending,self.other_pending=self.store.mqtt_counts(self.destination)
        except ImportError:
            self._record_error(RuntimeError("Install requirements-mqtt.txt to enable MQTT"),now)
        except Exception as exc:
            self._record_error(exc,now)

    def close(self):
        if self.transport and self.transport.is_connected():
            try:
                self.transport.publish(self.cfg["topic_prefix"]+"/status",encode(self._availability(False)),retain=True)
            except Exception:
                pass # broker last will handles lost connections
        self._drop_transport()

    async def run(self,stop):
        if not self.enabled:
            return
        try:
            while not stop.is_set():
                await asyncio.to_thread(self.tick)
                try:
                    await asyncio.wait_for(stop.wait(),timeout=2)
                except asyncio.TimeoutError:
                    pass
        finally:
            await asyncio.to_thread(self.close)
