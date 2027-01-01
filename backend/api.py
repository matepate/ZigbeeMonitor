#!/usr/bin/env python3
"""Read-only FastAPI/WebSocket API for the Zigbee monitor SQLite database.

The capture supervisor remains the only owner of whsniff. This API tails the
SQLite WAL database and never starts or controls a capture process.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import logging
from urllib.parse import urlsplit
from contextlib import closing, asynccontextmanager
import sqlite3
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

if __package__:
    from .retention import retained_column, retained_start
    from .message_types import MESSAGE_COLUMNS
    from .communication import communication_graph
    from .topology import topology_graph
    from .device_history import device_history, history_devices, parse_device_key
    from .network_health import network_health
    from .airtime_history import frame_airtime_ms
    from .traffic_history import traffic_history, MAX_WINDOW_SECONDS
    from .activity_history import activity_history
    from .traffic_patterns import traffic_patterns
    from .foreign_devices import foreign_devices
    from .incident_history import incident_history, MAX_INCIDENT_WINDOW
    from .alerts import AlertStore, AlertMonitor, read_config
    from .device_monitor import read_activity, KEY
    from .battery_history import history as battery_history
    from .storage_status import storage_status
    from .mqtt_alerts import MQTTPublisher
    from .retry_metadata import RETRY_COLUMNS
else:
    from retention import retained_column, retained_start
    from message_types import MESSAGE_COLUMNS
    from communication import communication_graph
    from topology import topology_graph
    from device_history import device_history, history_devices, parse_device_key
    from network_health import network_health
    from airtime_history import frame_airtime_ms
    from traffic_history import traffic_history, MAX_WINDOW_SECONDS
    from activity_history import activity_history
    from traffic_patterns import traffic_patterns
    from foreign_devices import foreign_devices
    from incident_history import incident_history, MAX_INCIDENT_WINDOW
    from alerts import AlertStore, AlertMonitor, read_config
    from device_monitor import read_activity, KEY
    from battery_history import history as battery_history
    from storage_status import storage_status
    from mqtt_alerts import MQTTPublisher
    from retry_metadata import RETRY_COLUMNS


def open_db(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise FileNotFoundError(f"Statistics database not found: {path}")
    db = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True, timeout=2)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    return db


def rowdict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class DashboardRepository:
    def __init__(self, db_path: Path):
        self.db_path = db_path

    def _query(self, sql: str, params: tuple = ()) -> list[dict]:
        with closing(open_db(self.db_path)) as db:
            return [dict(r) for r in db.execute(sql, params).fetchall()]

    @staticmethod
    def _packet_columns(db: sqlite3.Connection) -> set[str]:
        return {row[1] for row in db.execute("PRAGMA table_info(packets)")}

    @staticmethod
    def _optional_columns(columns: set[str], names) -> str:
        # Only constant, application-owned column names are supplied here.
        return ", ".join(name if name in columns else f"NULL AS {name}" for name in names)

    def latest_session(self) -> dict | None:
        if not self.db_path.exists():
            return None
        with closing(open_db(self.db_path)) as db:
            cols = {row[1] for row in db.execute("PRAGMA table_info(capture_sessions)")}
            heartbeat = "heartbeat_at" if "heartbeat_at" in cols else "NULL AS heartbeat_at"
            return rowdict(db.execute(
                f"""SELECT id,started_at,ended_at,channel,pcap_path,device_map_path,{heartbeat},{retained_column(db)}
                    FROM capture_sessions ORDER BY id DESC LIMIT 1"""
            ).fetchone())

    def status(self) -> dict:
        session = self.latest_session()
        if not session:
            return {"capture": "not_started", "session": None, "packet_count": 0}
        sid = session["id"]
        rows = self._query(
            """SELECT COUNT(*) AS packet_count,
                      MAX(timestamp) AS last_packet_at,
                      SUM(CASE WHEN is_malformed=1 THEN 1 ELSE 0 END) AS malformed,
                      SUM(CASE WHEN is_truncated=1 THEN 1 ELSE 0 END) AS truncated,
                      SUM(CASE WHEN has_expert_info=1 THEN 1 ELSE 0 END) AS expert,
                      SUM(CASE WHEN fcs_status IS NOT NULL AND fcs_status!='' THEN 1 ELSE 0 END) AS fcs_status_present,
                      SUM(CASE WHEN lower(trim(COALESCE(fcs_status,''))) IN
                          ('false','0','bad','invalid','incorrect') THEN 1 ELSE 0 END) AS incorrect_fcs
               FROM packets WHERE session_id=?""", (sid,)
        )
        stats = rows[0]
        return {
            "capture": ("stopped" if session["ended_at"] is not None else
                        "stale" if session["heartbeat_at"] is not None and time.time()-session["heartbeat_at"] > 30 else "running"),
            "session": session,
            **stats,
            "server_time": time.time(),
        }

    def snapshot(self) -> dict:
        session = self.latest_session()
        if not session:
            return {"type": "snapshot", "status": self.status(), "networks": [], "devices": [], "recent_packets": []}
        sid = session["id"]
        with closing(open_db(self.db_path)) as db:
            coordinator = "MAX(coordinator_name)" if "coordinator_name" in self._packet_columns(db) else "NULL"
        networks = self._query(
            f"""SELECT pan_id,epid,{coordinator} AS coordinator_name,
                      COUNT(*) AS packets,MAX(timestamp) AS last_seen
               FROM packets WHERE session_id=? GROUP BY pan_id,epid
               ORDER BY packets DESC LIMIT 50""", (sid,)
        )
        devices = self.devices(100, sid)
        recent = self.packets(50, sid)
        return {
            "type": "snapshot", "status": self.status(),
            "networks": networks, "devices": devices, "airtime": self.airtime(60, sid), "recent_packets": recent,
        }

    def packets(self, limit: int = 100, session_id: int | None = None, after_id: int | None = None) -> list[dict]:
        where, params = [], []
        if session_id is not None:
            where.append("session_id=?"); params.append(session_id)
        if after_id is not None:
            where.append("id>?"); params.append(after_id)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        params.append(max(1, min(limit, 1000)))
        with closing(open_db(self.db_path)) as db:
            metadata = self._optional_columns(self._packet_columns(db), (*MESSAGE_COLUMNS,*RETRY_COLUMNS))
        return self._query(
            f"""SELECT id,session_id,timestamp,frame_number,channel,pan_id,epid,
                       frame_length,protocols,nwk_frame_type,aps_cluster,zcl_cluster,
                       src_nwk,src_mac16,src_address_layer,src_device_key,src_status,src_name,
                       dst_nwk,dst_mac16,dst_address_layer,dst_device_key,dst_status,dst_name,
                       lqi,rssi,fcs_status,has_expert_info,is_truncated,is_malformed, {metadata}
                FROM packets{clause} ORDER BY id DESC LIMIT ?""", tuple(params)
        )

    def devices(self, limit: int = 100, session_id: int | None = None) -> list[dict]:
        if session_id is None:
            session = self.latest_session()
            if not session:
                return []
            session_id = session["id"]
        return self._query(
            """SELECT device_key,MAX(name) AS name,MAX(status) AS status,
                      COUNT(*) AS packet_count,
                      SUM(CASE WHEN address_layer='nwk' THEN 1 ELSE 0 END) AS nwk_packets,
                      SUM(CASE WHEN address_layer='wpan_short' THEN 1 ELSE 0 END) AS wpan_short_packets,
                      MAX(last_seen) AS last_seen
               FROM (
                 SELECT src_device_key AS device_key,src_name AS name,src_status AS status,
                        src_address_layer AS address_layer,timestamp AS last_seen
                 FROM packets WHERE session_id=? AND src_device_key IS NOT NULL
                 UNION ALL
                 SELECT dst_device_key,dst_name,dst_status,dst_address_layer,timestamp
                 FROM packets WHERE session_id=? AND dst_device_key IS NOT NULL
               )
               GROUP BY device_key ORDER BY packet_count DESC LIMIT ?""",
            (session_id, session_id, max(1, min(limit, 1000)))
        )

    def device_messages(self, device_key: str, window_seconds: int = 300) -> dict:
        """Aggregate endpoint messages from the latest session, without payloads.

        Incoming and outgoing are distinct endpoint appearances (NWK origin/dest
        or WPAN addresses for MAC-only frames), rather than successful deliveries.
        """
        session = self.latest_session()
        end = float(session["ended_at"] if session and session["ended_at"] is not None else time.time())
        session_start = retained_start(session) if session else end
        start = max(session_start, end - window_seconds) if window_seconds else session_start
        start = min(start, end)
        duration = max(end - start, 0.001)
        bucket_seconds = max(1, math.ceil(duration / 60))
        result = {"device_key": device_key, "session_id": session["id"] if session else None,
                  "window_seconds": window_seconds, "window_start": start, "window_end": end,
                  "bucket_seconds": bucket_seconds, "outgoing": 0, "incoming": 0,
                  "classified_endpoints": 0, "outgoing_airtime_ms": 0.0,
                  "messages": [], "clusters": [], "security": [], "timeline": []}
        if not session:
            return result
        params = (session["id"], device_key, start, end) * 2
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")  # Keep all breakdowns on one read snapshot.
            metadata = self._optional_columns(self._packet_columns(db), MESSAGE_COLUMNS)
            cte = f"""WITH endpoints AS (
              SELECT 'outgoing' AS direction, timestamp, frame_length, {metadata}
              FROM packets WHERE session_id=? AND src_device_key=? AND timestamp>=? AND timestamp<=?
              UNION ALL
              SELECT 'incoming' AS direction, timestamp, frame_length, {metadata}
              FROM packets WHERE session_id=? AND dst_device_key=? AND timestamp>=? AND timestamp<=?
            )"""
            def query(sql: str, extra: tuple = ()) -> list[dict]:
                return [dict(row) for row in db.execute(cte + sql, params + extra)]

            # Historical rows remain unclassified. Never infer messages or
            # decryption status from the mere presence of a security key file.
            result["messages"] = query("""
              SELECT COALESCE(message_layer,'Unclassified') AS layer,
                     COALESCE(message_type,'Not classified (older capture)') AS message_type,
                     cluster_id,cluster_name,
                     SUM(direction='outgoing') AS outgoing,SUM(direction='incoming') AS incoming,
                     COUNT(*) AS endpoint_count,
                     SUM(message_type IS NOT NULL) AS classified_endpoints,
                     ROUND(SUM(CASE WHEN direction='outgoing' AND frame_length>0 THEN (frame_length+6)*0.032 ELSE 0 END), 3) AS outgoing_airtime_ms,
                     SUM(CASE WHEN direction='outgoing' AND frame_length>0 THEN 1 ELSE 0 END) AS outgoing_length_available
              FROM endpoints GROUP BY layer,message_type,cluster_id,cluster_name
              ORDER BY endpoint_count DESC, message_type, cluster_id""")
            result["clusters"] = query("""
              SELECT cluster_id,cluster_name,SUM(direction='outgoing') AS outgoing,
                     SUM(direction='incoming') AS incoming,COUNT(*) AS endpoint_count
              FROM endpoints WHERE cluster_id IS NOT NULL
              GROUP BY cluster_id,cluster_name ORDER BY endpoint_count DESC,cluster_id""")
            result["security"] = query("""
              SELECT COALESCE(security_state,'not_recorded') AS state,
                     SUM(direction='outgoing') AS outgoing,SUM(direction='incoming') AS incoming,
                     COUNT(*) AS endpoint_count FROM endpoints GROUP BY state ORDER BY endpoint_count DESC""")
            buckets = max(1, math.ceil(duration / bucket_seconds))
            timeline = query("""
              SELECT MIN(CAST((timestamp-?)/? AS INTEGER), ?) AS bucket,
                     SUM(direction='outgoing') AS outgoing,SUM(direction='incoming') AS incoming
              FROM endpoints GROUP BY bucket ORDER BY bucket""", (start, bucket_seconds, buckets - 1))
        for row in result["messages"]:
            result["outgoing"] += row["outgoing"]
            result["incoming"] += row["incoming"]
            result["classified_endpoints"] += row["classified_endpoints"]
            result["outgoing_airtime_ms"] += row["outgoing_airtime_ms"] or 0
        result["outgoing_airtime_ms"] = round(result["outgoing_airtime_ms"], 3)
        found = {row["bucket"]: row for row in timeline}
        for bucket in range(buckets):
            ts = start + bucket * bucket_seconds
            seconds = min(bucket_seconds, max(end - ts, 0.001))
            row = found.get(bucket, {"incoming": 0, "outgoing": 0})
            result["timeline"].append({"timestamp": ts, "seconds": seconds,
                "outgoing": row["outgoing"], "incoming": row["incoming"],
                "outgoing_per_second": round(row["outgoing"] / seconds, 3),
                "incoming_per_second": round(row["incoming"] / seconds, 3)})
        return result

    def communication(self, window_seconds: int = 300, network_id: str | None = None,
                      focus: str | None = None, message_type: str | None = None,
                      include_broadcasts: bool = True, min_packets: int = 1,
                      max_links: int = 30) -> dict:
        # Anchor stopped sessions at their ending time so their graph does not
        # decay to zero after capture stops. One scan is one read snapshot.
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")
            session = db.execute(f"SELECT id,started_at,ended_at,{retained_column(db)} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
            end = float(session["ended_at"] if session and session["ended_at"] is not None else time.time())
            session_start = retained_start(session) if session else end
            start = min(end, max(session_start, end-window_seconds) if window_seconds else session_start)
            result = communication_graph(db, session["id"] if session else -1, start, end,
                network_id=network_id, focus=focus, message_type=message_type,
                include_broadcasts=include_broadcasts, min_packets=min_packets, max_links=max_links)
            return {"session_id": session["id"] if session else None, "window_seconds": window_seconds,
                    "window_start": start, "window_end": end, **result}

    def topology(self, window_seconds: int = 900, network_id: str | None = None,
                 focus: str | None = None, evidence: str = "all", max_links: int = 100,
                 device_types: tuple[str, ...] = (), device_match: str = "any",
                 quality_mode: str = "auto", quality_band: str = "all", per_network: bool = False) -> dict:
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")
            session = db.execute(f"SELECT id,started_at,ended_at,{retained_column(db)} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
            end = float(session["ended_at"] if session and session["ended_at"] is not None else time.time())
            session_start = retained_start(session) if session else end
            start = min(end, max(session_start, end-window_seconds) if window_seconds else session_start)
            result = topology_graph(db, session["id"] if session else -1, start, end,
                network_id=network_id, focus=focus, evidence=evidence, max_links=max_links,
                device_types=device_types, device_match=device_match, quality_mode=quality_mode,
                quality_band=quality_band, per_network=per_network)
            return {"session_id": session["id"] if session else None, "window_seconds": window_seconds,
                    "window_start": start, "window_end": end, **result}

    def traffic_history(self, window_seconds: int = 3600, channel: int | None = None) -> dict:
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")
            return traffic_history(db,window_seconds,channel,time.time())

    def history_sessions(self, limit: int = 100) -> list[dict]:
        with closing(open_db(self.db_path)) as db:
            return [dict(r) for r in db.execute(f"SELECT id,started_at,ended_at,channel,{retained_column(db)} FROM capture_sessions ORDER BY id DESC LIMIT ?",(limit,))]

    @staticmethod
    def _history_session(db, session_id):
        if session_id is None:
            row=db.execute(f"SELECT id,started_at,ended_at,channel,{retained_column(db)} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
        else:
            row=db.execute(f"SELECT id,started_at,ended_at,channel,{retained_column(db)} FROM capture_sessions WHERE id=?",(session_id,)).fetchone()
        if row is None:
            if session_id is not None:
                raise HTTPException(404,"Capture session not found")
            return None
        return {**dict(row),"now":time.time()}

    def history_devices(self, session_id: int | None = None) -> list[dict]:
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")
            session=self._history_session(db,session_id)
            return history_devices(db,session) if session else []

    def device_history(self, device_key: str, window_seconds: int = 3600,
                       session_id: int | None = None, peer_address: int | None = None,
                       max_peers: int = 12) -> dict:
        try:
            parse_device_key(device_key)
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")
            session=self._history_session(db,session_id)
            end=float(session["ended_at"] if session and session["ended_at"] is not None else time.time())
            begin=retained_start(session) if session else end
            start=min(end,max(begin,end-window_seconds) if window_seconds else begin)
            result=device_history(db,session["id"] if session else -1,start,end,device_key,
                                  peer_address=peer_address,max_peers=max_peers)
            return {"session_id":session["id"] if session else None,"window_seconds":window_seconds,
                    "session":{k:v for k,v in session.items() if k!="now"} if session else None,**result}

    def network_health(self, window_seconds: int = 900, session_id: int | None = None,
                       quality_mode: str = "auto", change_threshold: int = 3,
                       retry_threshold_pct: float = 10.0, min_retry_frames: int = 20,
                       include_timeline: bool = False, timeline_devices: str | None = None,
                       timeline_bin_seconds: int = 0) -> dict:
        keys = []
        if timeline_devices:
            try:
                for key in timeline_devices.split(","):
                    epid,pan,address=parse_device_key(key.strip())
                    keys.append(f"{epid}:{pan:04x}:{address:04x}")
                keys = list(dict.fromkeys(keys))
                if len(keys) > 4:
                    raise ValueError("Select at most 4 timeline devices")
            except ValueError as exc:
                raise HTTPException(422,str(exc)) from exc
        with closing(open_db(self.db_path)) as db:
            db.execute("BEGIN")
            session=self._history_session(db,session_id)
            end=float(session["ended_at"] if session and session["ended_at"] is not None else time.time())
            begin=retained_start(session) if session else end
            start=min(end,max(begin,end-window_seconds) if window_seconds else begin)
            result=network_health(db,session["id"] if session else -1,start,end,quality_mode=quality_mode,
                                  change_threshold=change_threshold,retry_threshold_pct=retry_threshold_pct,
                                  min_retry_frames=min_retry_frames,include_timeline=include_timeline or bool(keys),
                                  timeline_device_keys=keys,timeline_bin_seconds=timeline_bin_seconds)
            return {"session_id":session["id"] if session else None,"window_seconds":window_seconds,
                    "session":{k:v for k,v in session.items() if k!="now"} if session else None,**result}

    def airtime(self, window_seconds: int = 60, session_id: int | None = None) -> dict:
        """Estimate channel occupancy from captured 2.4 GHz IEEE 802.15.4 frames.

        frame_length is treated as the captured PSDU length. Six PHY bytes
        (preamble, SFD and PHR) are added before converting at 250 kbit/s.
        Device attribution uses the source endpoint only, so a frame is never
        charged to both its source and destination.
        """
        window_seconds = max(10, min(int(window_seconds), 3600))
        session = self.latest_session()
        if session_id is None:
            if not session:
                return {"window_seconds": window_seconds, "total_airtime_ms": 0.0,
                        "total_utilization_pct": 0.0, "networks": [], "devices": []}
            session_id = session["id"]
        now = time.time()
        start = now-window_seconds
        if session and session["id"]==session_id and session["retained_from"] is not None:
            start=min(now,max(start,session["retained_from"]))
        duration_seconds=now-start
        rows = self._query(
            """SELECT timestamp,pan_id,epid,frame_length,src_device_key,src_name,src_status
               FROM packets WHERE session_id=? AND timestamp>=? AND timestamp<=?
                 AND frame_length IS NOT NULL AND frame_length>0
               ORDER BY timestamp""",
            (session_id, start, now),
        )
        network_totals: dict[tuple, dict] = {}
        device_totals: dict[str, dict] = {}
        total_ms = 0.0
        for row in rows:
            duration = frame_airtime_ms(row["frame_length"])
            total_ms += duration
            network_key = (row["epid"], row["pan_id"])
            network = network_totals.setdefault(network_key, {
                "epid": row["epid"], "pan_id": row["pan_id"],
                "packets": 0, "airtime_ms": 0.0,
            })
            network["packets"] += 1
            network["airtime_ms"] += duration
            key = row["src_device_key"] or "unresolved-source"
            device = device_totals.setdefault(key, {
                "device_key": row["src_device_key"], "name": row["src_name"],
                "status": row["src_status"], "packets": 0, "airtime_ms": 0.0,
            })
            device["packets"] += 1
            device["airtime_ms"] += duration

        def finalize(item: dict) -> dict:
            item["airtime_ms"] = round(item["airtime_ms"], 3)
            item["utilization_pct"] = round(item["airtime_ms"] / (duration_seconds * 1000) * 100, 4) if duration_seconds>0 else None
            return item

        networks = [finalize(x) for x in network_totals.values()]
        devices = [finalize(x) for x in device_totals.values()]
        networks.sort(key=lambda x: x["airtime_ms"], reverse=True)
        devices.sort(key=lambda x: x["airtime_ms"], reverse=True)
        return {
            "window_seconds": window_seconds,
            "window_end": now,
            "effective_window_seconds": round(duration_seconds,3),
            "total_airtime_ms": round(total_ms, 3),
            "total_utilization_pct": round(total_ms / (duration_seconds * 1000) * 100, 4) if duration_seconds>0 else None,
            "sampled_packets": len(rows),
            "networks": networks,
            "devices": devices,
        }

    def errors(self, session_id: int | None = None) -> dict:
        if session_id is None:
            session = self.latest_session()
            if not session:
                return {"malformed": 0, "truncated": 0, "expert": 0, "fcs_status_present": 0, "incorrect_fcs": 0}
            session_id = session["id"]
        rows = self._query(
            """SELECT SUM(is_malformed) AS malformed,SUM(is_truncated) AS truncated,
                      SUM(has_expert_info) AS expert,
                      SUM(CASE WHEN fcs_status IS NOT NULL AND fcs_status!='' THEN 1 ELSE 0 END) AS fcs_status_present,
                      SUM(CASE WHEN lower(trim(COALESCE(fcs_status,''))) IN
                          ('false','0','bad','invalid','incorrect') THEN 1 ELSE 0 END) AS incorrect_fcs
               FROM packets WHERE session_id=?""", (session_id,)
        )
        return {k: (v or 0) for k, v in rows[0].items()}


def create_app(db_path: str | Path = "data/zigbee_monitor.sqlite3", poll_interval: float = 0.5,
               alerts_config: str | Path | None = None, alerts_database: str | Path | None = None,
               enable_alert_monitor: bool = True, mqtt_config: str | Path | None = None,
               same_origin: bool | None = None, capture_dir: str | Path | None = None,
               retention_config: str | Path | None = None,
               manufacturers_path: str | Path | None = None) -> FastAPI:
    if same_origin is None:
        same_origin = os.getenv("ZIGBEE_SAME_ORIGIN", "0") == "1"
    repo = DashboardRepository(Path(db_path))
    config_path = Path(alerts_config) if alerts_config is not None else Path(__file__).resolve().parent.parent/"config"/"alerts.json"
    alert_path = Path(alerts_database) if alerts_database is not None else repo.db_path.with_name(repo.db_path.stem+"_alerts.sqlite3")
    if alert_path.resolve()==repo.db_path.resolve() or (alert_path.exists() and repo.db_path.exists() and alert_path.samefile(repo.db_path)):
        raise ValueError("Alert database must be separate from capture database")
    pcap_dir=Path(capture_dir) if capture_dir is not None else repo.db_path.parent/"captures"
    retention_path=Path(retention_config) if retention_config is not None else Path(__file__).resolve().parent.parent/"config"/"retention.json"
    store = AlertStore(alert_path)
    manuf_path=Path(manufacturers_path) if manufacturers_path is not None else Path(__file__).resolve().parent.parent/"config"/"ieee_manufacturers.txt"
    monitor = AlertMonitor(repo.db_path,store,config_path)
    mqtt_path=Path(mqtt_config) if mqtt_config is not None else Path(__file__).resolve().parent.parent/"config"/"mqtt.json"
    publisher=MQTTPublisher(store,mqtt_path,required=mqtt_config is not None)
    @asynccontextmanager
    async def lifespan(app):
        stop=asyncio.Event()
        tasks=[]
        if enable_alert_monitor:
            tasks.append(asyncio.create_task(monitor.run(stop)))
        if publisher.enabled:
            tasks.append(asyncio.create_task(publisher.run(stop)))
        try:
            yield
        finally:
            stop.set()
            if tasks:
                await asyncio.gather(*tasks)
    app = FastAPI(title="Zigbee Monitor API", version="1.0.0", lifespan=lifespan)
    app.state.alert_store = store
    app.state.alert_monitor = monitor
    app.state.mqtt_publisher = publisher
    app.state.repository = repo
    app.state.poll_interval = max(0.2, poll_interval)
    if not same_origin:
        app.add_middleware(
            CORSMiddleware, allow_origins=["*"], allow_credentials=False,
            allow_methods=["GET"], allow_headers=["*"],
        )

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(OSError)
    async def unavailable(_request, exc):
        logging.getLogger("uvicorn.error").warning("Dashboard data unavailable: %s", exc)
        return JSONResponse(status_code=503, content={"detail": "Dashboard data is temporarily unavailable"})

    @app.get("/healthz", include_in_schema=False)
    def liveness():
        return {"ok": True}

    @app.get("/readyz", include_in_schema=False)
    def readiness():
        # A stopped capture is still readable. This is data readiness, not
        # proof of live RF traffic or successful alert delivery.
        try:
            with closing(open_db(repo.db_path)) as db:
                db.execute("SELECT id FROM capture_sessions LIMIT 1").fetchone()
                db.execute("SELECT id FROM packets LIMIT 1").fetchone()
        except (OSError, sqlite3.Error):
            raise HTTPException(503, "Capture database is not ready")
        return {"ok": True}

    @app.get("/api/health")
    def health():
        readiness()
        return {"ok": True, "database": str(repo.db_path), "status": repo.status()}

    @app.get("/api/status")
    def status():
        return repo.status()

    @app.get("/api/networks")
    def networks():
        snap = repo.snapshot()
        return snap["networks"]

    @app.get("/api/devices")
    def devices(limit: int = Query(100, ge=1, le=1000)):
        return repo.devices(limit)

    @app.get("/api/foreign-devices")
    def foreign_devices_endpoint(window_seconds: int = Query(3600,ge=60,le=MAX_WINDOW_SECONDS),
                                 channel: int | None = Query(None,ge=11,le=26),
                                 pan_id: int | None = Query(None,ge=0,le=65534),
                                 search: str = Query("",max_length=128),
                                 limit: int = Query(1000,ge=1,le=1000),
                                 offset: int = Query(0,ge=0,le=1000000)):
        try:
            with closing(open_db(repo.db_path)) as db:
                db.execute("BEGIN")
                return foreign_devices(db,window_seconds,channel,pan_id,search,limit,offset,
                                       time.time(),manuf_path)
        except ValueError as exc:
            raise HTTPException(422,str(exc))

    @app.get("/api/packets")
    def packets(limit: int = Query(100, ge=1, le=1000), after_id: int | None = None):
        session = repo.latest_session()
        return repo.packets(limit, session["id"], after_id) if session else []

    @app.get("/api/device-messages")
    def device_messages(device_key: str = Query(..., min_length=1, max_length=128),
                        window_seconds: int = Query(300, ge=0, le=MAX_WINDOW_SECONDS)):
        return repo.device_messages(device_key, window_seconds)

    @app.get("/api/communication")
    def communication(window_seconds: int = Query(300, ge=0, le=MAX_WINDOW_SECONDS),
                      network_id: str | None = Query(None, max_length=128),
                      focus: str | None = Query(None, max_length=128),
                      message_type: str | None = Query(None, max_length=256),
                      include_broadcasts: bool = True,
                      min_packets: int = Query(1, ge=1, le=1000000),
                      max_links: int = Query(30, ge=1, le=100)):
        return repo.communication(window_seconds, network_id, focus, message_type,
                                  include_broadcasts, min_packets, max_links)

    @app.get("/api/topology")
    def topology(window_seconds: int = Query(900,ge=0,le=MAX_WINDOW_SECONDS),
                 network_id: str | None = Query(None,max_length=128),
                 focus: str | None = Query(None,max_length=128),
                 evidence: str = Query("all",pattern="^(all|observed|reported)$"),
                 max_links: int = Query(100,ge=1,le=200),
                 device_types: str | None = Query(None,max_length=64),
                 device_match: str = Query("any",pattern="^(any|both)$"),
                 quality_mode: str = Query("auto",pattern="^(auto|cost|neighbor_lqi|sniffer_lqi|network)$"),
                 quality_band: str = Query("all",pattern="^(all|good|moderate|poor|unknown)$"),
                 per_network: bool = False):
        types = tuple(dict.fromkeys(t.strip() for t in device_types.split(","))) if device_types else ()
        if not set(types) <= {"coordinator", "router", "end_device", "unknown"}:
            raise HTTPException(422, "Invalid device_types: use coordinator, router, end_device, unknown")
        return repo.topology(window_seconds,network_id,focus,evidence,max_links,
                             types,device_match,quality_mode,quality_band,per_network)

    @app.get("/api/activity-history")
    def activity_history_endpoint(window_seconds: int = Query(3600,ge=60,le=MAX_WINDOW_SECONDS),
                                 channel: int | None = Query(None,ge=11,le=26),
                                 scope: str = Query("coordinator",pattern="^(coordinator|device)$"),
                                 network_id: str | None = Query(None,pattern="^[0-9a-f]{16}$"),
                                 keys: str = Query("",max_length=512),
                                 search: str = Query("",max_length=128),
                                 limit: int = Query(200,ge=1,le=1000),
                                 offset: int = Query(0,ge=0,le=1000000)):
        try:
            with closing(open_db(repo.db_path)) as db:
                db.execute("BEGIN")
                return activity_history(db,window_seconds,channel,scope,network_id,
                                        tuple(k for k in keys.split(",") if k),search,limit,offset,time.time())
        except ValueError as exc:
            raise HTTPException(422,str(exc))

    @app.get("/api/traffic-patterns")
    def traffic_patterns_endpoint(window_seconds: int = Query(3600,ge=60,le=MAX_WINDOW_SECONDS),
                                 channel: int | None = Query(None,ge=11,le=26),
                                 network_id: str | None = Query(None,pattern="^[0-9a-f]{16}$"),
                                 attribution: str = Query("source",pattern="^(source|mac)$"),
                                 rank_by: str = Query("packets",pattern="^(packets|bytes|airtime)$"),
                                 limit: int = Query(25,ge=1,le=100),
                                 timezone: str = Query("UTC",min_length=1,max_length=96)):
        try:
            with closing(open_db(repo.db_path)) as db:
                db.execute("BEGIN")
                return traffic_patterns(db,window_seconds,channel,network_id,attribution,rank_by,limit,timezone,time.time())
        except ValueError as exc:
            raise HTTPException(422,str(exc))

    @app.get("/api/alert-history")
    def alert_history_endpoint(window_seconds: int = Query(86400,ge=60,le=MAX_INCIDENT_WINDOW),
                               scope: str = Query("all",pattern="^(all|channel|network|device)$"),
                               metric: str | None = Query(None,max_length=64),
                               outcome: str = Query("all",pattern="^(all|active|recovered|closed)$"),
                               network_id: str | None = Query(None,pattern="^[0-9a-f]{16}$"),
                               search: str = Query("",max_length=128),
                               limit: int = Query(200,ge=1,le=1000),
                               offset: int = Query(0,ge=0,le=1000000)):
        return incident_history(alert_path,window_seconds,scope,metric,outcome,network_id,
                                search,limit,offset,time.time())

    @app.get("/api/traffic-history")
    def traffic_history_endpoint(window_seconds: int = Query(3600,ge=60,le=MAX_WINDOW_SECONDS),
                                 channel: int | None = Query(None,ge=11,le=26)):
        return repo.traffic_history(window_seconds,channel)

    @app.get("/api/history/sessions")
    def history_sessions(limit: int = Query(100,ge=1,le=500)):
        return repo.history_sessions(limit)

    @app.get("/api/history/devices")
    def history_device_options(session_id: int | None = Query(None,ge=1)):
        return repo.history_devices(session_id)

    @app.get("/api/device-history")
    def device_history_endpoint(device_key: str = Query(...,min_length=1,max_length=128),
                                window_seconds: int = Query(3600,ge=0,le=MAX_WINDOW_SECONDS),
                                session_id: int | None = Query(None,ge=1),
                                peer_address: int | None = Query(None,ge=0,le=65527),
                                max_peers: int = Query(12,ge=1,le=30)):
        return repo.device_history(device_key,window_seconds,session_id,peer_address,max_peers)

    @app.get("/api/network-health")
    def network_health_endpoint(window_seconds: int = Query(900,ge=0,le=MAX_WINDOW_SECONDS),
                                session_id: int | None = Query(None,ge=1),
                                quality_mode: str = Query("auto",pattern="^(auto|cost|neighbor_lqi)$"),
                                change_threshold: int = Query(3,ge=1,le=10000),
                                retry_threshold_pct: float = Query(10.0,gt=0,le=100),
                                min_retry_frames: int = Query(20,ge=1,le=100000),
                                include_timeline: bool = Query(False),
                                timeline_devices: str | None = Query(None,max_length=512),
                                timeline_bin_seconds: int = Query(0,ge=0,le=86400)):
        return repo.network_health(window_seconds,session_id,quality_mode,
                                   change_threshold,retry_threshold_pct,min_retry_frames,
                                   include_timeline,timeline_devices,timeline_bin_seconds)

    @app.get("/api/airtime")
    def airtime(window_seconds: int = Query(60, ge=10, le=3600)):
        return repo.airtime(window_seconds)

    @app.get("/api/storage")
    def storage():
        return storage_status(repo.db_path,alert_path,pcap_dir,retention_path,retention_config is not None)

    @app.get("/api/device-monitoring")
    def device_monitoring():
        try:
            cfg=read_config(config_path)
        except (OSError,ValueError):
            raise HTTPException(503,"Device monitoring configuration is invalid")
        result=read_activity(repo.db_path,cfg["device_monitoring"],time.time())
        result["alerts_enabled"]=cfg["enabled"] and enable_alert_monitor
        return result

    @app.get("/api/battery-history")
    def device_battery_history(device_key: str, session_id: int | None = None,
                               limit: int = Query(500,ge=1,le=5000),
                               window_seconds: int = Query(0,ge=0,le=MAX_WINDOW_SECONDS)):
        end=time.time()
        start=end-window_seconds if window_seconds else None
        if not KEY.fullmatch(device_key):
            raise HTTPException(422,"Expected EPID:IEEE or EPID:PAN:NWK")
        if not repo.db_path.exists():
            return {"device_key":device_key,"events":[]}
        with closing(open_db(repo.db_path)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='capture_sessions'").fetchone():
                return {"device_key":device_key,"events":[]}
            if session_id is None:
                row=db.execute("SELECT MAX(id) FROM capture_sessions").fetchone()
                session_id=row[0]
            events=battery_history(db,device_key,session_id,limit+1,start=start,end=end if window_seconds else None)
        return {"device_key":device_key,"events":events[-limit:],"truncated":len(events)>limit,
                "window_start":start,"window_end":end,"window_seconds":window_seconds}

    @app.get("/api/alerts")
    def alerts(limit: int = Query(100,ge=1,le=500)):
        result=store.view(limit)
        result["monitor"]["config_path"]=str(config_path)
        result["monitor"]["database_path"]=str(alert_path)
        result["mqtt"]=publisher.status()
        if not enable_alert_monitor:
            result["monitor"]["status"]="disabled"
        return result

    @app.get("/api/errors")
    def errors():
        return repo.errors()

    @app.get("/api/snapshot")
    def snapshot():
        return repo.snapshot()

    @app.websocket("/ws/live")
    async def live(websocket: WebSocket):
        if same_origin:
            origin = websocket.headers.get("origin")
            if origin is not None:
                try:
                    parsed = urlsplit(origin)
                    allowed = parsed.scheme in ("http", "https") and parsed.netloc.lower() == websocket.headers.get("host", "").lower() and not (parsed.path or parsed.query or parsed.fragment or parsed.username)
                except ValueError:
                    allowed = False
                if not allowed:
                    await websocket.close(code=1008)
                    return
        await websocket.accept()
        last_id = 0
        last_snapshot = 0.0
        try:
            # Initial state gives clients a consistent starting point.
            snap = await asyncio.to_thread(repo.snapshot)
            await websocket.send_json(snap)
            recent = snap.get("recent_packets", [])
            if recent:
                last_id = max(p["id"] for p in recent)
            while True:
                await asyncio.sleep(app.state.poll_interval)
                session = await asyncio.to_thread(repo.latest_session)
                if session:
                    new_packets = await asyncio.to_thread(repo.packets, 250, session["id"], last_id)
                    if new_packets:
                        for packet in reversed(new_packets):
                            await websocket.send_json({"type": "packet", "packet": packet})
                        last_id = max(p["id"] for p in new_packets)
                now = time.monotonic()
                if now - last_snapshot >= 2.0:
                    current = await asyncio.to_thread(repo.status)
                    await websocket.send_json({"type": "status", "status": current})
                    last_snapshot = now
        except WebSocketDisconnect:
            return
        except (sqlite3.Error, OSError) as exc:
            try:
                logging.getLogger("uvicorn.error").warning("Live data unavailable: %s", exc)
                await websocket.send_json({"type": "error", "message": "Live data temporarily unavailable"})
                await websocket.close(code=1011)
            except Exception:
                pass

    return app


def main():
    parser = argparse.ArgumentParser(description="Zigbee Monitor FastAPI/WebSocket dashboard API")
    parser.add_argument("--database", type=Path, default=Path("data/zigbee_monitor.sqlite3"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--poll-interval", type=float, default=0.5)
    parser.add_argument("--alerts-config", type=Path, help="Alert rule JSON file (default: config/alerts.json)")
    parser.add_argument("--alerts-database", type=Path, help="Separate alert SQLite database (default: next to capture DB)")
    parser.add_argument("--no-access-log", action="store_true", help="Disable Uvicorn request logging (reverse proxy logs requests without query strings)")
    parser.add_argument("--mqtt-config", type=Path, help="MQTT publisher JSON (default: config/mqtt.json, optional)")
    parser.add_argument("--capture-dir",type=Path,help="Directory to measure PCAP files (default: captures next to DB)")
    parser.add_argument("--retention-config",type=Path,help="Retention JSON file used for comparison (default: config/retention.json)")
    parser.add_argument("--manufacturers-file",type=Path,help="Optional offline Wireshark manuf listing; defaults to config/ieee_manufacturers.txt")
    args = parser.parse_args()
    import uvicorn
    uvicorn.run(create_app(args.database, args.poll_interval, args.alerts_config, args.alerts_database, mqtt_config=args.mqtt_config,capture_dir=args.capture_dir,retention_config=args.retention_config,manufacturers_path=args.manufacturers_file), host=args.host, port=args.port, workers=1, timeout_graceful_shutdown=15, access_log=not args.no_access_log)


app = create_app()
if __name__ == "__main__":
    main()
