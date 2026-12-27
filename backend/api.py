#!/usr/bin/env python3
"""Read-only FastAPI/WebSocket API for the Zigbee monitor SQLite database.

The capture supervisor remains the only owner of whsniff. This API tails the
SQLite WAL database and never starts or controls a capture process.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware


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
        with open_db(self.db_path) as db:
            return [dict(r) for r in db.execute(sql, params).fetchall()]

    def latest_session(self) -> dict | None:
        rows = self._query(
            """SELECT id,started_at,ended_at,channel,pcap_path,device_map_path
               FROM capture_sessions ORDER BY id DESC LIMIT 1"""
        )
        return rows[0] if rows else None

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
                      SUM(CASE WHEN fcs_status IS NOT NULL AND fcs_status!='' THEN 1 ELSE 0 END) AS fcs_status_present
               FROM packets WHERE session_id=?""", (sid,)
        )
        stats = rows[0]
        return {
            "capture": "running" if session["ended_at"] is None else "stopped",
            "session": session,
            **stats,
            "server_time": time.time(),
        }

    def snapshot(self) -> dict:
        session = self.latest_session()
        if not session:
            return {"type": "snapshot", "status": self.status(), "networks": [], "devices": [], "recent_packets": []}
        sid = session["id"]
        networks = self._query(
            """SELECT pan_id,epid,COUNT(*) AS packets,MAX(timestamp) AS last_seen
               FROM packets WHERE session_id=? GROUP BY pan_id,epid
               ORDER BY packets DESC LIMIT 50""", (sid,)
        )
        devices = self.devices(100, sid)
        recent = self.packets(50, sid)
        return {
            "type": "snapshot", "status": self.status(),
            "networks": networks, "devices": devices, "recent_packets": recent,
        }

    def packets(self, limit: int = 100, session_id: int | None = None, after_id: int | None = None) -> list[dict]:
        where, params = [], []
        if session_id is not None:
            where.append("session_id=?"); params.append(session_id)
        if after_id is not None:
            where.append("id>?"); params.append(after_id)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        params.append(max(1, min(limit, 1000)))
        return self._query(
            f"""SELECT id,session_id,timestamp,frame_number,channel,pan_id,epid,
                       frame_length,protocols,nwk_frame_type,aps_cluster,zcl_cluster,
                       src_nwk,src_mac16,src_address_layer,src_device_key,src_status,src_name,
                       dst_nwk,dst_mac16,dst_address_layer,dst_device_key,dst_status,dst_name,
                       lqi,rssi,fcs_status,has_expert_info,is_truncated,is_malformed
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

    def errors(self, session_id: int | None = None) -> dict:
        if session_id is None:
            session = self.latest_session()
            if not session:
                return {"malformed": 0, "truncated": 0, "expert": 0, "fcs_status_present": 0}
            session_id = session["id"]
        rows = self._query(
            """SELECT SUM(is_malformed) AS malformed,SUM(is_truncated) AS truncated,
                      SUM(has_expert_info) AS expert,
                      SUM(CASE WHEN fcs_status IS NOT NULL AND fcs_status!='' THEN 1 ELSE 0 END) AS fcs_status_present
               FROM packets WHERE session_id=?""", (session_id,)
        )
        return {k: (v or 0) for k, v in rows[0].items()}


def create_app(db_path: str | Path = "data/zigbee_monitor.sqlite3", poll_interval: float = 0.5) -> FastAPI:
    repo = DashboardRepository(Path(db_path))
    app = FastAPI(title="Zigbee Monitor API", version="1.0.0")
    app.state.repository = repo
    app.state.poll_interval = max(0.2, poll_interval)
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_credentials=False,
        allow_methods=["GET"], allow_headers=["*"],
    )

    @app.get("/api/health")
    def health():
        try:
            return {"ok": True, "database": str(repo.db_path), "status": repo.status()}
        except (OSError, sqlite3.Error) as exc:
            raise HTTPException(status_code=503, detail=str(exc))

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

    @app.get("/api/packets")
    def packets(limit: int = Query(100, ge=1, le=1000), after_id: int | None = None):
        session = repo.latest_session()
        return repo.packets(limit, session["id"] if session else None, after_id)

    @app.get("/api/errors")
    def errors():
        return repo.errors()

    @app.get("/api/snapshot")
    def snapshot():
        return repo.snapshot()

    @app.websocket("/ws/live")
    async def live(websocket: WebSocket):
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
                await websocket.send_json({"type": "error", "message": str(exc)})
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
    args = parser.parse_args()
    import uvicorn
    uvicorn.run(create_app(args.database, args.poll_interval), host=args.host, port=args.port)


app = create_app()
if __name__ == "__main__":
    main()
