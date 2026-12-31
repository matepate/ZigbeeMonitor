"""Opt-in bounded packet/PCAP retention, owned by the single capture writer."""
from __future__ import annotations

import copy
import json
import math
import re
import shutil
import sqlite3
import stat
import struct
import threading
import time
from pathlib import Path

MIB = 1024 * 1024
DEFAULT = {
    "enabled": False,
    "check_interval_seconds": 30,
    "minimum_free_mib": 256,
    "pcap": {
        "enabled": True,
        "max_age_days": 7,
        "max_total_mib": 2048,
        "rotate_mib": 64,
        "rotate_minutes": 60,
    },
    "database": {
        "max_age_days": 30,
        "max_rows": 1000000,
        "max_size_mib": 1024,
    },
}
# Only the automatically generated filenames from this and earlier releases.
MANAGED = re.compile(r"zigbee_\d{8}_\d{6}(?:_\d{6})?_ch(?:1[1-9]|2[0-6])(?:\.part\d{6,})?\.pcap\Z")
MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
          b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def load_policy(path: Path, *, required=False) -> dict:
    if not path.exists():
        if required:
            raise FileNotFoundError(f"Retention configuration not found: {path}")
        return copy.deepcopy(DEFAULT)
    raw = json.loads(path.read_text(encoding="utf-8"))
    return validate_policy(raw)


def validate_policy(raw: dict) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(DEFAULT):
        raise ValueError("Invalid/unknown retention configuration keys")
    cfg = copy.deepcopy(DEFAULT)
    for k, v in raw.items():
        if k in ("pcap", "database"):
            if not isinstance(v, dict) or set(v) - set(cfg[k]):
                raise ValueError(f"Invalid/unknown retention.{k} keys")
            cfg[k].update(v)
        else:
            cfg[k] = v
    for v in (cfg["enabled"], cfg["pcap"]["enabled"]):
        if type(v) is not bool:
            raise ValueError("Retention enabled settings must be booleans")
    for section, keys in [
        (cfg, ("check_interval_seconds", "minimum_free_mib")),
        (cfg["pcap"], ("max_age_days","max_total_mib","rotate_mib","rotate_minutes")),
        (cfg["database"], ("max_age_days","max_rows","max_size_mib")),
    ]:
        for key in keys:
            v = section[key]
            if type(v) is not int or not 0 <= v <= 2_147_483_647:
                raise ValueError(f"Retention {key} must be a nonnegative integer")
    if not 1 <= cfg["check_interval_seconds"] <= 3600:
        raise ValueError("check_interval_seconds must be 1..3600")
    p = cfg["pcap"]
    if cfg["enabled"] and p["enabled"]:
        if p["max_total_mib"] and (not p["rotate_mib"] or p["rotate_mib"] > p["max_total_mib"]):
            raise ValueError("PCAP rotate_mib must be positive and <= max_total_mib when a quota is configured")
        if p["max_age_days"] and not (p["rotate_minutes"] or p["rotate_mib"]):
            raise ValueError("PCAP age retention requires rotation")
    return cfg


def prune_pcaps(directory: Path, policy: dict, active: Path | None = None, now=None) -> tuple[int,int]:
    """Oldest closed generated files first. Never follow symlinks or recurse."""
    now = time.time() if now is None else now
    entries = []
    if not directory.is_dir():
        return (0,0)
    for path in directory.iterdir():
        if not MANAGED.fullmatch(path.name):
            continue
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            entries.append((st.st_mtime, path.name, path, st.st_size))
    entries.sort()
    size = sum(e[3] for e in entries)
    n = freed = 0
    age = policy["max_age_days"] * 86400
    limit = policy["max_total_mib"] * MIB
    for mtime, _, path, length in entries:
        if active is not None and path == active:
            continue
        if (age and mtime < now-age) or (limit and size > limit):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            size -= length
            n += 1
            freed += length
    return n, freed


class PcapRecorder:
    """Rotate classic PCAP at record boundaries; forward original stream separately."""
    def __init__(self, path: Path, policy: dict, log, *, rotate: bool):
        self.base = path
        self.policy = policy
        self.log = log
        self.rotate = rotate
        self.guard = threading.Lock()
        self.part = 0
        self.path = path
        self.handle = path.open("xb")
        self.opened = time.monotonic()
        self.size = 0
        self.header = None
        self.buffer = bytearray()
        self.byte_order = None
        self.snaplen = 0

    def _prune(self):
        if self.rotate:
            n, size = prune_pcaps(self.base.parent, self.policy, self.path)
            if n:
                self.log(f"Retention: removed {n} closed PCAP(s), {size/MIB:.2f} MiB")

    def prune(self):
        with self.guard:
            self._prune()

    def _next_part(self):
        self.handle.close()
        self.part += 1
        self.path = self.base.with_name(f"{self.base.stem}.part{self.part:06d}.pcap")
        self.handle = self.path.open("xb")
        self.handle.write(self.header)
        self.handle.flush()
        self.size = len(self.header)
        self.opened = time.monotonic()
        self.log(f"Rotated PCAP: {self.path}")
        self._prune()

    def write(self, chunk: bytes):
        with self.guard:
            if not self.rotate:
                self.handle.write(chunk)
                self.handle.flush()
                return
            self.buffer.extend(chunk)
            if self.header is None:
                if len(self.buffer) < 24:
                    return
                self.header = bytes(self.buffer[:24])
                del self.buffer[:24]
                self.byte_order = MAGICS.get(self.header[:4])
                if self.byte_order is None:
                    raise ValueError("PCAP rotation requires classic PCAP (whsniff), not PCAPNG or another format")
                major, minor = struct.unpack_from(self.byte_order+"HH", self.header,4)
                self.snaplen = struct.unpack_from(self.byte_order+"I", self.header,16)[0]
                if (major,minor)!=(2,4) or not 0 < self.snaplen <= 16*MIB:
                    raise ValueError("Unexpected PCAP header")
                self.handle.write(self.header)
                self.size = 24
            while len(self.buffer) >= 16:
                included = struct.unpack_from(self.byte_order+"I",self.buffer,8)[0]
                if included > self.snaplen or included > 16*MIB:
                    raise ValueError("Invalid PCAP record length")
                length = 16+included
                if len(self.buffer)<length:
                    break
                byte_limit = self.policy["rotate_mib"]*MIB
                time_limit = self.policy["rotate_minutes"]*60
                if self.size > 24 and ((byte_limit and self.size+length>byte_limit) or
                     (time_limit and time.monotonic()-self.opened>=time_limit)):
                    self._next_part()
                self.handle.write(self.buffer[:length])
                del self.buffer[:length]
                self.size += length
            self.handle.flush()

    def close(self):
        with self.guard:
            if not self.handle.closed:
                self.handle.close()
            if self.rotate and self.buffer:
                self.log("PCAP ended with a partial record/header; incomplete bytes not saved.")
            if self.rotate:
                self.path = None
                self._prune()


def ensure_schema(db: sqlite3.Connection):
    if "retained_from" not in {r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}:
        db.execute("ALTER TABLE capture_sessions ADD COLUMN retained_from REAL")
    db.execute("CREATE TABLE IF NOT EXISTS capture_retention_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)")
    db.commit()


def retained_column(db):
    return "retained_from" if "retained_from" in {r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")} else "NULL AS retained_from"


def retained_start(session):
    return max(float(session["started_at"]), float(session["retained_from"] or session["started_at"]))


def page_usage(db):
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    free = db.execute("PRAGMA freelist_count").fetchone()[0]
    return (pages-free)*page_size, pages*page_size, free


def prune_database(db, policy: dict, *, now=None, batches=12, batch_size=1000):
    """Prune only capture tables. Persist a packet ID watermark before deletes.
    Bounded commits keep the write-lock interval and WAL bursts manageable.
    """
    now = time.time() if now is None else now
    age = policy["max_age_days"]*86400
    size_limit = policy["max_size_mib"]*MIB
    rows_limit = policy["max_rows"]
    cutoff = now-age if age else None
    has_battery=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='battery_events'").fetchone()
    if has_battery:
        # Keep normalized telemetry under the same age policy, and an
        # independent row ceiling. Learned/current compact state is exempt.
        battery_count=db.execute("SELECT COUNT(*) FROM battery_events").fetchone()[0] if rows_limit else 0
        for _ in range(batches):
            excess=max(0,battery_count-rows_limit) if rows_limit else 0
            if excess:
                candidates=db.execute("SELECT id FROM battery_events ORDER BY timestamp,id LIMIT ?",(min(batch_size,excess),)).fetchall()
            elif cutoff is not None:
                candidates=db.execute("SELECT id FROM battery_events WHERE timestamp<? ORDER BY timestamp,id LIMIT ?",(cutoff,batch_size)).fetchall()
            else:
                break
            if not candidates:
                break
            with db:
                db.executemany("DELETE FROM battery_events WHERE id=?",candidates)
            battery_count-=len(candidates)
    count = db.execute("SELECT COUNT(*) FROM packets").fetchone()[0] if rows_limit else 0
    removed = sessions = 0
    for _ in range(batches):
        count_excess = max(0,count-rows_limit) if rows_limit else 0
        size_excess = bool(size_limit and page_usage(db)[0]>size_limit)
        if count_excess or size_excess:
            # Size is a soft budget on allocated in-use pages, not an exact
            # per-packet estimate. Delete oldest in batches until below target.
            limit = batch_size if size_excess else min(batch_size,count_excess)
            candidates = db.execute("SELECT id,session_id,timestamp FROM packets ORDER BY timestamp,id LIMIT ?",(limit,)).fetchall()
        elif cutoff is not None:
            candidates = db.execute("SELECT id,session_id,timestamp FROM packets WHERE timestamp<? ORDER BY timestamp,id LIMIT ?",(cutoff,batch_size)).fetchall()
        else:
            break
        if not candidates:
            break
        latest_id = db.execute("SELECT COALESCE(MAX(id),0) FROM packets").fetchone()[0]
        with db:
            db.execute("INSERT INTO capture_retention_meta VALUES ('packet_highwater',?) ON CONFLICT(key) DO UPDATE SET value=MAX(value,excluded.value)",(latest_id,))
            bounds = {}
            for ident,sid,ts in candidates:
                bounds[sid] = max(bounds.get(sid, -math.inf), ts)
            db.executemany("DELETE FROM packets WHERE id=?",((r[0],) for r in candidates))
            db.executemany("""UPDATE capture_sessions SET retained_from=MAX(COALESCE(retained_from,started_at),?)
                              WHERE id=?""",((math.nextafter(ts,math.inf),sid) for sid,ts in bounds.items()))
        count -= len(candidates)
        removed += len(candidates)
    if has_battery and size_limit:
        for _ in range(batches):
            if page_usage(db)[0]<=size_limit:
                break
            candidates=db.execute("SELECT id FROM battery_events ORDER BY timestamp,id LIMIT ?",(batch_size,)).fetchall()
            if not candidates:
                break
            with db:
                db.executemany("DELETE FROM battery_events WHERE id=?",candidates)
    # Delete empty closed sessions (and their map/type snapshots) only when
    # their history was actually pruned, or age policy expired the session.
    # Preserve latest session, even if it is stopped and contains zero frames.
    if cutoff is not None or removed or size_limit or rows_limit:
        with db:
            stale = db.execute("""SELECT id FROM capture_sessions WHERE id != (SELECT MAX(id) FROM capture_sessions)
                AND ended_at IS NOT NULL AND (retained_from IS NOT NULL OR (? IS NOT NULL AND ended_at<?))
                AND NOT EXISTS (SELECT 1 FROM packets WHERE session_id=capture_sessions.id)
                LIMIT ?""",(cutoff,cutoff,batch_size)).fetchall()
            has_identity_inventory=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='activity_identity_inventory'").fetchone()
            for (sid,) in stale:
                db.execute("DELETE FROM topology_device_names WHERE session_id=?",(sid,))
                db.execute("DELETE FROM topology_device_types WHERE session_id=?",(sid,))
                if has_identity_inventory:
                    db.execute("DELETE FROM activity_identity_inventory WHERE session_id=?",(sid,))
                db.execute("DELETE FROM capture_sessions WHERE id=?",(sid,))
            sessions = len(stale)
    # Smaller incremental vacuum transactions; WAL truncation is attempted
    # only if there are no outstanding readers. Legacy databases reuse pages
    # until the documented offline compaction enables incremental vacuum.
    if db.execute("PRAGMA auto_vacuum").fetchone()[0]==2:
        if page_usage(db)[2]:
            db.execute("PRAGMA incremental_vacuum(2048)").fetchall()
            db.commit()
    checkpoint = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
    if checkpoint and checkpoint[1]==checkpoint[2] and checkpoint[1]>0:
        # Don't block the ingestion thread waiting for an API reader.
        old_timeout=db.execute("PRAGMA busy_timeout").fetchone()[0]
        try:
            db.execute("PRAGMA busy_timeout=0")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        finally:
            db.execute(f"PRAGMA busy_timeout={old_timeout}")
    return removed,sessions


def check_free(paths, minimum_mib):
    if not minimum_mib:
        return
    for path in paths:
        path = Path(path)
        while not path.exists():
            if path.parent == path:
                break
            path = path.parent
        free=shutil.disk_usage(path).free
        if free < minimum_mib*MIB:
            raise RuntimeError(f"Disk reserve breached at {path}: {free/MIB:.0f} MiB free, minimum {minimum_mib} MiB. Capture stopped to protect storage.")
