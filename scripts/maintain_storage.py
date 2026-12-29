#!/usr/bin/env python3
"""Offline retention and optional one-time incremental-vacuum migration."""
from __future__ import annotations
import argparse
from contextlib import ExitStack, closing
from pathlib import Path
import shutil
import sqlite3
import sys
import os

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.capture import capture_lock
from backend.retention import load_policy, prune_database, prune_pcaps, page_usage, ensure_schema, MIB


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("data/zigbee_monitor.sqlite3"))
    parser.add_argument("--output-dir", type=Path, default=Path("data/captures"))
    parser.add_argument("--retention-config", type=Path, default=Path("config/retention.json"))
    parser.add_argument("--compact", action="store_true", help="Rebuild capture DB and enable incremental vacuum. Stop API and capture, back up first.")
    args=parser.parse_args()
    policy=load_policy(args.retention_config,required=True)
    if not policy["enabled"] and not args.compact:
        parser.error("Policy disabled; set enabled=true to apply deletion, or explicitly use --compact")
    os.umask(0o077)
    with ExitStack() as stack:
        stack.enter_context(capture_lock(args.database))
        if args.output_dir.is_dir():
            stack.enter_context(capture_lock(args.output_dir / ".pcap-retention"))
        # Verify the named DB before any deletion; never open the alert DB.
        db=None
        if args.database.exists():
            db=stack.enter_context(closing(sqlite3.connect(args.database.resolve().as_uri()+"?mode=rw",uri=True,timeout=2)))
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"packets","capture_sessions","topology_device_names","topology_device_types"} <= tables:
                parser.error("Not a Zigbee capture database")
        if policy["enabled"]:
            n, freed=prune_pcaps(args.output_dir,policy["pcap"])
            print(f"Removed {n} closed PCAP files, {freed/MIB:.2f} MiB.")
            if db is not None:
                ensure_schema(db)
                removed=sessions=0
                while True:
                    n,s=prune_database(db,policy["database"])
                    removed+=n
                    sessions+=s
                    if not n and not s:
                        break
                print(f"Removed {removed} packet rows and {sessions} closed empty sessions.")
        if args.compact:
            if db is None:
                parser.error("No capture database to compact")
            if shutil.disk_usage(args.database.parent).free < 2*args.database.stat().st_size:
                parser.error("Insufficient temporary disk space for VACUUM (reserve at least twice DB size)")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0]!="delete":
                parser.error("Stop the API and all SQLite readers before compacting.")
            try:
                db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                db.execute("VACUUM")
                if db.execute("PRAGMA auto_vacuum").fetchone()[0]!=2:
                    raise RuntimeError("Incremental vacuum conversion failed")
            finally:
                db.execute("PRAGMA journal_mode=WAL")
        if db is not None:
            used,physical,free=page_usage(db)
            print(f"Capture DB: {used/MIB:.2f} MiB in use, {physical/MIB:.2f} MiB allocated, {free} reusable pages.")
            if db.execute("PRAGMA auto_vacuum").fetchone()[0]==0:
                print("Legacy DB: freed pages are reused, but the file does not shrink. Use --compact offline.")
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (OSError,ValueError,RuntimeError,sqlite3.Error) as exc:
        print(f"ERROR: {exc}",file=sys.stderr)
        raise SystemExit(2)
