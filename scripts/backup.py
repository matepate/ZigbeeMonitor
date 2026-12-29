#!/usr/bin/env python3
"""Private, consistent online backups of the two Zigbee SQLite databases."""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3


def backup_database(source: Path, destination: Path) -> dict:
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro", uri=True, timeout=10)) as src:
        with closing(sqlite3.connect(destination)) as dst:
            src.backup(dst, pages=512, sleep=.05)
            # Convert the snapshot to a self-contained file (no WAL sidecars).
            mode = dst.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if mode != "delete" or dst.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError(f"Backup integrity check failed for {source.name}")
    digest=hashlib.sha256()
    with destination.open("rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            digest.update(chunk)
    return {"file":destination.name, "bytes":destination.stat().st_size,"sha256":digest.hexdigest()}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("data/zigbee_monitor.sqlite3"))
    parser.add_argument("--alerts-database", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("backups"))
    args=parser.parse_args()
    os.umask(0o077)
    alerts=args.alerts_database or args.database.with_name(args.database.stem+"_alerts.sqlite3")
    if args.database.name == alerts.name:
        parser.error("Capture and alert backup filenames must differ")
    if not args.database.is_file():
        parser.error(f"Capture database not found: {args.database}")
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    args.output_dir.mkdir(parents=True,exist_ok=True)
    target=args.output_dir/f"zigbee_{stamp}"
    target.mkdir(mode=0o700)
    try:
        entries=[backup_database(args.database,target/args.database.name)]
        if alerts.is_file():
            entries.append(backup_database(alerts,target/alerts.name))
        else:
            print("Note: no alert database found; capture database only.")
        (target/"manifest.json").write_text(json.dumps({"created_utc":stamp,"files":entries},indent=2)+"\n")
    except BaseException:
        shutil.rmtree(target)
        raise
    print(f"Backups verified and saved: {target}")


if __name__=="__main__":
    main()
