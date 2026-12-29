"""Read-only, lightweight physical storage and applied retention status."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import stat
import time

if __package__:
    from .retention import MANAGED, load_policy, page_usage
else:
    from retention import MANAGED, load_policy, page_usage


def file_size(path):
    try:
        s=path.stat()
        return s.st_size if stat.S_ISREG(s.st_mode) else 0
    except FileNotFoundError:
        return 0


def filesystem(path):
    original=Path(path)
    path=original
    while not path.exists():
        if path.parent==path:
            path=Path.cwd()
            break
        path=path.parent
    usage=shutil.disk_usage(path)
    # Free bytes available to this process (excludes reserved blocks).
    return {"path_exists":original.exists(),"device":str(path.stat().st_dev),"total_bytes":usage.total,
            "used_bytes":usage.used,"available_bytes":usage.free}


def sqlite_files(path):
    main=file_size(path); wal=file_size(Path(str(path)+"-wal")); shm=file_size(Path(str(path)+"-shm"))
    journal=file_size(Path(str(path)+"-journal"))
    return {"main_bytes":main,"wal_bytes":wal,"shm_bytes":shm,"journal_bytes":journal,
            "total_bytes":main+wal+shm+journal,"exists":path.exists()}


def storage_status(database,alert_database,capture_dir,config_path,required=False):
    """No mutation or directory creation, including before first capture."""
    dbpath=Path(database); alertpath=Path(alert_database); capture_dir=Path(capture_dir)
    policy=None; error=None
    try:
        policy=load_policy(Path(config_path),required=required)
    except (ValueError,OSError) as exc:
        error=str(exc)
    pcap={"file_count":0,"total_bytes":0,"managed_count":0,"managed_bytes":0,"unmanaged_count":0,
          "unmanaged_bytes":0,"directory_exists":capture_dir.is_dir(),"path":str(capture_dir)}
    if pcap["directory_exists"]:
        for path in capture_dir.iterdir():
            if path.suffix.lower() not in (".pcap",".pcapng"):
                continue
            try:
                st=path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            pcap["file_count"]+=1; pcap["total_bytes"]+=st.st_size
            managed=bool(MANAGED.fullmatch(path.name)) and st.st_nlink==1
            prefix="managed" if managed else "unmanaged"
            pcap[prefix+"_count"]+=1; pcap[prefix+"_bytes"]+=st.st_size
    data=sqlite_files(dbpath); data.update(path=str(dbpath),in_use_bytes=None,allocated_page_bytes=None,
                                          reusable_bytes=None,auto_vacuum=None)
    alerts=sqlite_files(alertpath)
    applied=None; session=None
    if data["exists"]:
        try:
            with closing(sqlite3.connect(dbpath.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                used,allocated,free=page_usage(db)
                data.update(in_use_bytes=used,allocated_page_bytes=allocated,reusable_bytes=allocated-used,
                            auto_vacuum=db.execute("PRAGMA auto_vacuum").fetchone()[0])
                columns={r[1] for r in db.execute("PRAGMA table_info(capture_sessions)")}
                if columns:
                    field="retention_settings" if "retention_settings" in columns else "NULL"
                    hb="heartbeat_at" if "heartbeat_at" in columns else "NULL"
                    row=db.execute(f"SELECT id,ended_at,{hb},{field} FROM capture_sessions ORDER BY id DESC LIMIT 1").fetchone()
                    if row:
                        live=row[1] is None and row[2] is not None and -5<=time.time()-row[2]<=30
                        session={"id":row[0],"live":live}
                        applied=json.loads(row[3]) if row[3] else None
        except (sqlite3.Error,ValueError):
            data["page_info_unavailable"]=True
    volumes={}
    for role,path in (("capture database",dbpath.parent),("PCAP directory",capture_dir),
                      ("alert database",alertpath.parent)):
        fs=filesystem(path)
        key=fs.pop("device")
        group=volumes.setdefault(key,{**fs,"roles":[]})
        group["roles"].append(role)
        # Separate the existence of the storage target from the containing
        # filesystem, which is still knowable before the first capture.
        group.pop("path_exists",None)
    return {"timestamp":time.time(),"pcap":pcap,"database":data,"alerts_database":alerts,
            "filesystems":list(volumes.values()),"configured_retention":policy,
            "retention_config_path":str(config_path),"retention_config_error":error,
            "applied_retention":applied,"capture_session":session,
            "retention_matches_config":applied==policy if applied is not None and policy is not None else None}
