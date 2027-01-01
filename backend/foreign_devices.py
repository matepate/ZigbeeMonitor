"""Passive foreign-PAN inventory; identity evidence is never a pairing.

Short addresses are session/channel/PAN-local. IEEE source evidence and Basic
cluster reports are optional; unknown and conflicting identifiers stay unknown.
No keys, payload bytes, active queries or remote manufacturer lookups.
"""
from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import re

if __package__:
    from .inventory import normalize_ieee
    from .message_types import Fields, number
    from .battery_decoders import field_values, global_report
    from .traffic_history import history_window, _coverage, BAD_FCS
else:
    from inventory import normalize_ieee
    from message_types import Fields, number
    from battery_decoders import field_values, global_report
    from traffic_history import history_window, _coverage, BAD_FCS

FOREIGN_COLUMNS = {
    "foreign_src_ieee": "TEXT",
    "foreign_ieee_evidence": "TEXT",
    "foreign_manufacturer": "TEXT",
    "foreign_model": "TEXT",
    "foreign_beacon_epid": "TEXT",
}

def valid_short(value):
    return type(value) is int and 0 <= value < 0xfff8

def valid_pan(value):
    return type(value) is int and 0 <= value < 0xffff

def valid_ieee(value):
    ieee = normalize_ieee(value)
    return ieee if ieee and not (int(ieee[:2], 16) & 1) else None

def _unique(f, name, convert=valid_ieee):
    raw = field_values(f, name)
    values = {convert(v) for v in raw}
    return next(iter(values)) if len(values) == 1 and None not in values else None

def _conflict(f, name, convert=valid_ieee):
    return len({convert(v) for v in field_values(f, name)}) > 1

def source_evidence(layers, packet):
    """EUI of logical NWK origin, or MAC sender if no NWK source exists.

    Do not copy a relaying router's MAC/nonce EUI onto another NWK source.
    A security nonce is a lower-confidence hint only for direct frames;
    even without payload decryption, the nonce can be visible in the header.
    """
    f = Fields(layers)
    nwk, mac = packet.get("src_nwk"), packet.get("src_mac16")
    if nwk is not None and not valid_short(nwk):
        return None, None
    if nwk is None and mac is not None and not valid_short(mac):
        return None, None
    direct = valid_short(nwk) and nwk == mac
    fields = []
    if valid_short(nwk):
        fields.append(("zbee_nwk.src64", "nwk_resolved" if f.has("zbee_nwk.src64.origin") else "nwk_extended"))
    if nwk is None or direct:
        fields.append(("wpan.src64", "mac_extended"))
    # EK flattens nested security headers; require a unique nonce source,
    # explicit NWK security and a matching NWK/MAC short source.
    if (direct and f.flag("zbee_nwk.security") is True and f.flag("zbee.sec.ext_nonce") is True
            and len(field_values(f,"zbee.sec.ext_nonce"))==1):
        fields.append(("zbee.sec.src64", "direct_security_nonce"))
    if any(_conflict(f, name) for name, _ in fields):
        return None, "conflicting"
    candidates = [(value, kind) for name, kind in fields if (value := _unique(f, name))]
    if len({v for v, _ in candidates}) > 1:
        return None, "conflicting"
    return candidates[0] if candidates else (None, None)

def _text(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 128 or not value.isprintable() or "\ufffd" in value:
        return None
    return value

def basic_identity(layers, packet):
    """Accept only unambiguous standard Basic reports/read responses.

    TShark EK flattens attribute lists. Require consistent ordered attribute,
    type, status and string counts before pairing the values. Mixed numeric
    and character-string values are supported; nested/ambiguous data is not.
    """
    if packet.get("cluster_id") != 0 or packet.get("message_layer") != "ZCL":
        return {}
    if packet.get("security_state") not in ("decryption_observed", "no_security_flag"):
        return {}
    f = Fields(layers)
    if not global_report(f) or f.flag("zbee_zcl.dir") is not True:
        return {}
    generic = [number(v) for v in field_values(f,"zbee_zcl.attr.id")]
    specialized = [number(v) for v in field_values(f,"zbee_zcl_general.basic.attr_id")]
    if generic and specialized and generic != specialized:
        return {}
    ids = generic or specialized
    types = [number(v) for v in field_values(f,"zbee_zcl.attr.data.type")]
    values = field_values(f,"zbee_zcl.attr.str")
    if not ids or len(ids) != len(types) or len(set(ids)) != len(ids) or any(v is None for v in ids+types):
        return {}
    if any(not 0 <= v <= 0xffff for v in ids) or any(not 0 <= v <= 0xff for v in types):
        return {}
    if f.integer("zbee_zcl.cmd.id") == 1:
        statuses = [number(v) for v in field_values(f,"zbee_zcl.attr.status")]
        if len(statuses) != len(ids) or any(v != 0 for v in statuses):
            return {}
    string_ids = [attr for attr, kind in zip(ids,types) if kind in (0x42,0x44)]
    if len(string_ids) != len(values):
        return {}
    report = {}
    for attr, value in zip(string_ids,values):
        key = {0x0004:"foreign_manufacturer", 0x0005:"foreign_model"}.get(attr)
        if key and (text := _text(value)) is not None:
            report[key] = text
    return report

def normalized_foreign_evidence(layers, packet):
    if packet.get("is_malformed") or packet.get("is_truncated") or str(packet.get("fcs_status")).strip().lower() in ("false","0","bad","invalid","incorrect"):
        return {}
    ieee, kind = source_evidence(layers,packet)
    result = {"foreign_src_ieee":ieee,"foreign_ieee_evidence":kind}
    result.update(basic_identity(layers,packet))
    f = Fields(layers)
    # This is an advertised network ID, not proof about every device using PAN.
    if f.protocol("zbee_beacon") or f.integer("wpan.frame_type") == 0:
        result["foreign_beacon_epid"] = _unique(f,"zbee_beacon.ext_panid",normalize_ieee)
    return result

def stored_evidence(packet, resolved):
    net, src = resolved["network"], resolved["source"]
    if net.get("status") != "foreign" or not valid_pan(packet.get("pan_id")):
        return {k:None for k in FOREIGN_COLUMNS}
    short = src.get("canonical_nwk")
    if not valid_short(short) and (short is not None or not packet.get("foreign_src_ieee")):
        # A beacon might still advertise a network ID without a sender.
        return {k:packet.get(k) if k=="foreign_beacon_epid" else None for k in FOREIGN_COLUMNS}
    return {k:packet.get(k) for k in FOREIGN_COLUMNS}


class ManufacturerDB:
    """Optional offline Wireshark manuf listing; longest IEEE MA prefix wins."""
    def __init__(self, path=None):
        self.prefixes = {}
        self.status = "not_configured"
        if path is None:
            return
        try:
            path = Path(path)
            stat = path.stat()
            if stat.st_size > 32*1024*1024:
                self.status = "invalid"
                return
            self.prefixes = _load_prefixes(str(path), stat.st_mtime_ns, stat.st_size)
            self.status = "loaded" if self.prefixes else "invalid"
        except FileNotFoundError:
            pass
        except (OSError, UnicodeError, ValueError):
            self.status = "unreadable"

    def lookup(self, ieee):
        ieee=valid_ieee(ieee)
        if not ieee or int(ieee[:2],16)&2:
            return None
        address = int(ieee,16)
        for bits in (36,28,24):
            prefix = address >> (64-bits)
            if (bits,prefix) in self.prefixes:
                name = self.prefixes[(bits,prefix)]
                return {"name":name,"prefix":f"{prefix:0{(bits+3)//4}x}/{bits}"} if name else None
        return None

@lru_cache(maxsize=4)
def _load_prefixes(path, _mtime, _size):
    prefixes = {}
    with open(path, encoding="utf-8-sig") as file:
        for line in file:
            parts=line.split("#",1)[0].strip().split(None,2)
            if len(parts)<2:
                continue
            raw, sep, mask=parts[0].partition("/")
            if sep and mask not in ("24","28","36"):
                continue
            bits=int(mask) if sep else 24
            raw=raw.replace(":","").replace("-","")
            if not re.fullmatch(r"[0-9a-fA-F]{6,12}",raw) or len(raw)*4<bits:
                continue
            prefix=int(raw,16)>>(len(raw)*4-bits)
            # Ignore malformed non-aligned addresses for a prefix.
            if int(raw,16) & ((1<<(len(raw)*4-bits))-1):
                continue
            name=_text(parts[2] if len(parts)>2 else parts[1])
            if not name:
                continue
            key=(bits,prefix)
            if key in prefixes and prefixes[key]!=name:
                prefixes[key]=None  # conflicting local definitions
            else:
                prefixes[key]=name
    return prefixes


def foreign_devices(db, window_seconds, channel, pan_id=None, search="", limit=1000, offset=0,
                    now=None, manufacturers_path=None):
    """Summarize retained source observations, without merging network identities."""
    import time
    window = history_window(db,window_seconds,channel,time.time() if now is None else now)
    cols={r[1] for r in db.execute("PRAGMA table_info(packets)")}
    def col(name):
        return name if name in cols else "NULL"
    vendor_db=ManufacturerDB(manufacturers_path)
    rows=[]
    network_rows=[]
    short="COALESCE(src_nwk,src_mac16)"
    ieee=col("foreign_src_ieee")
    evidence=col("foreign_ieee_evidence")
    manufacturer=col("foreign_manufacturer")
    model=col("foreign_model")
    beacon=col("foreign_beacon_epid")
    valid=f"NOT ({BAD_FCS}) AND COALESCE(is_malformed,0)=0 AND COALESCE(is_truncated,0)=0"
    for session in window["sessions"]:
        sid=session["id"]
        params=(sid,window["channel"],session["start"],session["end"])
        base=f"session_id=? AND channel=? AND timestamp>=? AND timestamp<=? AND epid IS NULL AND pan_id>=0 AND pan_id<65535 AND {valid}"
        # Separate short-address groups from IEEE-only groups. IEEE-only
        # records must never be merged into short groups without a binding.
        eligible=f"""((src_status='foreign' AND {short}>=0 AND {short}<65528)
            OR ({short} IS NULL AND {ieee} IS NOT NULL))"""
        query=f"""WITH observed AS (
            SELECT pan_id,{short} AS address,{ieee} AS ieee,{evidence} AS evidence,
                   {manufacturer} AS manufacturer,{model} AS model,timestamp,
                   CASE WHEN src_nwk IS NOT NULL THEN 1 ELSE 0 END AS nwk,
                   CASE WHEN (src_nwk=src_mac16 OR src_nwk IS NULL) AND lqi BETWEEN 0 AND 255 THEN lqi END AS direct_lqi
            FROM packets WHERE {base} AND {eligible}
        ) SELECT pan_id,address,CASE WHEN address IS NULL THEN ieee END AS long_key,
                   COUNT(*) AS source_frames,SUM(nwk) AS nwk_frames,MIN(timestamp) AS first_seen,MAX(timestamp) AS last_seen,
                   COUNT(DISTINCT ieee) AS ieee_count,MIN(ieee) AS ieee,
                   SUM(CASE WHEN evidence='conflicting' THEN 1 ELSE 0 END) AS conflicts,
                   GROUP_CONCAT(DISTINCT evidence) AS evidence,
                   COUNT(DISTINCT manufacturer) AS manufacturer_count,MIN(manufacturer) AS manufacturer,
                   COUNT(DISTINCT model) AS model_count,MIN(model) AS model,
                   AVG(direct_lqi) AS mean_direct_lqi,COUNT(direct_lqi) AS direct_lqi_samples
            FROM observed GROUP BY pan_id,address,long_key"""
        beacons={}
        if "foreign_beacon_epid" in cols:
            for r in db.execute(f"""SELECT pan_id,COUNT(DISTINCT {beacon}),MIN({beacon})
                         FROM packets WHERE {base} AND {beacon} IS NOT NULL GROUP BY pan_id""",params):
                beacons[r[0]]=(r[1],r[2] if r[1]==1 else None)
        groups=defaultdict(list)
        for raw in db.execute(query,params):
            r=dict(raw)
            pid=r["pan_id"]
            ieee_count,conflicts=r.pop("ieee_count"),r.pop("conflicts")
            ambiguous=ieee_count>1 or conflicts>0 or beacons.get(pid,(0,None))[0]>1
            ieee_value=None if ambiguous else valid_ieee(r["ieee"])
            r["ieee"]=ieee_value
            r["identity_status"]="conflicting" if ambiguous else "observed_ieee" if ieee_value else "short_only"
            evidences=r.pop("evidence") or ""
            r["ieee_evidence"]=[e for e in evidences.split(",") if e] if ieee_value else []
            r["manufacturer_conflict"]=ambiguous or r.pop("manufacturer_count")>1
            r["model_conflict"]=ambiguous or r.pop("model_count")>1
            # Pop counts even when short-circuiting above.
            r.pop("manufacturer_count",None);r.pop("model_count",None)
            if r["manufacturer_conflict"]:r["manufacturer"]=None
            if r["model_conflict"]:r["model"]=None
            r["oui_vendor"]=vendor_db.lookup(ieee_value)
            r["session_id"]=sid;r["channel"]=window["channel"]
            r["advertised_extpanid"]=beacons.get(pid,(0,None))[1]
            r["extpanid_conflict"]=beacons.get(pid,(0,None))[0]>1
            long_key=r.pop("long_key")
            key=f"{r['address']:04x}" if r["address"] is not None else f"ieee:{long_key}"
            r["device_key"]=f"foreign:{sid}:{window['channel']}:{pid:04x}:{key}"
            groups[pid].append(r)
            rows.append(r)
        for pid in sorted(set(groups)|set(beacons)):
            devices=groups[pid];count,extpanid=beacons.get(pid,(0,None))
            network_rows.append({"session_id":sid,"channel":window["channel"],"pan_id":pid,
                                 "advertised_extpanid":extpanid,"extpanid_conflict":count>1,
                                 "device_count":len(devices),"source_frames":sum(r["source_frames"] for r in devices)})
    needle=search.strip().casefold()
    rows=[r for r in rows if (pan_id is None or r["pan_id"]==pan_id) and (not needle or needle in " ".join(
        str(v) for v in (r["device_key"],f"0x{r['pan_id']:04x}",
                         f"0x{r['address']:04x}" if r["address"] is not None else None,
                         r["ieee"],":".join(r["ieee"][i:i+2] for i in range(0,16,2)) if r["ieee"] else None,
                         r["manufacturer"],r["model"],(r["oui_vendor"] or {}).get("name"),r["advertised_extpanid"]) if v is not None).casefold())]
    rows.sort(key=lambda r:(-r["source_frames"],r["device_key"]))
    covered,overlap=_coverage([(s["start"],s["end"]) for s in window["sessions"]],window["window_start"],window["window_end"])
    return {"window_start":window["window_start"],"window_end":window["window_end"],"window_seconds":window_seconds,
            "channel":window["channel"],"channels":window["channels"],"coverage_seconds":covered,"overlapping_sessions":overlap,
            "vendor_lookup":vendor_db.status,"ieee_metadata_available":"foreign_src_ieee" in cols,
            "networks":network_rows,"total_devices":len(rows),"source_frames":sum(r["source_frames"] for r in rows),
            "identified_ieee":sum(r["ieee"] is not None for r in rows),
            "reported_manufacturer":sum(r["manufacturer"] is not None for r in rows),
            "limit":limit,"offset":offset,"devices":rows[offset:offset+limit]}
