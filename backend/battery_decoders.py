"""Passive battery decoder registry. Only normalized readings leave this module.

Manufacturer-specific definitions require an exact inventory fingerprint.
Generic EK attribute values are accepted only with one unambiguous attribute
ID; never zip independently flattened arrays, which can misassociate values.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

if __package__:
    from .message_types import Fields, number, scalars
else:
    from message_types import Fields, number, scalars


def field_values(f, name):
    canonical = name.replace(".", "_")
    # EK repeats protocol prefixes, which may themselves contain dots.
    return [v for k,raw in f.fields
            if k.replace(".", "_")==canonical or k.replace(".", "_").endswith("_"+canonical)
            for v in scalars(raw)]


def single(f, name, convert=number):
    values = {convert(v) for v in field_values(f,name)}
    return next(iter(values)) if len(values)==1 else None


def hex_bytes(v):
    if not isinstance(v,str):
        return None
    s=v.strip().removeprefix("0x").replace(":", "").replace(" ", "")
    if len(s)>2048 or len(s)%2 or not re.fullmatch(r"[0-9a-fA-F]+",s):
        return None
    return bytes.fromhex(s)


def attr_ids(f):
    return {number(v) for k,raw in f.fields if k.replace(".","_").startswith("zbee_zcl_")
            and k.replace(".","_").endswith("_attr_id") for v in scalars(raw)} | set(
                number(v) for v in field_values(f,"zbee_zcl.attr.id"))


def global_report(f, manufacturer=False):
    if f.integer("zbee_zcl.cmd.id") not in (1,10) or f.integer("zbee_zcl.type") not in (None,0):
        return False
    if f.flag("zbee_zcl.dir") is False and not manufacturer:
        return False
    if not manufacturer and (f.flag("zbee_zcl.ms") is True or f.has("zbee_zcl.cmd.mc")):
        return False
    if f.integer("zbee_zcl.cmd.id")==1:
        statuses=field_values(f,"zbee_zcl.attr.status")
        if any(number(v)!=0 for v in statuses):
            return False
    return True


VERIFICATION_LEVELS=frozenset(("capture_verified","upstream_verified","experimental"))
STANDARD_DECODERS=frozenset(("standard_zcl","ias_zone"))


def legacy_verification(decoder,experimental=None,manufacturer=None,model_id=None):
    """Classify old data without promoting arbitrary legacy custom rules."""
    if experimental:
        return "experimental"
    if decoder in STANDARD_DECODERS:
        return "upstream_verified"
    if (decoder=="lumi-sen-ill-mgl01-fcc0" and experimental is not None
            and manufacturer=="LUMI" and model_id=="lumi.sen_ill.mgl01"):
        return "capture_verified"
    return "experimental" if decoder else None


def definition_verification(r):
    if "verification_level" in r:
        return r["verification_level"]
    # Preserve the exact mapping shipped before the explicit level existed;
    # all other unclassified custom definitions remain experimental.
    known={"name":"lumi-sen-ill-mgl01-fcc0","manufacturer":"LUMI","model_id":"lumi.sen_ill.mgl01",
           "kind":"xiaomi_tagged","cluster":0xfcc0,"attribute":0xf7,
           "field":"zbee_zcl.attr.ostr","tag":1,"output":"battery_voltage_mv","experimental":False}
    if all(r.get(k)==v for k,v in known.items()) and r.get("scale",1)==1 and "voltage_curve" not in r:
        return "capture_verified"
    return "experimental"


def event(decoder, cluster, source, **values):
    level=legacy_verification(decoder)
    return {"decoder":decoder,"source_cluster":cluster,"source_attribute":source,
            "verification_level":level,"experimental":level=="experimental",**values}


def standard_zcl(f,cluster):
    if cluster!=1 or not global_report(f):
        return []
    out=[]
    for suffix,name,max_raw,multiplier,attr in (
        ("batt_percentage","battery_pct",200,.5,0x21),
        ("batt_voltage","battery_voltage_mv",254,100,0x20)):
        raw=single(f,"zbee_zcl_general.power_config.attr."+suffix)
        if raw is not None:
            v=raw*multiplier if 0<=raw<=max_raw else None
            out.append(event("standard_zcl",cluster,attr,**{name:v},
                       **({"percentage_source":"reported"} if name=="battery_pct" and v is not None else {})))
    return out


def ias_zone(f,cluster):
    if cluster != 0x500:
        return []
    attr = global_report(f) and 2 in attr_ids(f)
    notification = (f.integer("zbee_zcl.type")==1 and f.flag("zbee_zcl.dir") is not False
                    and single(f,"zbee_zcl_ias.zone.cmd.srv_tx.id")==0)
    if not attr and not notification:
        return []
    status=single(f,"zbee_zcl_ias.zone.status")
    bit=single(f,"zbee_zcl_ias.zone.status.battery",
               lambda v: {"true":1,"false":0,"1":1,"0":0}.get(str(v).lower()))
    if status is not None and 0<=status<=0xffff:
        low=bool(status&8)
        if bit is not None and low!=bool(bit):
            return []
    elif bit is not None:
        low=bool(bit)
    else:
        return []
    e=event("ias_zone",cluster,2 if attr else None,battery_low=low)
    if notification:
        e["source_command"]=0
    return [e]


def xiaomi_tagged(data,tag=1):
    """Strict, bounded tag/type/value parser (unsigned 16-bit battery tag).
    Unsupported type or truncated trailing tag invalidates the whole blob.
    No payload or other diagnostics are retained.
    """
    i=0
    values=[]
    while i<len(data):
        # ZHA documents reports ending in a single padding NUL.
        # Apply only after a fully formed tag, not to an incomplete value.
        if i>0 and data[i:]==b"\x00":
            break
        if i+2>len(data):
            return None
        key,kind=data[i:i+2]
        i+=2
        if 0x08<=kind<=0x0f:
            size=kind-7
        elif 0x18<=kind<=0x1f:
            size=kind-0x17
        elif 0x20<=kind<=0x27:
            size=kind-0x1f
        elif 0x28<=kind<=0x2f:
            size=kind-0x27
        elif kind in (0x10,0x30):
            size=1
        elif kind in (0x31,0x38):
            size=2
        elif kind==0x39:
            size=4
        elif kind==0x3a:
            size=8
        elif kind in (0x41,0x42):
            if i>=len(data) or data[i]==255:
                return None
            size=data[i]+1
        else:
            return None
        if i+size>len(data):
            return None
        if key==tag:
            if kind!=0x21:
                return None
            values.append(int.from_bytes(data[i:i+size],"little"))
        i+=size
    return values[0] if len(values)==1 else None


def xiaomi_struct(data):
    """FF02 ZCL structure, count then typed elements, voltage in element 2.
    Requires a complete raw structure; flattened EK values are not accepted.
    """
    if len(data)<2:
        return None
    count=int.from_bytes(data[:2],"little")
    if not 2<=count<=32:
        return None
    i=2
    tagged=bytearray()
    for index in range(count):
        if i>=len(data):
            return None
        kind=data[i]
        i+=1
        if 0x08<=kind<=0x0f:
            size=kind-7
        elif 0x18<=kind<=0x1f:
            size=kind-0x17
        elif 0x20<=kind<=0x27:
            size=kind-0x1f
        elif 0x28<=kind<=0x2f:
            size=kind-0x27
        elif kind in (0x10,0x30):
            size=1
        elif kind in (0x31,0x38):
            size=2
        elif kind==0x39:
            size=4
        elif kind==0x3a:
            size=8
        else:
            return None
        if i+size>len(data):
            return None
        tagged.extend((index,kind))
        tagged.extend(data[i:i+size])
        i+=size
    return xiaomi_tagged(bytes(tagged),1) if i==len(data) else None


def raw_zcl_attribute(f, attribute, allowed_types):
    """Extract one complete attribute record from a lossless EK ZCL PDU.

    Do not look in frame_raw or ciphertext. Check against the dissected
    command and fingerprint-matched attribute before using protocol bytes.
    A malformed, conflicting or multi-attribute record is not a reading.
    """
    data=single(f,"zbee_zcl_raw",hex_bytes)
    if not data or len(data)<6:
        return None
    fc=data[0]
    if fc&0x03 or not fc&0x08 or fc&0xe0:
        return None
    i=3 if fc&0x04 else 1  # optional manufacturer code
    if len(data)<i+5:
        return None
    command=data[i+1]
    if command not in (1,10) or command!=f.integer("zbee_zcl.cmd.id"):
        return None
    i+=2
    if int.from_bytes(data[i:i+2],"little")!=attribute:
        return None
    i+=2
    if command==1:
        if i>=len(data) or data[i]!=0:
            return None
        i+=1
    if i>=len(data) or data[i] not in allowed_types:
        return None
    kind=data[i]
    payload=data[i+1:]
    types={number(v) for v in field_values(f,"zbee_zcl.attr.data.type")}
    # A structure contains its own typed elements, unlike a string.
    if types and (kind not in types or (kind!=0x4c and types!={kind})):
        return None
    if kind in (0x41,0x42):
        if not payload or payload[0]==255 or payload[0]!=len(payload)-1:
            return None
        payload=payload[1:]
    return payload


def xiaomi_attribute_payload(f,r):
    """Binary octet strings or lossless raw ZCL data, never decoded text."""
    if not r.get("raw_zcl",False):
        return single(f,r["field"],hex_bytes)
    if f.flag("zbee_zcl.dir") is False:
        return None
    if r["kind"]=="xiaomi_struct":
        return raw_zcl_attribute(f,r["attribute"],{0x4c})
    types={number(v) for v in field_values(f,"zbee_zcl.attr.data.type")}
    if types and types not in ({0x41},{0x42}):
        return None
    candidates=[]
    # FT_BYTES octet string is already the payload, with no length prefix.
    octets=field_values(f,r["field"])
    if octets:
        if types and types!={0x41}:
            return None
        candidates.append(single(f,r["field"],hex_bytes))
    # FT_UINT_STRING raw field includes the one-byte declared length.
    # The pretty-printed character string is lossy for binary Xiaomi data.
    string_raw=field_values(f,"zbee_zcl.attr.str_raw")
    if string_raw:
        if types!={0x42}:
            return None
        data=single(f,"zbee_zcl.attr.str_raw",hex_bytes)
        if not data or data[0]==255 or data[0]!=len(data)-1:
            return None
        candidates.append(data[1:])
    if field_values(f,"zbee_zcl_raw"):
        candidates.append(raw_zcl_attribute(f,r["attribute"],{0x41,0x42}))
    if not candidates or None in candidates or len(set(candidates))!=1:
        return None
    return candidates[0]


def tuya_values(data):
    """Tuya EF00 transaction (2 bytes) then strict typed DP records.
    No guesses for unknown DPs or truncated records.
    """
    if len(data)<6:
        return None
    i=2
    result={}
    while i<len(data):
        if i+4>len(data):
            return None
        dp,kind=data[i:i+2]
        size=int.from_bytes(data[i+2:i+4],"big")
        i+=4
        if not size or i+size>len(data) or dp in result or kind not in range(6):
            return None
        if kind in (1,2,4) and size!={1:1,2:4,4:1}[kind]:
            return None
        if kind==5 and size not in (1,2,4):
            return None
        if kind==1 and data[i] not in (0,1):
            return None
        result[dp]=(kind,data[i:i+size])
        i+=size
    return result


def tuya_payload(f,r):
    """Use only the complete decoded EF00 command body or lossless ZCL PDU.

    Both sources must agree when present. Never scan a frame for a DP marker
    or attempt to interpret encrypted radio bytes as a datapoint.
    """
    candidates=[]
    body=field_values(f,r["field"])
    if body:
        candidates.append(single(f,r["field"],hex_bytes))
    if r.get("raw_zcl",False) and field_values(f,"zbee_zcl_raw"):
        pdu=single(f,"zbee_zcl_raw",hex_bytes)
        if not pdu or len(pdu)<9:
            return None
        fc=pdu[0]
        if fc&3!=1 or not fc&8 or fc&0xe0:
            return None
        i=3 if fc&4 else 1
        if len(pdu)<i+8 or pdu[i+1] not in r["commands"]:
            return None
        command=f.integer("zbee_zcl.cs.cmd.id","zbee_zcl.cmd.id")
        if pdu[i+1]!=command:
            return None
        candidates.append(pdu[i+2:])
    if not candidates or None in candidates or len(set(candidates))!=1:
        return None
    return candidates[0]


OUTPUTS={"battery_pct","battery_voltage_mv","battery_state","battery_low"}
KINDS={"attribute","xiaomi_tagged","xiaomi_struct","tuya","standard_scale"}


def software_version(value):
    """Compare numeric IKEA software builds, including zero-padded components.

    Unknown/non-numeric builds deliberately don't match a range.
    """
    if not isinstance(value,str) or not re.fullmatch(r"[vV]?[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}",value.strip()):
        return None
    return tuple(int(part) for part in value.strip().lstrip("vV").split("."))


VERSION_BOUNDS=("software_build_id_min","software_build_id_before")


def validate_definitions(raw):
    if not isinstance(raw,dict) or set(raw)!={"schema_version","definitions"} or raw["schema_version"]!=1 or not isinstance(raw["definitions"],list):
        raise ValueError("Battery definitions must use schema_version 1 and a definitions array")
    result=[]
    names=set()
    for r in raw["definitions"]:
        if not isinstance(r,dict):
            raise ValueError("Decoder definition must be an object")
        allowed={"name","kind","manufacturer","model_id","firmware","software_build_id",
                 "cluster","attribute","field","tag","datapoint","dp_type","commands","output","scale",
                 "raw_min","raw_max","enum","voltage_curve","enabled","experimental","voltage_preference_seconds",
                 "verification_level","raw_zcl","voltage_curve_clamp","firmware_independent",*VERSION_BOUNDS}
        if set(r)-allowed or any(not isinstance(r.get(k),str) or not r[k].strip() for k in ("name","manufacturer","model_id")):
            raise ValueError("Decoder definition needs name and exact manufacturer/model_id")
        if r["name"] in names or r.get("kind") not in KINDS or r.get("output") not in OUTPUTS:
            raise ValueError("Duplicate name or invalid decoder kind/output")
        names.add(r["name"])
        for k in ("firmware","software_build_id","field"):
            if k in r and (not isinstance(r[k],str) or not r[k]):
                raise ValueError(f"{r['name']}: {k} must be a nonempty string")
        for k in ("enabled","experimental","raw_zcl","voltage_curve_clamp","firmware_independent"):
            if k in r and type(r[k]) is not bool:
                raise ValueError(f"{r['name']}: {k} must be boolean")
        if r.get("raw_zcl",False) and (r["kind"] not in ("xiaomi_tagged","xiaomi_struct","tuya")
                or (r["kind"]=="xiaomi_tagged" and r.get("field")!="zbee_zcl.attr.ostr")
                or (r["kind"]=="xiaomi_struct" and r.get("field")!="zbee_zcl_raw")
                or (r["kind"]=="tuya" and r.get("field")!="data.data")):
            raise ValueError("raw_zcl requires a Xiaomi octet-string/structure or Tuya command-body decoder")
        if "firmware_independent" in r and (
                r["kind"]!="standard_scale" or r["firmware_independent"] is not True
                or any(k in r for k in ("firmware","software_build_id",*VERSION_BOUNDS))):
            raise ValueError("firmware_independent must be true on a model-only scaling rule with no firmware constraints")
        if "voltage_curve_clamp" in r and "voltage_curve" not in r:
            raise ValueError("voltage_curve_clamp requires voltage_curve")
        if "verification_level" in r:
            if not isinstance(r["verification_level"],str) or r["verification_level"] not in VERIFICATION_LEVELS:
                raise ValueError(f"{r['name']}: unknown verification_level")
            if "experimental" in r and r["experimental"]!=(r["verification_level"]=="experimental"):
                raise ValueError(f"{r['name']}: experimental flag contradicts verification_level")
        for bound in VERSION_BOUNDS:
            if bound in r and software_version(r[bound]) is None:
                raise ValueError(f"{r['name']}: invalid numeric software build bound")
        if any(k in r for k in VERSION_BOUNDS):
            if "software_build_id" in r:
                raise ValueError("Use exact build or numeric range, not both")
            if all(k in r for k in VERSION_BOUNDS) and software_version(r[VERSION_BOUNDS[0]])>=software_version(r[VERSION_BOUNDS[1]]):
                raise ValueError("Empty or reversed software build range")
        def int_range(k,hi):
            if type(r.get(k)) is not int or not 0<=r[k]<=hi:
                raise ValueError(f"{r['name']}: invalid {k}")
        int_range("cluster",65535)
        if r["kind"]=="tuya":
            if r["cluster"]!=0xef00 or "field" not in r:
                raise ValueError("Tuya definitions need EF00 and an explicit decoded payload field")
            int_range("datapoint",255)
            if r.get("dp_type") not in (1,2,4):
                raise ValueError("Only Tuya bool, value and enum types supported")
            if not isinstance(r.get("commands"),list) or not r["commands"] or any(type(c) is not int or c not in (1,2,6) for c in r["commands"]):
                raise ValueError("Tuya definitions require explicit report command IDs (1, 2, 6)")
        else:
            int_range("attribute",65535)
            if r["kind"]=="standard_scale":
                if r["cluster"]!=1 or r["attribute"]!=0x21 or r["output"]!="battery_pct" or not (r.get("firmware_independent",False) or any(k in r for k in ("firmware","software_build_id",*VERSION_BOUNDS))):
                    raise ValueError("Scaling overrides require firmware/build fingerprint or explicit firmware_independent on ZCL 0x0001/0x0021")
            elif "field" not in r:
                raise ValueError("Explicit EK field required")
            if r["kind"]=="xiaomi_tagged":
                int_range("tag",255)
            if r["kind"]=="xiaomi_struct" and (r["cluster"],r["attribute"])!=(0,0xff02):
                raise ValueError("FF02 structure requires Basic/0xFF02")
        for k in ("scale","raw_min","raw_max"):
            if k in r and (type(r[k]) not in (int,float) or not math.isfinite(r[k])):
                raise ValueError(f"{r['name']}: invalid {k}")
        if r.get("scale",1)<=0 or r.get("raw_min",0)>r.get("raw_max",2**32-1):
            raise ValueError("Invalid scale or raw bounds")
        if r["output"] in ("battery_state","battery_low"):
            enum=r.get("enum")
            if not isinstance(enum,dict) or not enum or any(not re.fullmatch(r"[0-9]+",k) for k in enum):
                raise ValueError("State/low output requires explicit enumeration")
            if any(type(v) is not (bool if r["output"]=="battery_low" else str) for v in enum.values()):
                raise ValueError("Invalid enum output value")
        if "voltage_preference_seconds" in r:
            if r["output"]!="battery_voltage_mv" or type(r["voltage_preference_seconds"]) is not int or not 1<=r["voltage_preference_seconds"]<=604800:
                raise ValueError("Voltage preference requires voltage output and 1–604800 seconds")
        if "voltage_curve" in r:
            curve=r["voltage_curve"]
            if r["output"]!="battery_voltage_mv" or not isinstance(curve,list) or len(curve)<2:
                raise ValueError("Voltage curve must contain 2+ points on voltage definition")
            previous=(-1,-1)
            for pair in curve:
                if not isinstance(pair,list) or len(pair)!=2 or any(type(x) not in (int,float) or not math.isfinite(x) for x in pair):
                    raise ValueError("Invalid voltage curve point")
                if not (0<pair[0]<=65535 and pair[0]>previous[0] and 0<=pair[1]<=100 and pair[1]>=previous[1]):
                    raise ValueError("Curve must be sorted by increasing voltage and nondecreasing %")
                previous=pair
        normalized=dict(r)
        normalized["verification_level"]=definition_verification(r)
        normalized["experimental"]=normalized["verification_level"]=="experimental"
        result.append(normalized)
    return result


def load_definitions(path):
    if path is None or not Path(path).exists():
        return []
    return validate_definitions(json.loads(Path(path).read_text(encoding="utf-8")))


def matches(r,metadata):
    if not (r.get("enabled",True) and metadata and all(
            metadata.get(k)==r[k] for k in ("manufacturer","model_id","firmware","software_build_id") if k in r)):
        return False
    if any(k in r for k in VERSION_BOUNDS):
        version=software_version(metadata.get("software_build_id"))
        if version is None:
            return False
        if VERSION_BOUNDS[0] in r and version<software_version(r[VERSION_BOUNDS[0]]):
            return False
        if VERSION_BOUNDS[1] in r and version>=software_version(r[VERSION_BOUNDS[1]]):
            return False
    return True


def curve_percentage(curve,v,clamp=False):
    # No extrapolation. Endpoint saturation is explicit and opt-in
    # (upstream model-specific estimates for primary lithium cells).
    for (x0,y0),(x1,y1) in zip(curve,curve[1:]):
        if x0<=v<=x1:
            return round(y0+(y1-y0)*(v-x0)/(x1-x0),2)
    if clamp:
        return curve[0][1] if v<curve[0][0] else curve[-1][1]
    return None


def decode_custom(f,cluster,r):
    kind=r["kind"]
    if r["cluster"]!=cluster:
        return None
    if kind=="tuya":
        if single(f,"zbee_zcl.type")!=1 or single(f,"zbee_zcl.dir",lambda v: {"true":1,"false":0,"1":1,"0":0}.get(str(v).lower()))!=1:
            return None
        commands={number(v) for name in ("zbee_zcl.cs.cmd.id","zbee_zcl.cmd.id") for v in field_values(f,name)}
        if len(commands)!=1 or next(iter(commands)) not in r["commands"]:
            return None
        command=next(iter(commands))
        data=tuya_payload(f,r)
        dps=tuya_values(data) if data else None
        item=dps.get(r["datapoint"]) if dps else None
        if not item or item[0]!=r["dp_type"] or len(item[1])!={1:1,2:4,4:1}[item[0]]:
            return None
        raw=int.from_bytes(item[1],"big")
    elif not global_report(f,manufacturer=True):
        return None
    elif kind=="standard_scale":
        if not global_report(f):
            return None
        raw=single(f,"zbee_zcl_general.power_config.attr.batt_percentage")
        # A matched scaling rule is authoritative for this attribute.
        # Unknown/reserved/out-of-range values must not fall through to
        # the generic scaling, which could manufacture a plausible value.
        if raw is None:
            return None
        valid=0<=raw<=200 and r.get("raw_min",0)<=raw<=r.get("raw_max",200)
        value=raw*r.get("scale",1) if valid else None
        valid=valid and 0<=value<=100
        level=definition_verification(r)
        return event(r["name"],cluster,r["attribute"],
                     battery_pct=value if valid else None,
                     percentage_source="reported" if valid else None,
                     verification_level=level,experimental=level=="experimental")
    elif attr_ids(f)!={r["attribute"]}:
        return None
    elif kind in ("xiaomi_tagged","xiaomi_struct"):
        data=xiaomi_attribute_payload(f,r)
        raw=(xiaomi_tagged(data,r["tag"]) if kind=="xiaomi_tagged" else xiaomi_struct(data)) if data else None
    else:
        raw=single(f,r["field"])
    if raw is None or not r.get("raw_min",0)<=raw<=r.get("raw_max",254 if kind=="standard_scale" else 2**32-1):
        return None
    output=r["output"]
    if output in ("battery_low","battery_state"):
        value=r["enum"].get(str(raw))
        if value is None:
            return None
    else:
        value=raw*r.get("scale",1)
        if not math.isfinite(value) or not 0<=value<=(100 if output=="battery_pct" else 65535):
            return None
    e=event(r["name"],cluster,r.get("attribute"),**{output:value})
    e["verification_level"]=definition_verification(r)
    e["experimental"]=e["verification_level"]=="experimental"
    if "voltage_preference_seconds" in r:
        e["voltage_preference_seconds"]=r["voltage_preference_seconds"]
    if kind=="tuya":
        e["source_datapoint"]=r["datapoint"]
        e["source_command"]=command
    if output=="battery_pct":
        e["percentage_source"]="reported"
    if "voltage_curve" in r:
        pct=curve_percentage(r["voltage_curve"],value,r.get("voltage_curve_clamp",False))
        if pct is not None:
            e.update(battery_pct=pct,percentage_source="estimated")
    return e


class DecoderRegistry:
    def __init__(self, definitions=()):
        self.definitions=list(definitions)
        self.decoders=(standard_zcl,ias_zone)

    @property
    def requires_raw_ek(self):
        return any(r.get("enabled",True) and r.get("raw_zcl",False) for r in self.definitions)

    def decode(self,layers,metadata=None):
        f=Fields(layers)
        if (f.has("zbee_sec.encrypted_payload") or f.has("zbee_sec.encrypted_payload_sliced")
            or f.protocol("_ws.malformed") or f.protocol("_ws_malformed")):
            return []
        cluster=f.integer("zbee_aps.cluster","zbee_zcl.cluster",maximum=65535)
        out=[e for decoder in self.decoders for e in decoder(f,cluster)]
        custom=[]
        for r in self.definitions:
            if matches(r,metadata):
                decoded=decode_custom(f,cluster,r)
                if decoded:
                    specificity=(sum(k in r for k in ("firmware","software_build_id")),int(any(k in r for k in VERSION_BOUNDS)))
                    custom.append((specificity,decoded))
        # Select one source per dimension. Keep calibrated estimates distinct
        # and never override a device-reported percentage with an estimate.
        selected=[]
        for output in sorted(OUTPUTS):
            candidates=[(s,e) for s,e in custom if output in e]
            if output=="battery_pct" and any("battery_pct" in e and e.get("percentage_source")=="reported" for e in out):
                candidates=[(s,e) for s,e in candidates if e.get("percentage_source")!="estimated"]
            if not candidates:
                continue
            best=max(s for s,e in candidates)
            top=[e for s,e in candidates if s==best]
            if len(top)==1:
                out=[e for e in out if output not in e]
                e={k:v for k,v in top[0].items() if k not in OUTPUTS and k!="percentage_source"}
                if output!="battery_voltage_mv":
                    e.pop("voltage_preference_seconds",None)
                e[output]=top[0][output]
                if output=="battery_pct":
                    e["percentage_source"]=top[0]["percentage_source"]
                selected.append(e)
        out.extend(selected)
        # A known model-specific scaling rule without a unique match leaves
        # the generic percentage as a candidate, not verified scaling.
        if metadata and any(r.get("enabled",True) and r["kind"]=="standard_scale"
                and r["manufacturer"]==metadata.get("manufacturer") and r["model_id"]==metadata.get("model_id")
                for r in self.definitions):
            for e in out:
                if e["decoder"]=="standard_zcl" and "battery_pct" in e:
                    e.update(verification_level="experimental",experimental=True)
        return out


def legacy_battery(events):
    result={}
    for e in events:
        if "battery_pct" in e:
            result["battery_pct"]=e["battery_pct"]
        if "battery_voltage_mv" in e:
            m=e["battery_voltage_mv"]
            result["battery_voltage_v"]=m/1000 if m is not None else None
    return result
