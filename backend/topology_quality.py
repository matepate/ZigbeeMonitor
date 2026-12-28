"""Conservative topology classification and directional link measurements.

No guessed LQI from costs, and no inferred end-device type from silence.
"""
from __future__ import annotations

DEVICE_TYPES = {0:"coordinator",1:"router",2:"end_device"}
VALID_TYPES = set(DEVICE_TYPES.values())


def classify_type(node, evidence):
    # Evidence is a set of (type, source), so repeat traffic does not change it.
    if node["address"]==0:
        evidence.add(("coordinator","network_address"))
    else:
        if node["forwarded_frames"]:
            evidence.add(("router","forwarding_observed"))
        if node["link_status_reporter"]:
            evidence.add(("router","link_status"))
    types = {kind for kind,_ in evidence}
    conflict = len(types)>1 or ("coordinator" in types and node["address"]!=0)
    # Address zero is reserved for the coordinator in the resolved network.
    # Preserve the structural fact while flagging conflicting metadata.
    kind = "coordinator" if node["address"]==0 else next(iter(types)) if len(types)==1 and not conflict else "unknown"
    node.update(device_type=kind,type_conflict=conflict,
                type_evidence=[{"device_type":t,"source":s} for t,s in sorted(evidence)])


def link_quality(edge):
    """Use latest per-reporter reports. Prefer the receiver's incoming cost.

    A->B cost: B's incoming cost from A, or A's outgoing cost to B if unknown.
    A->B neighbor LQI: B's reported reception of A, never the opposite.
    Zero is unknown for cost, not for LQI. Keep partial direction coverage.
    """
    a,b = edge["source"],edge["target"]
    reports = {r["reporter"]:r for r in edge["reports"]}
    lqis = {r["reporter"]:r for r in edge["lqi_reports"]}

    def cost(source,target):
        for who,field in ((target,"incoming_cost"),(source,"outgoing_cost")):
            r = reports.get(who)
            if r and 1<=r[field]<=7:
                return {"value":r[field],"reporter":who,"source":field,"last_seen":r["last_seen"]}
        return None

    def neighbor_lqi(target):
        r = lqis.get(target)
        if r:
            return {"value":r["lqi"],"reporter":target,"source":"neighbor_table","last_seen":r["last_seen"]}
        return None

    def summarize(ab,ba,worst):
        values = [x["value"] for x in (ab,ba) if x is not None]
        return {"a_to_b":ab,"b_to_a":ba,"worst":worst(values) if values else None,"directions":len(values)}

    return {"cost":summarize(cost(a,b),cost(b,a),max),
            "neighbor_lqi":summarize(neighbor_lqi(b),neighbor_lqi(a),min)}


def assess_quality(edge, mode="auto"):
    """Use one consistent quality band for filtering and graph colors."""
    if mode in ("auto", "network"):
        mode = "neighbor_lqi" if edge["link_quality"]["neighbor_lqi"]["worst"] is not None else "cost"
    q = None if mode == "sniffer_lqi" else edge["link_quality"][mode]
    value = edge["mean_sniffer_lqi"] if q is None else q["worst"]
    if value is None:
        band = "unknown"
    elif mode == "cost":
        band = "good" if value <= 2 else "moderate" if value <= 4 else "poor"
    else:
        band = "good" if value >= 170 else "moderate" if value >= 85 else "poor"
    return {"metric": mode, "value": value, "band": band,
            "partial": q is not None and q["directions"] == 1}
