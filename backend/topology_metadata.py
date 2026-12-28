"""Extract only validated routing metadata, never raw decrypted payloads.

Wireshark's EK exporter commonly flattens repeated fields into arrays.
Preserve all entries and reject incomplete/mismatched lists rather than
pairing a neighbor address with another neighbor's link cost.
"""
from __future__ import annotations

import re
from typing import Any, Callable


def _values(layers: dict, field: str) -> list:
    # e.g. zbee_nwk.cmd.link.address -> zbee_nwk_zbee_nwk_cmd_link_address
    protocol = field.split(".",1)[0]
    wanted = {field, protocol + "_" + field.replace(".", "_")}
    out = []

    def flatten(value):
        if isinstance(value, list):
            for item in value:
                flatten(item)
        elif isinstance(value, dict):
            for key in ("show", "value", "raw"):
                if key in value:
                    flatten(value[key])
                    break
            else:
                out.append(None)
        else:
            out.append(value)

    def visit(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in wanted:
                    flatten(value)
                else:
                    visit(value)
        elif isinstance(node, list):
            for item in node:
                visit(item)

    visit(layers)
    return out


def extract_topology(layers: dict, parse_int: Callable[[Any], int | None]) -> dict:
    def values(field):
        return [parse_int(x) for x in _values(layers, "zbee_nwk." + field)]

    def one(field):
        v = values(field)
        return v[0] if len(v) == 1 else None

    def valid_addresses(items):
        return all(isinstance(a, int) and 0 <= a <= 0xFFF7 for a in items)

    result = {}
    cmd = one("cmd.id")
    if cmd == 8:  # Link Status, a one-hop router broadcast.
        n = one("cmd.link.count")
        addresses = values("cmd.link.address")
        incoming, outgoing = values("cmd.link.incoming_cost"), values("cmd.link.outgoing_cost")
        if (n is not None and 0 < n <= 31 and n == len(addresses) == len(incoming) == len(outgoing)
                and valid_addresses(addresses) and len(set(addresses)) == n
                and all(isinstance(c, int) and 0 <= c <= 7 for c in incoming + outgoing)):
            result["neighbors"] = [[a, i, o] for a, i, o in zip(addresses, incoming, outgoing)]
    # Source Route header: the relay nearest the destination appears FIRST.
    n, relays = one("relay.count"), values("relay")
    if n is not None and 0 < n <= 255 and n == len(relays) and valid_addresses(relays) and len(set(relays)) == n:
        result["source_route"] = list(reversed(relays))
    # Route Record command: relays append their addresses in traversal order.
    if cmd == 5:
        n, relays = one("cmd.relay_count"), values("cmd.relay_device")
        if n is not None and 0 <= n <= 255 and n == len(relays) and valid_addresses(relays) and len(set(relays)) == n:
            result["route_record"] = relays
    # Passive ZDP responses: explicit logical types and receiver-reported
    # neighbor LQI. Restrict parsing to successful matching APS clusters.
    def zdp_values(field):
        return [parse_int(x) for x in _values(layers, "zbee_zdp." + field)]

    def zdp_one(field):
        vals = zdp_values(field)
        return vals[0] if len(vals)==1 else None

    aps = [parse_int(x) for x in _values(layers,"zbee_aps.cluster")]
    if len(aps)==1 and aps[0] in (0x8002,0x8031) and zdp_one("status")==0:
        if aps[0]==0x8002:
            addr = zdp_one("nwk_addr")
            if addr is None and not _values(layers,"zbee_zdp.nwk_addr"):
                addr = zdp_one("addr")
            kind = zdp_one("node.type")
            if valid_addresses([addr]) and kind in (0,1,2):
                result["node_descriptor"] = [addr,kind]
        else:
            count = zdp_one("table_count")
            addresses, kinds, lqis = (zdp_values(f) for f in ("addr","table_entry_type","lqi"))
            # Modern Zigbee neighbor entries explicitly carry the EPID.
            # Keep it per entry; the analyzer will compare it to its network.
            def epid_value(v):
                text = str(v).strip().lower().removeprefix("0x")
                text = text.replace(":","").replace("-","")
                return text if re.fullmatch(r"[0-9a-f]{16}",text) else None
            epids = [epid_value(v) for v in _values(layers,"zbee_zdp.extended_pan")]
            if (count is not None and 0<count<=255 and count==len(addresses)==len(kinds)==len(lqis)==len(epids)
                    and valid_addresses(addresses) and len(set(zip(epids,addresses)))==count
                    and all(e is not None for e in epids)
                    and all(isinstance(t,int) and 0<=t<=3 for t in kinds)
                    and all(isinstance(q,int) and 0<=q<=255 for q in lqis)):
                result["neighbor_lqi"] = [[e,a,t,q] for e,a,t,q in zip(epids,addresses,kinds,lqis)]
    return result
