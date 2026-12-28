"""Read-only aggregation of observed directional communication between endpoints.

This is not a Zigbee mesh/routing topology. A frame belongs to exactly one
ordered pair; pairs with missing, mixed-layer or ambiguous-network endpoints
are intentionally not inferred. No raw TShark fields or payloads are returned.
"""
from __future__ import annotations

from collections import Counter
import sqlite3
from typing import Any

UNCLASSIFIED = "Not classified (older capture)"
BAD_FCS = "lower(trim(COALESCE(fcs_status,''))) IN ('false','0','bad','invalid','incorrect')"


def communication_graph(db: sqlite3.Connection, session_id: int, start: float, end: float,
                        *, network_id: str | None, focus: str | None,
                        message_type: str | None, include_broadcasts: bool,
                        min_packets: int, max_links: int) -> dict[str, Any]:
    """Group in SQLite, then filter and rank the grouped rows, not raw packets.

    All queries run inside the caller's single SQLite read transaction. Filter
    options are derived before the corresponding filter so they remain usable
    even when a low-volume link falls outside the visualization cap.
    """
    columns = {r[1] for r in db.execute("PRAGMA table_info(packets)")}
    # Old captures lack command metadata; we preserve their counts as unclassified.
    def column(name: str) -> str:
        return name if name in columns else f"NULL AS {name}"

    meta = ",".join(column(n) for n in ("message_type", "cluster_id", "cluster_name", "coordinator_name"))
    params = (session_id, start, end)
    totals = db.execute(f"""SELECT COUNT(*) AS window_packets,
          COALESCE(SUM(CASE WHEN {BAD_FCS} THEN 1 ELSE 0 END),0) AS incorrect_fcs_packets
          FROM packets WHERE session_id=? AND timestamp>=? AND timestamp<=?""", params).fetchone()

    # The canonical resolver only emits a device_key for a uniquely scoped PAN.
    # Never merge a foreign/ambiguous short address into an invented identity.
    # Use both NWK endpoints OR both MAC short endpoints; never a mixture.
    # Special broadcast destinations get distinct network-scoped group nodes.
    rows = db.execute(f"""
      WITH window AS (
        SELECT epid,pan_id,src_device_key,dst_device_key,src_name,dst_name,src_status,dst_status,
               src_address_layer,dst_address_layer,src_nwk,dst_nwk,src_mac16,dst_mac16,
               timestamp,{meta},
               COALESCE(src_nwk,src_mac16) AS source_address,
               COALESCE(dst_nwk,dst_mac16) AS target_address
        FROM packets
        WHERE session_id=? AND timestamp>=? AND timestamp<=? AND NOT ({BAD_FCS})
      ), eligible AS (
        SELECT *, lower(epid)||':'||printf('%04x',pan_id) AS network_id,
               src_device_key AS source_id,
               CASE WHEN dst_status='broadcast' THEN
                   'broadcast:'||lower(epid)||':'||printf('%04x',pan_id)||':'||printf('%04x',target_address)
                    ELSE dst_device_key END AS target_id,
               CASE WHEN dst_status='broadcast' THEN 1 ELSE 0 END AS is_broadcast
        FROM window
        WHERE epid IS NOT NULL AND epid<>'' AND pan_id IS NOT NULL AND pan_id BETWEEN 0 AND 65534
          AND src_device_key IS NOT NULL AND src_device_key<>''
          AND source_address BETWEEN 0 AND 65527
          AND (((dst_device_key IS NOT NULL AND dst_device_key<>'' AND target_address BETWEEN 0 AND 65527)
                 AND COALESCE(dst_status,'') NOT IN ('broadcast','reserved'))
               OR (dst_status='broadcast' AND target_address IN (65531,65532,65533,65535)))
          AND ((src_address_layer='nwk' AND dst_address_layer='nwk' AND src_nwk IS NOT NULL AND dst_nwk IS NOT NULL)
            OR (src_address_layer='wpan_short' AND dst_address_layer='wpan_short'
                AND src_nwk IS NULL AND dst_nwk IS NULL AND src_mac16 IS NOT NULL AND dst_mac16 IS NOT NULL))
      )
      SELECT network_id,epid,pan_id,MAX(coordinator_name) AS coordinator_name,
             source_id,target_id,source_address,target_address,is_broadcast,
             MAX(src_name) AS src_name,MAX(dst_name) AS dst_name,
             MAX(src_status) AS src_status,MAX(dst_status) AS dst_status,
             COALESCE(NULLIF(message_type,''),?) AS kind,cluster_id,MAX(cluster_name) AS cluster_name,
             COUNT(*) AS packets,SUM(src_address_layer='nwk') AS nwk_packets,
             SUM(src_address_layer='wpan_short') AS wpan_packets,MAX(timestamp) AS last_seen
      FROM eligible WHERE source_id<>target_id
      GROUP BY network_id,epid,pan_id,source_id,target_id,source_address,target_address,is_broadcast,kind,cluster_id
      ORDER BY network_id,source_id,target_id,kind,cluster_id
    """, (*params, UNCLASSIFIED))

    networks: dict[str, dict] = {}
    options: dict[str, dict] = {}
    pairs: dict[tuple[str, str], dict] = {}
    kinds: Counter = Counter()
    attributed = broadcasts = 0

    def endpoint(row: sqlite3.Row, target: bool) -> dict:
        side = "dst" if target else "src"
        addr = row["target_address" if target else "source_address"]
        special = target and bool(row["is_broadcast"])
        id_ = row["target_id" if target else "source_id"]
        name = row[f"{side}_name"] or (f"Broadcast 0x{addr:04X}" if special else f"Unknown 0x{addr:04X}")
        return {"id": id_, "device_key": None if special else id_, "name": name,
                "network_id": row["network_id"], "epid": row["epid"], "pan_id": row["pan_id"],
                "address": addr, "status": "broadcast" if special else (row[f"{side}_status"] or "unknown_device"),
                "is_broadcast": special, "outgoing": 0, "incoming": 0}

    for row in rows:
        count = row["packets"]
        attributed += count
        broadcasts += count if row["is_broadcast"] else 0
        network = networks.setdefault(row["network_id"], {"id": row["network_id"], "epid": row["epid"],
            "pan_id": row["pan_id"], "name": row["coordinator_name"] or f"PAN 0x{row['pan_id']:04X}", "packets": 0})
        network["packets"] += count
        if row["coordinator_name"]:
            network["name"] = row["coordinator_name"]
        if network_id and network_id != row["network_id"]:
            continue
        if not include_broadcasts and row["is_broadcast"]:
            continue
        source = options.setdefault(row["source_id"], endpoint(row, False))
        target = options.setdefault(row["target_id"], endpoint(row, True))
        source["outgoing"] += count
        target["incoming"] += count
        if focus and focus not in (source["id"], target["id"]):
            continue
        kinds[row["kind"]] += count
        if message_type and message_type != row["kind"]:
            continue
        key = (source["id"], target["id"])
        pair = pairs.setdefault(key, {"id": f"{key[0]}>{key[1]}", "source": key[0], "target": key[1],
            "network_id": row["network_id"], "packet_count": 0, "nwk_packets": 0, "wpan_packets": 0,
            "last_seen": 0, "messages": []})
        pair["packet_count"] += count
        pair["nwk_packets"] += row["nwk_packets"]
        pair["wpan_packets"] += row["wpan_packets"]
        pair["last_seen"] = max(pair["last_seen"], row["last_seen"])
        pair["messages"].append({"message_type": row["kind"], "cluster_id": row["cluster_id"],
                                 "cluster_name": row["cluster_name"], "packet_count": count})

    ranked = sorted(pairs.values(), key=lambda p: (-p["packet_count"], p["id"]))
    links = [p for p in ranked if p["packet_count"] >= min_packets][:max_links]
    nodes: dict[str, dict] = {}
    for link in links:
        # Node counts refer only to visible links (not the whole session).
        for side, direction in (("source", "outgoing"), ("target", "incoming")):
            ident = link[side]
            node = nodes.setdefault(ident, {**options[ident], "incoming": 0, "outgoing": 0})
            node[direction] += link["packet_count"]
        link["messages"].sort(key=lambda m: (-m["packet_count"], m["message_type"], m["cluster_id"] if m["cluster_id"] is not None else -1))
        # The same command may occur on several clusters; the edge label uses
        # the sum over all clusters for the most frequent primary command.
        types: Counter = Counter()
        for msg in link["messages"]:
            types[msg["message_type"]] += msg["packet_count"]
        link["top_message_type"] = sorted(types, key=lambda k: (-types[k], k))[0]

    return {"window_packets": totals["window_packets"], "incorrect_fcs_packets": totals["incorrect_fcs_packets"],
            "attributed_packets": attributed, "broadcast_packets": broadcasts,
            "unattributed_packets": totals["window_packets"] - attributed - totals["incorrect_fcs_packets"],
            "matching_packets": sum(p["packet_count"] for p in ranked), "matching_links": len(ranked),
            "shown_packets": sum(p["packet_count"] for p in links), "shown_links": len(links),
            "networks": sorted(networks.values(), key=lambda n: n["id"]),
            "device_options": sorted(options.values(), key=lambda n: (n["network_id"], n["name"].lower(), n["id"])),
            "message_types": [{"name": kind, "packet_count": count} for kind, count in sorted(kinds.items(), key=lambda p: (-p[1],p[0]))],
            "nodes": sorted(nodes.values(), key=lambda n: n["id"]), "links": links}
