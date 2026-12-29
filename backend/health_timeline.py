"""Time buckets for the existing health scan; no independent retry/route detector."""
from __future__ import annotations

import math
from collections import defaultdict

if __package__:
    from .device_history import bucket_interval
    from .topology import valid_address
    from .topology_quality import link_quality, assess_quality
else:
    from device_history import bucket_interval
    from topology import valid_address
    from topology_quality import link_quality, assess_quality


FIELDS = ("observed_unicast_tx", "mac_header_frames", "retry_eligible", "suspected_retries",
          "hop_changes", "advertised_changes", "hop_comparisons", "advertised_comparisons",
          "quality_links", "poor_links")


class HealthTimeline:
    def __init__(self, start, end, quality_mode, min_retry_frames, device_keys, bin_seconds, all_devices=False):
        self.start, self.end = start, end
        self.step = max(bucket_interval(start, end), bin_seconds)
        self.requested = bin_seconds
        self.first = math.floor(start/self.step)*self.step
        # The window includes its final instant, including a frame exactly on
        # a bucket boundary. Do not emit a zero-duration final bucket.
        self.last = max(self.first, (math.ceil(end/self.step)-1)*self.step)
        self.buckets = list(range(self.first, self.last+1, self.step))
        self.quality_mode = quality_mode
        self.min_retry_frames = min_retry_frames
        self.device_keys = tuple(dict.fromkeys(device_keys))
        self.selected = set(self.device_keys)
        self.all_devices = all_devices
        self.data = defaultdict(lambda: defaultdict(lambda: dict.fromkeys(FIELDS, 0)))
        self.report_bucket = None
        self.reports = {}

    def bucket(self, ts):
        return min(self.last, max(self.first, math.floor(ts/self.step)*self.step))

    def scopes(self, net, *devices):
        yield net
        for key in dict.fromkeys(devices):
            if self.all_devices or key in self.selected:
                yield key

    def transmission(self, net, device, ts, header, eligible, repeat):
        bucket = self.bucket(ts)
        for scope in self.scopes(net, device):
            p = self.data[scope][bucket]
            p["observed_unicast_tx"] += 1
            p["mac_header_frames"] += bool(header)
            p["retry_eligible"] += bool(eligible)
            p["suspected_retries"] += bool(repeat)

    def route(self, net, device, ts, kind, changed):
        bucket = self.bucket(ts)
        prefix = "advertised" if kind == "advertised_route" else "hop"
        for scope in self.scopes(net, device):
            p = self.data[scope][bucket]
            p[prefix+"_comparisons"] += 1
            p[prefix+"_changes"] += bool(changed)

    def report(self, net, epid, row, meta):
        src = row["src_nwk"]
        if not valid_address(src):
            return
        ts = row["timestamp"]
        bucket = self.bucket(ts)
        if bucket != self.report_bucket:
            self.flush_reports()
            self.report_bucket = bucket

        def edge(addr):
            a, b = sorted((src, addr))
            return self.reports.setdefault((net, a, b), {"source":a, "target":b, "reports":{}, "lqi_reports":{}})

        # Same validation and directional semantics as topology_graph.
        if row["src_mac16"] in (None, src) and isinstance(meta.get("neighbors"), list):
            for entry in meta["neighbors"]:
                if not isinstance(entry, list) or len(entry) != 3:
                    continue
                addr, inc, out = entry
                if not valid_address(addr) or addr == src or not all(isinstance(c,int) and 0<=c<=7 for c in (inc,out)):
                    continue
                edge(addr)["reports"][src] = {"reporter":src,"incoming_cost":inc,"outgoing_cost":out,"last_seen":ts}
        if isinstance(meta.get("neighbor_lqi"), list):
            for entry in meta["neighbor_lqi"]:
                if not isinstance(entry, list) or len(entry) != 4:
                    continue
                ext, addr, kind, lqi = entry
                if ext!=epid or not valid_address(addr) or addr==src or not isinstance(kind,int) or not 0<=kind<=3 or not isinstance(lqi,int) or not 0<=lqi<=255:
                    continue
                edge(addr)["lqi_reports"][src] = {"reporter":src,"lqi":lqi,"last_seen":ts}

    def flush_reports(self):
        for (net,a,b), edge in self.reports.items():
            quality = link_quality({**edge, "reports":list(edge["reports"].values()), "lqi_reports":list(edge["lqi_reports"].values())})
            q = assess_quality({"link_quality":quality}, self.quality_mode)
            if q["value"] is None:
                continue
            for scope in self.scopes(net, f"{net}:{a:04x}", f"{net}:{b:04x}"):
                p = self.data[scope][self.report_bucket]
                p["quality_links"] += 1
                p["poor_links"] += q["band"] == "poor"
        self.reports.clear()

    def finish(self, networks, devices):
        self.flush_reports()

        def series(key, name, net, scope):
            points = []
            for t in self.buckets:
                p = self.data.get(key, {}).get(t, dict.fromkeys(FIELDS, 0))
                eligible, measured = p["retry_eligible"], p["quality_links"]
                points.append({"timestamp":t, **p,
                               "retry_pct":round(100*p["suspected_retries"]/eligible,2) if eligible else None,
                               "retry_sample_sufficient":eligible>=self.min_retry_frames,
                               "poor_link_pct":round(100*p["poor_links"]/measured,2) if measured else None})
            return {"id":key,"name":name,"network_id":net,"scope":scope,"points":points}

        result = [series(n["id"],n["name"],n["id"],"network") for n in sorted(networks.values(),key=lambda n:n["id"])]
        result += [series(k,devices[k]["name"],devices[k]["network_id"],"device") for k in (sorted(devices) if self.all_devices else self.device_keys) if k in devices]
        return {"bucket_seconds":self.step,"requested_bucket_seconds":self.requested,
                "buckets":self.buckets,"window_start":self.start,"window_end":self.end,
                "series":result,"missing_device_keys":[k for k in self.device_keys if k not in devices]}
