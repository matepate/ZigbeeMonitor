import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import ReactECharts from "echarts-for-react";

type AnyRow = Record<string, any>;
type Status = AnyRow & { capture?: string; packet_count?: number; malformed?: number; truncated?: number; expert?: number; fcs_status_present?: number };
const API = ((import.meta as any).env.VITE_API_BASE || "http://127.0.0.1:8000").replace(/\/$/, "");
const WS = API.replace(/^http/, "ws") + "/ws/live";
const fmt = (v: unknown) => v === null || v === undefined || v === "" ? "—" : String(v);
const time = (v: unknown) => { if (v === null || v === undefined) return "—"; const n = Number(v); const d = new Date(Number.isFinite(n) ? n * 1000 : String(v)); return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString(); };

export default function App() {
  const [status, setStatus] = useState<Status>({});
  const [networks, setNetworks] = useState<AnyRow[]>([]);
  const [devices, setDevices] = useState<AnyRow[]>([]);
  const [packets, setPackets] = useState<AnyRow[]>([]);
  const [connected, setConnected] = useState(false);
  const [apiError, setApiError] = useState("");
  const [filter, setFilter] = useState("");
  const wsRef = useRef<WebSocket | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [s, n, d, p] = await Promise.all([
        fetch(`${API}/api/status`).then(r => { if (!r.ok) throw new Error(`status ${r.status}`); return r.json(); }),
        fetch(`${API}/api/networks`).then(r => r.json()),
        fetch(`${API}/api/devices?limit=100`).then(r => r.json()),
        fetch(`${API}/api/packets?limit=100`).then(r => r.json())
      ]);
      setStatus(s); setNetworks(n); setDevices(d); setPackets(p); setApiError("");
    } catch (e) { setApiError(e instanceof Error ? e.message : "API unavailable"); }
  }, []);

  useEffect(() => { void refresh(); const id = window.setInterval(refresh, 5000); return () => window.clearInterval(id); }, [refresh]);

  useEffect(() => {
    let retry = 1000, timer = 0, alive = true;
    const connect = () => {
      if (!alive) return;
      const ws = new WebSocket(WS); wsRef.current = ws;
      ws.onopen = () => { setConnected(true); retry = 1000; };
      ws.onmessage = ev => {
        try {
          const m = JSON.parse(ev.data);
          if (m.type === "snapshot") {
            setStatus(m.status || {}); setNetworks(m.networks || []); setDevices(m.devices || []);
            setPackets((m.recent_packets || []).slice().reverse());
          } else if (m.type === "packet" && m.packet) {
            setPackets(old => [...old, m.packet].slice(-250));
          } else if (m.type === "status") setStatus(m.status || {});
          else if (m.type === "error") setApiError(m.message || "WebSocket error");
        } catch { /* ignore malformed transport messages */ }
      };
      ws.onclose = () => {
        setConnected(false);
        if (alive) { timer = window.setTimeout(connect, retry); retry = Math.min(retry * 2, 15000); }
      };
      ws.onerror = () => ws.close();
    };
    connect();
    return () => { alive = false; window.clearTimeout(timer); wsRef.current?.close(); };
  }, []);

  const filteredPackets = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return packets.slice(-100).reverse();
    return packets.filter(p => JSON.stringify([p.src_name,p.dst_name,p.src_nwk,p.dst_nwk,p.pan_id,p.epid,p.protocols,p.nwk_frame_type]).join(" ").toLowerCase().includes(q)).slice(-100).reverse();
  }, [packets, filter]);

  const traffic = useMemo(() => {
    const buckets = new Map<string, number>();
    packets.slice(-120).forEach(p => { const t = time(p.timestamp); buckets.set(t, (buckets.get(t) || 0) + 1); });
    return { labels: [...buckets.keys()], values: [...buckets.values()] };
  }, [packets]);
  const chartOption = {
    animation: false, tooltip: { trigger: "axis" }, grid: { left: 42, right: 18, top: 24, bottom: 30 },
    xAxis: { type: "category", data: traffic.labels, axisLabel: { color: "#91a4b7", hideOverlap: true } },
    yAxis: { type: "value", minInterval: 1, axisLabel: { color: "#91a4b7" }, splitLine: { lineStyle: { color: "#253746" } } },
    series: [{ name: "Packets", type: "bar", data: traffic.values, itemStyle: { color: "#54c6a5", borderRadius: [4,4,0,0] } }]
  };
  const errorStats = [
    ["Malformed", status.malformed, "Protocol/dissector flag; not automatically a radio fault."],
    ["Truncated", status.truncated, "Frame or captured data was shorter than expected."],
    ["Expert info", status.expert, "Wireshark expert notes/warnings; not necessarily fatal."],
    ["FCS status present", status.fcs_status_present, "Presence only—not a count of invalid checksums."]
  ] as const;

  return <main className="shell">
    <header className="topbar"><div><div className="eyebrow">IEEE 802.15.4 · ZIGBEE</div><h1>Zigbee Monitor</h1><p>Live radio traffic and network health</p></div>
      <div className="connection"><span className={`dot ${connected ? "on" : ""}`}/><span>{connected ? "LIVE STREAM" : "RECONNECTING"}</span><small>API: {status.capture || "unknown"}</small></div>
    </header>
    {apiError && <div className="alert">API connection issue: {apiError}. Check that the FastAPI service is running.</div>}
    <section className="metrics">
      <Metric label="Packets captured" value={fmt(status.packet_count ?? 0)} sub={`Last packet ${time(status.last_packet_at)}`}/>
      <Metric label="Networks seen" value={networks.length} sub="PAN ID / EPID groups"/>
      <Metric label="Devices resolved" value={devices.length} sub="Cross-layer device identities"/>
      <Metric label="Capture channel" value={fmt(status.session?.channel)} sub={`Capture ${status.capture || "unknown"}`}/>
    </section>
    <section className="grid-two">
      <Panel title="Packet activity" note="Recent packets received by the dashboard">
        <ReactECharts option={chartOption} style={{height: 245}} notMerge lazyUpdate/>
      </Panel>
      <Panel title="Error and diagnostic counters" note="Counts for the current capture session">
        <div className="error-grid">{errorStats.map(([label,value,desc]) => <div className="error-item" key={label}><div className="error-number">{value === undefined || value === null ? "N/A" : Number(value).toLocaleString()}</div><strong>{label}</strong><small>{desc}</small></div>)}</div>
        <div className="footnote">FCS status present does not mean FCS invalid. Capture-drop statistics are not currently exposed by this API.</div>
      </Panel>
    </section>
    <section className="grid-two">
      <Panel title="Networks" note="Observed PAN / Extended PAN combinations">
        <div className="table-wrap"><table><thead><tr><th>PAN ID</th><th>Extended PAN ID</th><th>Packets</th><th>Last seen</th></tr></thead><tbody>
          {networks.map((n,i)=><tr key={`${n.epid}-${n.pan_id}-${i}`}><td className="mono">{fmt(n.pan_id)}</td><td className="mono">{fmt(n.epid)}</td><td>{fmt(n.packets)}</td><td>{time(n.last_seen)}</td></tr>)}
          {!networks.length && <Empty cols={4}/>}
        </tbody></table></div>
      </Panel>
      <Panel title="Most active devices" note="Source + destination endpoint appearances; not unique packet counts">
        <div className="table-wrap"><table><thead><tr><th>Device</th><th>Status</th><th>Endpoints</th><th>NWK</th><th>WPAN</th></tr></thead><tbody>
          {devices.slice(0,12).map((d,i)=><tr key={d.device_key || i}><td><strong>{fmt(d.name || d.device_key)}</strong><small className="subline mono">{fmt(d.device_key)}</small></td><td><span className={`tag ${d.status || ""}`}>{fmt(d.status)}</span></td><td>{fmt(d.packet_count)}</td><td>{fmt(d.nwk_packets)}</td><td>{fmt(d.wpan_short_packets)}</td></tr>)}
          {!devices.length && <Empty cols={5}/>}
        </tbody></table></div>
      </Panel>
    </section>
    <Panel title="Recent packets" note="Newest first · live events appended through WebSocket">
      <div className="table-tools"><input value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter address, device, PAN, protocol…"/><span>{filteredPackets.length} shown</span></div>
      <div className="table-wrap packet-table"><table><thead><tr><th>Time</th><th>Frame</th><th>Network</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Flags</th></tr></thead><tbody>
        {filteredPackets.map((p,i)=><tr key={p.id || i}><td>{time(p.timestamp)}</td><td>{fmt(p.frame_number)}</td><td className="mono">{fmt(p.pan_id)}</td><td>{fmt(p.src_name || p.src_nwk || p.src_mac16)}<small className="subline">{fmt(p.src_status)}</small></td><td>{fmt(p.dst_name || p.dst_nwk || p.dst_mac16)}<small className="subline">{fmt(p.dst_status)}</small></td><td>{fmt(p.protocols || p.nwk_frame_type)}</td><td>{fmt(p.frame_length)}</td><td>{[p.is_malformed && "Malformed",p.is_truncated && "Truncated",p.has_expert_info && "Expert"].filter(Boolean).join(" · ") || "—"}</td></tr>)}
        {!filteredPackets.length && <Empty cols={8}/>}
      </tbody></table></div>
    </Panel>
    <footer>Dashboard reads the existing SQLite-backed API. Capture remains owned by the separate capture supervisor.</footer>
  </main>;
}
function Metric({label,value,sub}:{label:string;value:React.ReactNode;sub:string}) { return <div className="metric"><span>{label}</span><strong>{value}</strong><small>{sub}</small></div>; }
function Panel({title,note,children}:{title:string;note:string;children:React.ReactNode}) { return <section className="panel"><div className="panel-head"><div><h2>{title}</h2><p>{note}</p></div></div>{children}</section>; }
function Empty({cols}:{cols:number}) { return <tr><td colSpan={cols} className="empty">No data available yet</td></tr>; }
