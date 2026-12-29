import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import ReactECharts from "echarts-for-react";
import DeviceMessages from "./DeviceMessages";
import CommunicationGraph from "./CommunicationGraph";
import RoutingTopology from "./RoutingTopology";
import DeviceHistory, { HistoryRequest } from "./DeviceHistory";
import NetworkHealth from "./NetworkHealth";
import NetworkAlerts from "./NetworkAlerts";
import {StoragePanel,DeviceMonitor} from "./MonitoringPanels";

type AnyRow = Record<string, any>;
type Status = AnyRow & { capture?: string; packet_count?: number; malformed?: number; truncated?: number; expert?: number; fcs_status_present?: number };
const env = (import.meta as any).env;
const API = (env.VITE_API_BASE ?? (env.PROD ? "" : "http://127.0.0.1:8000")).replace(/\/$/, "");
const wsUrl = new URL(API + "/ws/live", window.location.origin);
wsUrl.protocol = wsUrl.protocol === "https:" ? "wss:" : "ws:";
const WS = wsUrl.toString();
async function fetchJSON(path: string) {
  const response = await fetch(API + path);
  if (!response.ok) throw new Error(`${path.split("?")[0]}: HTTP ${response.status}`);
  return response.json();
}
const fmt = (v: unknown) => v === null || v === undefined || v === "" ? "—" : String(v);
const time = (v: unknown) => { if (v === null || v === undefined) return "—"; const n = Number(v); const d = new Date(Number.isFinite(n) ? n * 1000 : String(v)); return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString(); };

export default function App() {
  const [status, setStatus] = useState<Status>({});
  const [networks, setNetworks] = useState<AnyRow[]>([]);
  const [devices, setDevices] = useState<AnyRow[]>([]);
  const [packets, setPackets] = useState<AnyRow[]>([]);
  const [airtime, setAirtime] = useState<AnyRow>({});
  const [connected, setConnected] = useState(false);
  const [apiError, setApiError] = useState("");
  const [filter, setFilter] = useState("");
  const [selectedDevice, setSelectedDevice] = useState("");
  const [historyRequest,setHistoryRequest]=useState<HistoryRequest|null>(null);
  const openHistory=useCallback((key:string,peer?:number,windowSeconds?:number,sessionId?:number)=>{
    setHistoryRequest(old=>({device:key,peer,windowSeconds,sessionId,nonce:(old?.nonce||0)+1}));
    document.getElementById("device-history")?.scrollIntoView({behavior:"smooth",block:"start"});
  },[]);
  const openDevice = useCallback((key:string)=>{setSelectedDevice(key);document.getElementById("device-messages")?.scrollIntoView({behavior:"smooth",block:"start"});}, []);
  const wsRef = useRef<WebSocket | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [s, n, d, p, a] = await Promise.all([
        fetchJSON("/api/status"),
        fetchJSON("/api/networks"),
        fetchJSON("/api/devices?limit=1000"),
        fetchJSON("/api/packets?limit=100"),
        fetchJSON("/api/airtime?window_seconds=60")
      ]);
      setStatus(s); setNetworks(n); setDevices(d); setPackets(p.slice().reverse()); setAirtime(a); setApiError("");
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
            setPackets((m.recent_packets || []).slice().reverse()); setAirtime(m.airtime || {});
          } else if (m.type === "packet" && m.packet) {
            setPackets(old => [...old.filter(p => p.id !== m.packet.id), m.packet].sort((a,b) => a.id-b.id).slice(-250));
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

  const deviceChoices = useMemo(() => devices.filter(d=>typeof d.device_key === "string").map(d=>({device_key:d.device_key,name:d.name,status:d.status})), [devices]);

  const filteredPackets = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return packets.slice(-100).reverse();
    return packets.filter(p => [p.src_name,p.dst_name,p.src_nwk,p.dst_nwk,p.pan_id,p.epid,p.protocols,p.nwk_frame_type,p.message_type,p.cluster_name,p.attribute_ids].join(" ").toLowerCase().includes(q)).slice(-100).reverse();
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
    ["Incorrect FCS", Number(status.fcs_status_present || 0) > 0 ? status.incorrect_fcs : "N/A", "Explicit invalid IEEE 802.15.4 FCS reports; N/A when the capture provides no FCS status."]
  ] as const;

  return <main className="shell">
    <header className="topbar"><div><div className="eyebrow">IEEE 802.15.4 · ZIGBEE</div><h1>Zigbee Monitor</h1><p>Live radio traffic and network health</p></div>
      <div className="connection"><span className={`dot ${connected ? "on" : ""}`}/><span>{connected ? "LIVE STREAM" : "RECONNECTING"}</span><small>API: {status.capture || "unknown"}</small></div>
    </header>
    {status.session?.retained_from != null && <div className="alert">Packet history was pruned by retention. Available evidence starts {new Date(Number(status.session.retained_from)*1000).toLocaleString()}. Counts reflect retained packets.</div>}
    {apiError && <div className="alert">API connection issue: {apiError}. Check that the FastAPI service is running.</div>}
    <section className="metrics">
      <Metric label="Packets retained" value={fmt(status.packet_count ?? 0)} sub={`Last packet ${time(status.last_packet_at)}`}/>
      <Metric label="Networks seen" value={networks.length} sub="PAN ID / EPID groups"/>
      <Metric label="Devices resolved" value={devices.length} sub="Cross-layer device identities"/>
      <Metric label="Capture channel" value={fmt(status.session?.channel)} sub={`Capture ${status.capture || "unknown"}`}/>
    </section>
    <NetworkAlerts api={API} onOpenHistory={openHistory}/>
    <StoragePanel api={API}/>
    <DeviceMonitor api={API} onOpenHistory={openHistory}/>
    <NetworkHealth api={API} liveSessionId={status.session?.id} onOpenHistory={openHistory}/>
    <section className="grid-two">
      <Panel title="Packet activity" note="Recent packets received by the dashboard">
        <ReactECharts option={chartOption} style={{height: 245}} notMerge lazyUpdate/>
      </Panel>
      <Panel title="Error and diagnostic counters" note="Counts for the current capture session">
        <div className="error-grid">{errorStats.map(([label,value,desc]) => <div className="error-item" key={label}><div className="error-number">{value === undefined || value === null || value === "N/A" ? "N/A" : Number(value).toLocaleString()}</div><strong>{label}</strong><small>{desc}</small></div>)}</div>
        <div className="footnote">FCS status present does not mean FCS invalid. Capture-drop statistics are not currently exposed by this API.</div>
      </Panel>
    </section>
    <Panel title="Channel airtime" note="Estimated rolling 60-second channel utilization · source frames counted once">
        <div className="airtime-summary">
          <div><span>Total observed airtime</span><strong>{airtime.total_utilization_pct == null ? "—" : fmt(airtime.total_utilization_pct)+"%"}</strong><small>{fmt(airtime.total_airtime_ms ?? 0)} ms in the last {fmt(airtime.effective_window_seconds ?? airtime.window_seconds ?? 60)} s</small></div>
          <div><span>Frames in window</span><strong>{fmt(airtime.sampled_packets ?? 0)}</strong><small>Frames with a decoded length</small></div>
        </div>
        <div className="grid-two airtime-tables">
          <div><h3>By network</h3><div className="table-wrap"><table><thead><tr><th>Network</th><th>Frames</th><th>Airtime</th><th>Channel share</th></tr></thead><tbody>
            {(airtime.networks || []).slice(0,10).map((n: AnyRow,i:number)=><tr key={`${n.epid}-${n.pan_id}-${i}`}><td className="mono">{fmt(n.epid || n.pan_id || "Unknown")}</td><td>{fmt(n.packets)}</td><td>{fmt(n.airtime_ms)} ms</td><td><strong>{fmt(n.utilization_pct)}%</strong></td></tr>)}
            {!(airtime.networks || []).length && <Empty cols={4}/>}
          </tbody></table></div></div>
          <div><h3>By device</h3><div className="table-wrap"><table><thead><tr><th>Device</th><th>Frames</th><th>Airtime</th><th>Channel share</th></tr></thead><tbody>
            {(airtime.devices || []).slice(0,10).map((d: AnyRow,i:number)=><tr key={d.device_key || i}><td>{fmt(d.name || d.device_key || "Unresolved source")}</td><td>{fmt(d.packets)}</td><td>{fmt(d.airtime_ms)} ms</td><td><strong>{fmt(d.utilization_pct)}%</strong></td></tr>)}
            {!(airtime.devices || []).length && <Empty cols={4}/>}
          </tbody></table></div></div>
        </div>
        <div className="footnote">Estimate assumes 2.4 GHz IEEE 802.15.4 at 250 kbit/s and adds 6 PHY bytes to each captured frame length. It excludes unobserved traffic, CSMA backoff, acknowledgements not captured, retries not visible to the sniffer, and interference. Device attribution is by source address; unresolved sources are grouped separately.</div>
    </Panel>
    <section className="grid-two network-device-grid">
      <Panel title="Networks" note="Observed PAN / Extended PAN combinations">
        <div className="table-wrap"><table><thead><tr><th>PAN ID</th><th>Extended PAN ID</th><th>Coordinator</th><th>Packets</th><th>Last seen</th></tr></thead><tbody>
          {networks.map((n,i)=><tr key={`${n.epid}-${n.pan_id}-${i}`}><td className="mono">{fmt(n.pan_id)}</td><td className="mono">{fmt(n.epid)}</td><td>{n.coordinator_name || "—"}<small className="subline mono">NWK 0x0000</small></td><td>{fmt(n.packets)}</td><td>{time(n.last_seen)}</td></tr>)}
          {!networks.length && <Empty cols={5}/>}
        </tbody></table></div>
      </Panel>
      <Panel title="Most active devices" note="Source + destination endpoint appearances; not unique packet counts">
        <div className="table-wrap"><table><thead><tr><th>Device</th><th>Status</th><th>Endpoints</th><th>NWK</th><th>WPAN</th></tr></thead><tbody>
          {devices.slice(0,12).map((d,i)=><tr key={d.device_key || i}><td><button className="device-link" onClick={()=>{setSelectedDevice(d.device_key); document.getElementById("device-messages")?.scrollIntoView({behavior:"smooth",block:"start"});}}>{fmt(d.name || d.device_key)}</button><small className="subline mono">{fmt(d.device_key)}</small></td><td><span className={`tag ${d.status || ""}`}>{fmt(d.status)}</span></td><td>{fmt(d.packet_count)}</td><td>{fmt(d.nwk_packets)}</td><td>{fmt(d.wpan_short_packets)}</td></tr>)}
          {!devices.length && <Empty cols={5}/>}
        </tbody></table></div>
      </Panel>
    </section>
    <RoutingTopology api={API} sessionId={status.session?.id} onOpenDevice={openDevice} onOpenHistory={openHistory}/>
    <DeviceHistory api={API} liveSessionId={status.session?.id} request={historyRequest}/>
    <CommunicationGraph api={API} sessionId={status.session?.id} onOpenDevice={openDevice}/>
    <DeviceMessages api={API} devices={deviceChoices} selected={selectedDevice} onSelect={setSelectedDevice} sessionId={status.session?.id} onOpenHistory={openHistory}/>
    <Panel title="Recent packets" note="Newest first · live events appended through WebSocket">
      <div className="table-tools"><input value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter address, device, PAN, message…"/><span>{filteredPackets.length} shown</span></div>
      <div className="table-wrap packet-table"><table><thead><tr><th>Time</th><th>Frame</th><th>Network</th><th>Source</th><th>Destination</th><th>Protocol / message</th><th>Length</th><th>Flags</th></tr></thead><tbody>
        {filteredPackets.map((p,i)=><tr key={p.id || i}><td>{time(p.timestamp)}</td><td>{fmt(p.frame_number)}</td><td className="mono">{fmt(p.pan_id)}</td><td>{fmt(p.src_name || p.src_nwk || p.src_mac16)}<small className="subline">{fmt(p.src_status)}</small></td><td>{fmt(p.dst_name || p.dst_nwk || p.dst_mac16)}<small className="subline">{fmt(p.dst_status)}</small></td><td>{fmt(p.message_type || p.protocols || p.nwk_frame_type)}<small className="subline">{[p.cluster_name,p.attribute_ids ? `Attributes ${p.attribute_ids}` : null,p.message_type ? p.protocols : null].filter(Boolean).join(" · ") || ""}</small></td><td>{fmt(p.frame_length)}</td><td>{[p.is_malformed && "Malformed",p.is_truncated && "Truncated",p.has_expert_info && "Expert"].filter(Boolean).join(" · ") || "—"}</td></tr>)}
        {!filteredPackets.length && <Empty cols={8}/>}
      </tbody></table></div>
    </Panel>
    <footer>Dashboard reads the existing SQLite-backed API. Capture remains owned by the separate capture supervisor.</footer>
  </main>;
}
function Metric({label,value,sub}:{label:string;value:React.ReactNode;sub:string}) { return <div className="metric"><span>{label}</span><strong>{value}</strong><small>{sub}</small></div>; }
function Panel({title,note,children}:{title:string;note:string;children:React.ReactNode}) { return <section className="panel"><div className="panel-head"><div><h2>{title}</h2><p>{note}</p></div></div>{children}</section>; }
function Empty({cols}:{cols:number}) { return <tr><td colSpan={cols} className="empty">No data available yet</td></tr>; }
