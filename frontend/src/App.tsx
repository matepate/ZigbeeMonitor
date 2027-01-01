import SortableTable from "./SortableTable";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import TrafficHistory from "./TrafficHistory";
import ActivityHistory from "./ActivityHistory";
import TrafficPatterns from "./TrafficPatterns";
import AlertHistory from "./AlertHistory";
import DeviceMessages from "./DeviceMessages";
import CommunicationGraph from "./CommunicationGraph";
import RoutingTopology from "./RoutingTopology";
import DeviceHistory, { HistoryRequest } from "./DeviceHistory";
import NetworkHealth from "./NetworkHealth";
import NetworkAlerts, {useAlertMonitor} from "./NetworkAlerts";
import {StoragePanel,DeviceMonitor,useDeviceMonitoring} from "./MonitoringPanels";
import DashboardOverview from "./DashboardOverview";
import ForeignDevices from "./ForeignDevices";
import {DashboardNavigation,DashboardPanes,useDashboardTabs} from "./DashboardTabs";
import type {ViewId} from "./dashboardViews";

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
  const tabs=useDashboardTabs();
  const {navigate}=tabs;
  const alerts=useAlertMonitor(API);
  const battery=useDeviceMonitoring(API,tabs.location.view==="overview"||tabs.location.view==="devices/battery");
  const openHistory=useCallback((key:string,peer?:number,windowSeconds?:number,sessionId?:number)=>{
    setHistoryRequest(old=>({device:key,peer,windowSeconds,sessionId,nonce:(old?.nonce||0)+1}));
    navigate("devices/history","device-history");
  },[navigate]);
  const openDevice = useCallback((key:string)=>{setSelectedDevice(key);navigate("devices/messages","device-messages");},[navigate]);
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

  const errorStats = [
    ["Malformed", status.malformed, "Protocol/dissector flag; not automatically a radio fault."],
    ["Truncated", status.truncated, "Frame or captured data was shorter than expected."],
    ["Expert info", status.expert, "Wireshark expert notes/warnings; not necessarily fatal."],
    ["Incorrect FCS", Number(status.fcs_status_present || 0) > 0 ? status.incorrect_fcs : "N/A", "Explicit invalid IEEE 802.15.4 FCS reports; N/A when the capture provides no FCS status."]
  ] as const;

  // Every original panel is mounted in exactly one destination. Overview uses
  // shared live snapshots rather than duplicating the full diagnostics tables.
  const views:Record<ViewId,React.ReactNode>={
    "overview":<DashboardOverview status={status} networks={networks} devices={devices} packets={packets} airtime={airtime} alerts={alerts} battery={battery} onNavigate={navigate}/>,
    "traffic/live":<>
      <Panel id="channel-airtime" title="Channel airtime" note="Live rolling 60-second channel utilization · source frames counted once">
        <div className="airtime-summary">
          <div><span>Total observed airtime</span><strong>{airtime.total_utilization_pct == null ? "—" : fmt(airtime.total_utilization_pct)+"%"}</strong><small>{fmt(airtime.total_airtime_ms ?? 0)} ms in the last {fmt(airtime.effective_window_seconds ?? airtime.window_seconds ?? 60)} s</small></div>
          <div><span>Frames in window</span><strong>{fmt(airtime.sampled_packets ?? 0)}</strong><small>Frames with a decoded length</small></div>
        </div>
        <div className="grid-two airtime-tables">
          <div><h3>By network</h3><div className="table-wrap"><SortableTable><thead><tr><th>Network</th><th>Frames</th><th>Airtime</th><th>Channel share</th></tr></thead><tbody>
            {(airtime.networks || []).slice(0,10).map((n: AnyRow,i:number)=><tr key={`${n.epid}-${n.pan_id}-${i}`}><td data-sort-value={n.epid || String(n.pan_id ?? "")} className="mono">{fmt(n.epid || n.pan_id || "Unknown")}</td><td data-sort-value={n.packets}>{fmt(n.packets)}</td><td data-sort-value={n.airtime_ms}>{fmt(n.airtime_ms)} ms</td><td data-sort-value={n.utilization_pct}><strong>{fmt(n.utilization_pct)}%</strong></td></tr>)}
            {!(airtime.networks || []).length && <Empty cols={4}/>}
          </tbody></SortableTable></div></div>
          <div><h3>By device</h3><div className="table-wrap"><SortableTable><thead><tr><th>Device</th><th>Frames</th><th>Airtime</th><th>Channel share</th></tr></thead><tbody>
            {(airtime.devices || []).slice(0,10).map((d: AnyRow,i:number)=><tr key={d.device_key || i}><td data-sort-value={d.name || d.device_key}>{fmt(d.name || d.device_key || "Unresolved source")}</td><td data-sort-value={d.packets}>{fmt(d.packets)}</td><td data-sort-value={d.airtime_ms}>{fmt(d.airtime_ms)} ms</td><td data-sort-value={d.utilization_pct}><strong>{fmt(d.utilization_pct)}%</strong></td></tr>)}
            {!(airtime.devices || []).length && <Empty cols={4}/>}
          </tbody></SortableTable></div></div>
        </div>
        <div className="footnote">Estimate assumes 2.4 GHz IEEE 802.15.4 at 250 kbit/s and adds 6 PHY bytes to each captured frame length. It excludes unobserved traffic, CSMA backoff, acknowledgements not captured, retries not visible to the sniffer, and interference. Device attribution is by source address; unresolved sources are grouped separately.</div>
    </Panel>
      <Panel id="most-active-devices" title="Most active devices" note="Source + destination endpoint appearances; not unique packet counts">
        <div className="table-wrap"><SortableTable><thead><tr><th>Device</th><th>Status</th><th>Endpoints</th><th>NWK</th><th>WPAN</th></tr></thead><tbody>
          {devices.slice(0,12).map((d,i)=><tr key={d.device_key || i}><td data-sort-value={d.name || d.device_key}><button className="device-link" onClick={()=>openDevice(d.device_key)}>{fmt(d.name || d.device_key)}</button><small className="subline mono">{fmt(d.device_key)}</small></td><td data-sort-value={d.status}><span className={`tag ${d.status || ""}`}>{fmt(d.status)}</span></td><td data-sort-value={d.packet_count}>{fmt(d.packet_count)}</td><td data-sort-value={d.nwk_packets}>{fmt(d.nwk_packets)}</td><td data-sort-value={d.wpan_short_packets}>{fmt(d.wpan_short_packets)}</td></tr>)}
          {!devices.length && <Empty cols={5}/>}
        </tbody></SortableTable></div>
      </Panel>
    </>,
    "traffic/history":<><TrafficHistory api={API}/><ActivityHistory api={API}/></>,
    "traffic/patterns":<TrafficPatterns api={API}/>,
    "traffic/packets":<Panel id="recent-packets" title="Recent packets" note="Newest first · live events appended through WebSocket">
      <div className="table-tools"><input value={filter} onChange={e=>setFilter(e.target.value)} placeholder="Filter address, device, PAN, message…"/><span>{filteredPackets.length} shown</span></div>
      <div className="table-wrap packet-table"><SortableTable><thead><tr><th>Time</th><th>Frame</th><th>Network</th><th>Source</th><th>Destination</th><th>Protocol / message</th><th>Length</th><th>Flags</th></tr></thead><tbody>
        {filteredPackets.map((p,i)=><tr key={p.id || i}><td data-sort-value={p.timestamp}>{time(p.timestamp)}</td><td data-sort-value={p.frame_number}>{fmt(p.frame_number)}</td><td data-sort-value={p.pan_id} className="mono">{fmt(p.pan_id)}</td><td data-sort-value={p.src_name || String(p.src_nwk ?? p.src_mac16 ?? "")}>{fmt(p.src_name || p.src_nwk || p.src_mac16)}<small className="subline">{fmt(p.src_status)}</small></td><td data-sort-value={p.dst_name || String(p.dst_nwk ?? p.dst_mac16 ?? "")}>{fmt(p.dst_name || p.dst_nwk || p.dst_mac16)}<small className="subline">{fmt(p.dst_status)}</small></td><td data-sort-value={p.message_type || p.protocols || p.nwk_frame_type}>{fmt(p.message_type || p.protocols || p.nwk_frame_type)}<small className="subline">{[p.cluster_name,p.attribute_ids ? `Attributes ${p.attribute_ids}` : null,p.message_type ? p.protocols : null].filter(Boolean).join(" · ") || ""}</small></td><td data-sort-value={p.frame_length}>{fmt(p.frame_length)}</td><td data-sort-value={[p.is_malformed && "Malformed",p.is_truncated && "Truncated",p.has_expert_info && "Expert"].filter(Boolean).join(" · ")}>{[p.is_malformed && "Malformed",p.is_truncated && "Truncated",p.has_expert_info && "Expert"].filter(Boolean).join(" · ") || "—"}</td></tr>)}
        {!filteredPackets.length && <Empty cols={8}/>}
      </tbody></SortableTable></div>
    </Panel>,
    "networks/health":<>
      <Panel id="known-networks" title="Networks" note="Observed PAN / Extended PAN combinations">
        <div className="table-wrap"><SortableTable><thead><tr><th>PAN ID</th><th>Extended PAN ID</th><th>Coordinator</th><th>Packets</th><th>Last seen</th></tr></thead><tbody>
          {networks.map((n,i)=><tr key={`${n.epid}-${n.pan_id}-${i}`}><td data-sort-value={n.pan_id} className="mono">{fmt(n.pan_id)}</td><td data-sort-value={n.epid} className="mono">{fmt(n.epid)}</td><td data-sort-value={n.coordinator_name}>{n.coordinator_name || "—"}<small className="subline mono">NWK 0x0000</small></td><td data-sort-value={n.packets}>{fmt(n.packets)}</td><td data-sort-value={n.last_seen}>{time(n.last_seen)}</td></tr>)}
          {!networks.length && <Empty cols={5}/>}
        </tbody></SortableTable></div>
      </Panel>
      <NetworkHealth api={API} liveSessionId={status.session?.id} onOpenHistory={openHistory}/>
    </>,
    "networks/routing":<RoutingTopology api={API} sessionId={status.session?.id} onOpenDevice={openDevice} onOpenHistory={openHistory}/>,
    "networks/communication":<CommunicationGraph api={API} sessionId={status.session?.id} onOpenDevice={openDevice}/>,
    "devices/battery":<DeviceMonitor api={API} snapshot={battery} onOpenHistory={openHistory}/>,
    "devices/history":<DeviceHistory api={API} liveSessionId={status.session?.id} request={historyRequest}/>,
    "devices/messages":<DeviceMessages api={API} devices={deviceChoices} selected={selectedDevice} onSelect={setSelectedDevice} sessionId={status.session?.id} onOpenHistory={openHistory}/>,
    "devices/foreign":<ForeignDevices api={API}/>,
    "alerts/active":<NetworkAlerts monitor={alerts} onOpenHistory={openHistory}/>,
    "alerts/history":<AlertHistory api={API} onOpenHistory={openHistory}/>,
    "system/capture":<>
      <section className="metrics capture-metrics">
        <Metric label="Capture channel" value={fmt(status.session?.channel)} sub={`Capture ${status.capture || "unknown"}`}/>
        <Metric label="Capture session" value={fmt(status.session?.id)} sub={`Last packet ${time(status.last_packet_at)}`}/>
        <Metric label="WebSocket" value={connected?"Connected":"Reconnecting"} sub="Live packet stream"/>
        <Metric label="Packets retained" value={fmt(status.packet_count)} sub="Latest session"/>
      </section>
      <Panel id="capture-diagnostics" title="Error and diagnostic counters" note="Counts for the current capture session">
        <div className="error-grid">{errorStats.map(([label,value,desc]) => <div className="error-item" key={label}><div className="error-number">{value === undefined || value === null || value === "N/A" ? "N/A" : Number(value).toLocaleString()}</div><strong>{label}</strong><small>{desc}</small></div>)}</div>
        <div className="footnote">FCS status present does not mean FCS invalid. Capture-drop statistics are not currently exposed by this API.</div>
    </Panel>
    </>,
    "system/storage":<StoragePanel api={API}/>,
  };

  return <main className="shell">
    <header className="topbar"><div><div className="eyebrow">IEEE 802.15.4 · ZIGBEE</div><h1>Zigbee Monitor</h1><p>Live radio traffic and network health</p></div>
      <div className="connection"><span className={`dot ${connected ? "on" : ""}`}/><span>{connected ? "LIVE STREAM" : "RECONNECTING"}</span><small>Capture: {status.capture || "unknown"} · Channel {fmt(status.session?.channel)}</small></div>
    </header>
    {status.session?.retained_from != null && <div className="alert">Packet history was pruned by retention. Available evidence starts {new Date(Number(status.session.retained_from)*1000).toLocaleString()}. Counts reflect retained packets.</div>}
    {apiError && <div className="alert">API connection issue: {apiError}. Check that the FastAPI service is running.</div>}
    <DashboardNavigation tabs={tabs} activeAlerts={alerts.error||alerts.data?.monitor.status==="error"?null:alerts.data?.active_count??null}/>
    <DashboardPanes tabs={tabs} views={views}/>
    <footer>Dashboard reads the existing SQLite-backed API. Capture remains owned by the separate capture supervisor.</footer>
  </main>;
}
function Metric({label,value,sub}:{label:string;value:React.ReactNode;sub:string}) { return <div className="metric"><span>{label}</span><strong>{value}</strong><small>{sub}</small></div>; }
function Panel({id,title,note,children}:{id:string;title:string;note:string;children:React.ReactNode}) { return <section className="panel" id={id}><div className="panel-head"><div><h2>{title}</h2><p>{note}</p></div></div>{children}</section>; }
function Empty({cols}:{cols:number}) { return <tr><td colSpan={cols} className="empty">No data available yet</td></tr>; }
