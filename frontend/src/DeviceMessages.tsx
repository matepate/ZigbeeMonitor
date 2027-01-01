import {useViewActive} from "./DashboardTabs";
import {SESSION_RANGES,refreshInterval} from "./historyRanges";
import SortableTable from "./SortableTable";
import { memo, useEffect, useMemo, useState } from "react";
import ReactECharts from "echarts-for-react";

type Device = { device_key: string; name?: string; status?: string };
type Counts = { outgoing: number; incoming: number; endpoint_count: number };
type Message = Counts & { layer: string; message_type: string; cluster_id: number | null; cluster_name: string | null; outgoing_airtime_ms: number | null; outgoing_length_available: number | null };
type Cluster = Counts & { cluster_id: number; cluster_name: string | null };
type Security = Counts & { state: string };
type Point = { timestamp: number; outgoing_per_second: number; incoming_per_second: number };
type Detail = { device_key: string; session_id: number | null; window_start: number; window_end: number; bucket_seconds: number; incoming: number; outgoing: number; classified_endpoints: number; outgoing_airtime_ms: number; messages: Message[]; clusters: Cluster[]; security: Security[]; timeline: Point[] };
type Direction = "both" | "outgoing" | "incoming";

const integer = (n: number) => n.toLocaleString();
const hex = (n: number | null) => n == null ? "—" : `0x${n.toString(16).padStart(4, "0").toUpperCase()}`;
const label = (device: Device) => device.name ? `${device.name} · ${device.device_key}` : device.device_key;
const securityLabels: Record<string, string> = {
  decryption_observed: "Decryption observed",
  partially_decrypted: "Decryption observed, encrypted payload remains",
  encrypted: "Encrypted payload remains",
  secured_unknown: "Security flag set, result unknown",
  no_security_flag: "No security flag set in decoded headers",
  unknown: "Security status unavailable",
  not_recorded: "Not recorded (older capture)",
};

function DeviceMessages({ api, devices, selected, onSelect, sessionId, onOpenHistory }: {
  api: string; devices: Device[]; selected: string; onSelect: (key: string) => void; sessionId?: number; onOpenHistory: (key:string)=>void;
}) {
  const active=useViewActive();
  const [rangeRevision,setRangeRevision]=useState(0);
  const [windowSeconds, setWindowSeconds] = useState(300);
  const [direction, setDirection] = useState<Direction>("both");
  const [latest, setLatest] = useState<{key:string; data:Detail} | null>(null);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const choices = useMemo(() => [...devices].filter(d => d.device_key).sort((a,b) => label(a).localeCompare(label(b))), [devices]);
  const effective = selected || devices.find(d => d.device_key)?.device_key || "";

  const detailKey=JSON.stringify([api,effective,windowSeconds,sessionId]);
  const detail=latest?.key===detailKey?latest.data:null;

  useEffect(() => { if (!selected && effective) onSelect(effective); }, [selected, effective, onSelect]);

  useEffect(() => {
    if(!active)return;
    setError("");
    if (!effective) return;
    let alive = true;
    let timer: number | undefined;
    const controller = new AbortController();
    const load = async () => {
      try {
        const params = new URLSearchParams({ device_key: effective, window_seconds: String(windowSeconds) });
        const response = await fetch(`${api}/api/device-messages?${params}`, { signal: controller.signal });
        if (!response.ok) throw new Error(response.status === 404 ? "Device-message API not found. Restart the updated backend." : `API status ${response.status}`);
        const result: Detail = await response.json();
        if (alive) { setLatest({key:detailKey,data:result}); setError(""); }
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : "Unable to load message statistics");
      } finally {
        const interval=refreshInterval(windowSeconds,5000);if(alive&&interval!==null)timer=window.setTimeout(load,interval);
      }
    };
    void load();
    return () => { alive = false; controller.abort(); window.clearTimeout(timer); };
  }, [active,api, effective, windowSeconds, detailKey,rangeRevision]);

  const count = (r: Counts) => direction === "both" ? r.endpoint_count : r[direction];
  const matches = (r: Message) => `${r.message_type} ${r.cluster_name || ""} ${hex(r.cluster_id)}`.toLowerCase().includes(query.trim().toLowerCase());
  const messages = (detail?.messages || []).filter(r => count(r) > 0 && matches(r)).sort((a,b) => count(b) - count(a));
  const clusters = (detail?.clusters || []).filter(r => count(r) > 0).sort((a,b) => count(b) - count(a));
  const security = (detail?.security || []).filter(r => count(r) > 0).sort((a,b) => count(b) - count(a));
  const selectedName = choices.find(d => d.device_key === effective)?.name;
  const chart = useMemo(() => ({
    animation: false,
    tooltip: { trigger: "axis", valueFormatter: (v: number) => `${v} /s` },
    legend: { textStyle: {color: "#91a4b7"}, top: 0 },
    grid: {left: 52, right: 18, top: 35, bottom: 36},
    xAxis: {type: "time", axisLabel: {color: "#91a4b7", hideOverlap: true}},
    yAxis: {type: "value", min: 0, name: "Frames/s", nameTextStyle: {color: "#91a4b7"}, axisLabel: {color:"#91a4b7"}, splitLine: {lineStyle:{color:"#253746"}}},
    series: [
      ...(direction !== "incoming" ? [{ name: "Outgoing", type: "line", showSymbol: false, itemStyle: {color:"#54c6a5"}, data: detail?.timeline.map(p => [p.timestamp * 1000,p.outgoing_per_second]) || [] }] : []),
      ...(direction !== "outgoing" ? [{ name: "Incoming", type: "line", showSymbol: false, itemStyle: {color:"#76a8e7"}, data: detail?.timeline.map(p => [p.timestamp * 1000,p.incoming_per_second]) || [] }] : []),
    ],
  }), [detail, direction]);

  return <section className="panel device-messages" id="device-messages">
    <div className="panel-head"><h2>Device message details</h2><p>Decoded Zigbee commands, clusters and traffic direction · current capture session</p></div>
    <div className="message-controls">
      <label className="device-select">Device<select aria-label="Device" value={effective} onChange={e=>onSelect(e.target.value)} disabled={!choices.length && !effective}>
        {!effective && <option value="">No resolved devices yet</option>}
        {!!effective && !choices.some(d=>d.device_key===effective) && <option value={effective}>{effective}</option>}
        {choices.map(d=><option key={d.device_key} value={d.device_key}>{label(d)}</option>)}
      </select></label>
      <label>Time range<select aria-label="Time range" value={windowSeconds} onChange={e=>setWindowSeconds(Number(e.target.value))}>
        {SESSION_RANGES.map(([n,label])=><option key={n} value={n}>{label}</option>)}</select></label>
      <button className="graph-button" onClick={()=>setRangeRevision(v=>v+1)}>Refresh range</button>{refreshInterval(windowSeconds,5000)===null&&<span className="graph-limit-note">Long range: manual refresh</span>}
      <label>Direction<select aria-label="Direction" value={direction} onChange={e=>setDirection(e.target.value as Direction)}><option value="both">Both directions</option><option value="outgoing">Outgoing</option><option value="incoming">Incoming</option></select></label>
      {effective&&<button className="graph-button" onClick={()=>onOpenHistory(effective)}>Link &amp; routing history</button>}
    </div>
    {error && <div className="alert" role="status">{error}{detail ? " · Showing last successful update." : ""}</div>}
    {!effective ? <div className="empty">Capture traffic from a device with a network-scoped identity to see its messages.</div> : !detail ? <div className="empty">{error ? "No message statistics available." : "Loading message statistics…"}</div> : <>
      <div className="message-summary">
        <div><span>Outgoing frames</span><strong>{integer(detail.outgoing)}</strong></div>
        <div><span>Incoming frames</span><strong>{integer(detail.incoming)}</strong></div>
        <div><span>Analyzed endpoints</span><strong>{integer(detail.classified_endpoints)} / {integer(detail.outgoing+detail.incoming)}</strong></div>
        <div><span>Estimated outgoing airtime</span><strong>{detail.outgoing && detail.messages.some(r => (r.outgoing_length_available || 0)>0) ? `${detail.outgoing_airtime_ms.toLocaleString()} ms` : detail.outgoing ? "N/A" : "0 ms"}</strong></div>
      </div>
      {detail.outgoing+detail.incoming > 0 && detail.classified_endpoints === 0 && <div className="alert">These packets predate message classification. Restart capture with the updated backend to populate commands; historical rows are preserved.</div>}
      {detail.outgoing+detail.incoming === 0 && <div className="empty">No endpoint traffic for {selectedName || effective} in this time range. Try the entire session.</div>}
      <div className="message-chart"><h3>Message rate</h3><ReactECharts option={chart} style={{height: 225}} notMerge lazyUpdate/></div>
      <div className="message-table-head"><h3>Message types</h3><input aria-label="Filter message types" placeholder="Filter message or cluster…" value={query} onChange={e=>setQuery(e.target.value)}/></div>
      <div className="table-wrap message-table"><SortableTable><thead><tr><th>Message type</th><th>Cluster</th><th>Outgoing</th><th>Incoming</th><th>Outgoing airtime</th></tr></thead><tbody>
        {messages.map(r=><tr key={`${r.layer}|${r.message_type}|${r.cluster_id}|${r.cluster_name}`}><td data-sort-value={r.message_type}><strong>{r.message_type}</strong></td><td data-sort-value={r.cluster_name || hex(r.cluster_id)}>{r.cluster_name || "—"}{r.cluster_id!=null && <small className="subline mono">{hex(r.cluster_id)}</small>}</td><td data-sort-value={r.outgoing}>{integer(r.outgoing)}</td><td data-sort-value={r.incoming}>{integer(r.incoming)}</td><td data-sort-value={r.outgoing&&r.outgoing_length_available?r.outgoing_airtime_ms:null}>{r.outgoing ? (r.outgoing_length_available ? `${r.outgoing_airtime_ms?.toLocaleString()} ms` : "N/A") : "—"}</td></tr>)}
        {!messages.length && <tr><td className="empty" colSpan={5}>No matching message types</td></tr>}
      </tbody></SortableTable></div>
      <div className="grid-two message-lower">
        <div><h3>Cluster activity</h3><div className="table-wrap message-table"><SortableTable><thead><tr><th>Cluster</th><th>Outgoing</th><th>Incoming</th></tr></thead><tbody>
          {clusters.map(r=><tr key={`${r.cluster_id}-${r.cluster_name}`}><td data-sort-value={r.cluster_name || hex(r.cluster_id)}>{r.cluster_name || hex(r.cluster_id)}<small className="subline mono">{hex(r.cluster_id)}</small></td><td data-sort-value={r.outgoing}>{integer(r.outgoing)}</td><td data-sort-value={r.incoming}>{integer(r.incoming)}</td></tr>)}
          {!clusters.length && <tr><td className="empty" colSpan={3}>No decoded cluster IDs</td></tr>}
        </tbody></SortableTable></div></div>
        <div><h3>Decryption and security evidence</h3><div className="table-wrap message-table"><SortableTable><thead><tr><th>Status</th><th>Outgoing</th><th>Incoming</th></tr></thead><tbody>
          {security.map(r=><tr key={r.state}><td data-sort-value={securityLabels[r.state] || r.state}>{securityLabels[r.state] || r.state}</td><td data-sort-value={r.outgoing}>{integer(r.outgoing)}</td><td data-sort-value={r.incoming}>{integer(r.incoming)}</td></tr>)}
          {!security.length && <tr><td className="empty" colSpan={3}>No security observations</td></tr>}
        </tbody></SortableTable></div></div>
      </div>
      <div className="footnote">Counts are observed source/destination appearances, not unique application messages or confirmed deliveries. Forwarded or retried frames may repeat; outgoing airtime follows the NWK origin when available, not necessarily the physical hop transmitter. Decryption evidence does not guarantee every security layer was decoded.</div>
    </>}
  </section>;
}

export default memo(DeviceMessages);
