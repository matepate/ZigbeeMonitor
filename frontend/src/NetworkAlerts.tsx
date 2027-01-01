import SortableTable from "./SortableTable";
import { memo, useEffect, useRef, useState } from "react";

type Metric="airtime_pct"|"retry_pct"|"hop_changes"|"advertised_changes"|"battery_pct"|"inactivity_seconds"|"battery_critical_pct"|"ias_battery_low"|"battery_missing_seconds"|"battery_very_missing_seconds"|"extended_inactivity_seconds"|"rapid_discharge"|"battery_replacement";
type Scope="channel"|"network"|"device";
type RuleConfig={enabled:boolean;window_seconds:number;settle_seconds:number;raise_after:number;clear_after:number;recovery_ratio:number;min_retry_frames:number;min_route_comparisons:number;min_airtime_frames:number;thresholds:Record<string,number|null>};
type Measurement={value:number|null;count:number;denominator:number;window_start:number;window_end:number;observed_at?:number|null};
type Incident={id:number;scope:Scope;scope_id:string;network_id:string|null;name:string;metric:Metric;label:string;threshold:number;recovery_threshold:number;
  session_id:number;channel:number;status:"active"|"recovered"|"closed";opened_at:number;ended_at:number|null;end_reason:string|null;
  first_breach_window_end:number;last_observed_at:number;last_checked_at:number;last_value:number;peak_value:number;last_measurement:Measurement;
  evidence_available:boolean;unavailable_reason:string|null};
type Monitor={status:string;error?:string|null;config?:RuleConfig;config_path?:string;database_path?:string;last_window_start?:number;last_window_end?:number;
  checked_at?:number;pending_count?:number;evaluated_rules?:number;usable_rules?:number;session?:{id:number;channel:number}|null};
type Mqtt={enabled:boolean;state:string;config_path:string;host:string|null;port:number|null;topic_prefix:string;client_id:string;tls:boolean;pending:number;other_destination_pending:number;last_published_at:number|null;error:string|null};
type Response={monitor:Monitor;active:Incident[];history:Incident[];active_count:number;mqtt?:Mqtt};
const stamp=(t?:number|null)=>t==null?"—":new Date(t*1000).toLocaleString();
const fmt=(v:number|null|undefined)=>v==null?"—":v.toLocaleString(undefined,{maximumFractionDigits:2});
const value=(v:number|null|undefined,m:Metric)=>v==null?"—":m.endsWith("_seconds")?(v>=3600?fmt(v/3600)+" h":v>=60?fmt(v/60)+" min":fmt(v)+" s"):fmt(v)+(m.endsWith("_pct")?"%":m==="rapid_discharge"?" %/day":"");
const scopeLabel:Record<Scope,string>={channel:"Channel",network:"Coordinator",device:"Device"};
const metricLabels:Record<Metric,string>={airtime_pct:"Channel airtime",retry_pct:"MAC repeat rate",hop_changes:"Observed hop changes",advertised_changes:"Advertised path changes",battery_pct:"Low battery",inactivity_seconds:"Device inactivity",battery_critical_pct:"Critical battery",ias_battery_low:"Battery low flag",battery_missing_seconds:"Missing battery report",battery_very_missing_seconds:"Very outdated battery report",extended_inactivity_seconds:"Extended inactivity",rapid_discharge:"Rapid battery discharge",battery_replacement:"Possible battery replacement"};
const reasons:Record<string,string>={threshold_cleared:"Recovery threshold met",configuration_changed:"Rules changed",disabled:"Monitoring disabled",capture_changed:"Capture changed",capture_ended:"Capture ended"};
const statusLabels:Record<string,string>={starting:"Starting",monitoring:"Monitoring",warming_up:"Waiting for a complete window",waiting_for_capture:"Waiting for capture",capture_ended:"Capture ended",capture_stale:"Capture heartbeat stale",capture_retention_gap:"Packet window pruned · device state only",disabled:"Disabled",error:"Paused · error"};
const ruleLabels:Record<string,string>={channel_airtime_pct:"Channel airtime",network_retry_pct:"Coordinator MAC repeat rate",device_retry_pct:"Device MAC repeat rate",network_hop_changes:"Coordinator hop changes",device_hop_changes:"Device hop changes",network_advertised_changes:"Coordinator advertised path changes",device_advertised_changes:"Device advertised path changes"};

// One shared poll and notification owner, independent of the visible tab.
export function useAlertMonitor(api:string){
  const [data,setData]=useState<Response|null>(null),[error,setError]=useState("");
  const [notify,setNotify]=useState(false),[perm,setPerm]=useState(typeof Notification==="undefined"?"unsupported":Notification.permission);
  const seen=useRef<Set<number>|null>(null), notificationRef=useRef(false);
  useEffect(()=>{
    try{const enabled=localStorage.getItem("zigbee-alert-browser-notifications")==="true"&&typeof Notification!=="undefined"&&Notification.permission==="granted";
      notificationRef.current=enabled;setNotify(enabled);}catch{/* storage unavailable */}
  },[]);
  const toggleNotification=async()=>{
    if(typeof Notification==="undefined")return;
    if(notify){notificationRef.current=false;setNotify(false);try{localStorage.setItem("zigbee-alert-browser-notifications","false");}catch{}return;}
    try{
      const p=await Notification.requestPermission();setPerm(p);
      if(p==="granted"){notificationRef.current=true;setNotify(true);try{localStorage.setItem("zigbee-alert-browser-notifications","true");}catch{}}
    }catch{setPerm("unavailable");}
  };
  useEffect(()=>{
    let alive=true,timer:number|undefined;const abort=new AbortController();
    async function poll(){
      try{
        const r=await fetch(api+"/api/alerts?limit=100",{signal:abort.signal,cache:"no-store"});
        if(!r.ok)throw new Error(r.status===404?"Restart the updated API to enable automatic alerts.":`Alert API response ${r.status}`);
        const result:Response=await r.json();if(!alive)return;
        // An initial snapshot is not a new incident. Only notify on newly
        // observed incident IDs; server history and logs work without a tab.
        if(result.monitor.status!=="error"){
          const ids=new Set(result.active.map(a=>a.id));
          if(seen.current&&notificationRef.current&&typeof Notification!=="undefined"&&Notification.permission==="granted"){
            for(const a of result.active.filter(a=>!seen.current?.has(a.id))){
              try{new Notification(`Zigbee: ${a.label}`,{body:`${a.name} · ${value(a.last_value,a.metric)} ${(a.metric==="battery_pct"||a.metric==="battery_critical_pct")?"≤":"≥"} ${value(a.threshold,a.metric)} · ch ${a.channel}`,tag:`zigbee-alert-${a.id}`});}catch{/* permission may have changed */}
            }
          }
          seen.current=ids;
        }
        setData(result);setError("");
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Alert API unavailable");}
      finally{if(alive)timer=window.setTimeout(poll,5000);}
    }
    void poll();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  },[api]);
  return {data,error,notify,perm,toggleNotification};
}
export type AlertMonitorSnapshot=ReturnType<typeof useAlertMonitor>;
export const formatAlertValue=value;

function NetworkAlerts({monitor,onOpenHistory}:{monitor:AlertMonitorSnapshot;onOpenHistory:(key:string,peer?:number,windowSeconds?:number,sessionId?:number)=>void}){
  const {data,error,notify,perm,toggleNotification}=monitor;
  const [scope,setScope]=useState<"all"|Scope>("all"),[metric,setMetric]=useState<"all"|Metric>("all"),[search,setSearch]=useState("");
  const m=data?.monitor,c=m?.config,mqtt=data?.mqtt;
  const filtered=(rows:Incident[])=>rows.filter(a=>(scope==="all"||a.scope===scope)&&(metric==="all"||a.metric===metric)&&
    (!search.trim()||[a.name,a.scope_id,a.network_id,a.session_id,a.label].join(" ").toLowerCase().includes(search.trim().toLowerCase())));
  const active=filtered(data?.active||[]),history=filtered(data?.history||[]);
  const evidence=(a:Incident)=>(a.metric==="battery_pct"||a.metric==="battery_critical_pct")?`Report: ${stamp(a.last_measurement.observed_at)}`:(a.metric==="inactivity_seconds"||a.metric==="extended_inactivity_seconds")?`Last TX: ${stamp(a.last_measurement.observed_at)}`:a.metric==="airtime_pct"?`${fmt(a.last_measurement.count)}/${fmt(a.last_measurement.denominator)} frames with lengths`:
    a.metric==="retry_pct"?`${fmt(a.last_measurement.count)}/${fmt(a.last_measurement.denominator)} eligible frames`:`${fmt(a.last_measurement.count)}/${fmt(a.last_measurement.denominator)} comparisons`;
  const name=(a:Incident)=><><strong>{a.name}</strong><small className="subline">{scopeLabel[a.scope]} · ch {a.channel} · session #{a.session_id}</small><small className="subline mono">{a.scope_id}</small></>;
  const monitorCaption=m?.status==="monitoring"&&m.usable_rules===0?"Monitoring · insufficient evidence":statusLabels[m?.status||"starting"]||m?.status||"Starting";
  return <section className="panel network-alert-panel" id="network-alerts">
    <div className="panel-head alert-panel-head"><div><h2>Automatic network alerts</h2><p>Live detection by the API, independent of historical dashboard filters</p></div>
      <button className="graph-button" onClick={()=>void toggleNotification()} disabled={perm==="unsupported"||perm==="denied"||perm==="unavailable"}>{notify?"Disable browser notifications":"Enable browser notifications"}</button></div>
    {error&&<div className="alert" role="status">{error} {data?"Showing last successful response.":""}</div>}
    {m?.error&&<div className="alert" role="status">Monitoring paused: {m.error}. Existing incidents are not marked recovered.</div>}
    {perm==="denied"&&<p className="footnote">Browser notifications are blocked; change site permissions to enable them.</p>}
    <div className="alert-monitor-grid">
      <div><span>Active alerts</span><strong className={data?.active_count?"health-poor":""}>{data?fmt(data.active_count):"—"}</strong><small>{(data?.active||[]).filter(a=>!a.evidence_available).length} with unavailable evidence</small></div>
      <div><span>Pending threshold breaches</span><strong>{fmt(m?.pending_count)}</strong><small>{c?`Require ${c.raise_after} consecutive windows`:"Awaiting configuration"}</small></div>
      <div><span>Monitor state</span><strong className={m?.status==="monitoring"&&!error?"health-good":"health-warn"}>{error?"Disconnected":monitorCaption}</strong><small>{m?.session?`Capture #${m.session.id} · ch ${m.session.channel}`:"No current capture"}</small></div>
      <div><span>Last completed evaluation</span><strong>{stamp(m?.last_window_end)}</strong><small>{m?.usable_rules==null?"No completed evaluation":`${m.usable_rules}/${m.evaluated_rules} rules with usable evidence`}</small></div>
    </div>
    {mqtt&&<div className="mqtt-alert-status">
      <div><strong>MQTT delivery</strong><span className={mqtt.state==="connected"?"health-good":mqtt.state==="disabled"?"health-muted":"health-warn"}>{({connected:"Connected",disabled:"Disabled",connecting:"Connecting",retrying:"Retrying",configuration_error:"Configuration error"} as Record<string,string>)[mqtt.state]||mqtt.state}</span></div>
      {mqtt.enabled?<>
        <div><span className="mono">{mqtt.host}:{mqtt.port}{mqtt.tls?" · TLS":""} · {mqtt.topic_prefix}/alerts/events</span><small>{fmt(mqtt.pending)} queued · Last event {stamp(mqtt.last_published_at)}</small></div>
        {mqtt.other_destination_pending>0&&<small className="health-warn">{mqtt.other_destination_pending} events held for a different configured destination.</small>}
      </>:<small>Configure {mqtt.config_path} and restart the API to enable MQTT.</small>}
      {mqtt.error&&<small className="health-warn" role="status">{mqtt.error}</small>}
    </div>}
    <div className="communication-controls">
      <label>Scope<select aria-label="Alert scope" value={scope} onChange={e=>setScope(e.target.value as "all"|Scope)}><option value="all">All scopes</option>{Object.entries(scopeLabel).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>
      <label>Metric<select aria-label="Alert metric" value={metric} onChange={e=>setMetric(e.target.value as "all"|Metric)}><option value="all">All metrics</option>{Object.entries(metricLabels).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>
      <label className="communication-grow">Find alert<input className="alert-search" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Device, coordinator, session or address"/></label>
    </div>
    <div className="graph-list-head"><h3>Active incidents</h3><span>{active.length} shown</span></div>
    {active.length?<div className="table-wrap alert-table"><SortableTable><thead><tr><th>Scope</th><th>Issue</th><th>Latest / threshold</th><th>Worst value</th><th>Opened</th><th>Last evidence</th><th>Investigation</th></tr></thead><tbody>
      {active.map(a=><tr key={a.id}><td data-sort-value={a.name}>{name(a)}</td><td data-sort-value={a.label}><span className="tag alert-open">{a.label}</span>{!a.evidence_available&&<small className="subline health-warn">{a.unavailable_reason||"Insufficient evidence"}</small>}</td>
      <td data-sort-value={a.last_value} data-sort-secondary={a.threshold}><strong className="health-poor">{value(a.last_value,a.metric)}</strong> {(a.metric==="battery_pct"||a.metric==="battery_critical_pct")?" / limit ≤ ":" / "} {value(a.threshold,a.metric)}{!a.evidence_available&&<small className="subline">Last known value</small>}<small className="subline">{evidence(a)}</small></td>
      <td data-sort-value={a.peak_value}>{value(a.peak_value,a.metric)}</td><td data-sort-value={a.opened_at}>{stamp(a.opened_at)}<small className="subline">First breach {stamp(a.first_breach_window_end)}</small></td><td data-sort-value={a.last_observed_at}>{stamp(a.last_observed_at)}</td>
      <td data-sort-value={a.scope==="device"?"Device history":"Health trends"}>{a.scope==="device"?<button className="graph-button" onClick={()=>onOpenHistory(a.scope_id,undefined,3600,a.session_id)}>Device history</button>:<a className="alert-link" href={a.scope==="network"?"#network-health":"#health-trends"}>Health trends</a>}</td></tr>)}
    </tbody></SortableTable></div>:<div className="empty">{!data?"Loading alerts…":data.active_count?"No alerts match these filters.":m?.status==="monitoring"&&Number(m.usable_rules)>0?"No active threshold incidents.":"No active incidents · monitoring evidence is not yet available."}</div>}
    <details className="health-thresholds alert-settings"><summary>Alert configuration {c?`· ${c.window_seconds}s windows · ${c.raise_after} to trigger / ${c.clear_after} to recover`:""}</summary>
      <p className="footnote">Edit <code>{m?.config_path||"config/alerts.json"}</code> on the API host. Changes reload automatically; set a threshold to <code>null</code> to disable that rule or <code>enabled: false</code> to pause monitoring. Existing historical chart settings are independent. Battery and inactivity rules are listed in the Battery & device activity panel.</p>
      {c&&<><div className="table-wrap"><SortableTable><thead><tr><th>Rule</th><th>Trigger ≥</th><th>Recovery ≤</th></tr></thead><tbody>{Object.entries(c.thresholds).map(([k,v])=><tr key={k}><td data-sort-value={ruleLabels[k] || k}>{ruleLabels[k]||k}</td><td data-sort-value={v}>{v==null?"Disabled":fmt(v)+(k.endsWith("_pct")?"%":"")}</td><td data-sort-value={v==null?null:v*c.recovery_ratio}>{v==null?"—":fmt(v*c.recovery_ratio)+(k.endsWith("_pct")?"%":"")}</td></tr>)}</tbody></SortableTable></div>
      <p className="footnote">Minimum samples per window: {c.min_retry_frames} eligible MAC frames, {c.min_route_comparisons} route comparisons, {c.min_airtime_frames} captured frames with complete lengths. Settling delay: {c.settle_seconds}s. Missing evidence does not recover an alert.</p></>}
    </details>
    <details className="health-thresholds alert-settings"><summary>Alert history · {history.length} matching recent closed incidents</summary>
      {history.length?<div className="table-wrap alert-table"><SortableTable><thead><tr><th>Scope</th><th>Issue</th><th>Worst / threshold</th><th>Opened</th><th>Ended</th><th>Outcome</th></tr></thead><tbody>
      {history.map(a=><tr key={a.id}><td data-sort-value={a.name}>{name(a)}</td><td data-sort-value={a.label}>{a.label}</td><td data-sort-value={a.peak_value} data-sort-secondary={a.threshold}>{value(a.peak_value,a.metric)} / {value(a.threshold,a.metric)}</td><td data-sort-value={a.opened_at}>{stamp(a.opened_at)}</td><td data-sort-value={a.ended_at}>{stamp(a.ended_at)}</td><td data-sort-value={a.status}><span className={a.status==="recovered"?"tag known":"tag"}>{a.status==="recovered"?"Recovered":"Closed"}</span><small className="subline">{reasons[a.end_reason||""]||a.end_reason}</small></td></tr>)}
      </tbody></SortableTable></div>:<div className="empty">No matching closed incidents.</div>}
    </details>
    <p className="footnote">Alerts and recoveries are stored by the API and logged on the server. Optional browser notifications require permission and an open dashboard. Alerting is based on captured evidence, not proof of radio congestion, packet loss or internal routing repairs.</p>
  </section>;
}
export default memo(NetworkAlerts);
