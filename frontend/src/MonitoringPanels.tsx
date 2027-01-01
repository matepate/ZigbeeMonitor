import {useViewActive} from "./DashboardTabs";
import SortableTable from "./SortableTable";
import {memo,useEffect,useState} from "react";

type Row=Record<string,any>;
const fmt=(n:number|null|undefined,d=1)=>n==null?"—":n.toLocaleString(undefined,{maximumFractionDigits:d});
const bytes=(n:number|null|undefined)=>{if(n==null)return "—";const u=["B","KiB","MiB","GiB","TiB"];let i=0,v=n;while(v>=1024&&i<u.length-1){v/=1024;i++}return fmt(v,i===0?0:2)+" "+u[i]};
const voltageLabels:Record<string,string>={preferred:"Preferred voltage",fallback:"Fallback voltage",last_known_preferred:"Last known proprietary voltage (stale)"};
const verificationLabels:Record<string,string>={capture_verified:"Capture verified",upstream_verified:"Upstream verified",experimental:"Experimental"};
function VerificationBadge({level,legacy}:{level?:string,legacy?:boolean|number}){
  const key=level||(legacy?"experimental":undefined);
  if(!key||!verificationLabels[key])return null;
  return <span className={"tag verification-tag verification-"+key}>{verificationLabels[key]}</span>;
}
const stamp=(t:number|null|undefined)=>t==null?"—":new Date(t*1000).toLocaleString();
const duration=(s:number|null|undefined)=>s==null?"—":s>=86400?fmt(s/86400)+" d":s>=3600?fmt(s/3600)+" h":s>=60?fmt(s/60)+" min":fmt(Math.max(0,s),0)+" s";
function usePoll(api:string,path:string,interval:number,enabled:boolean){
  const [data,setData]=useState<Row|null>(null),[error,setError]=useState("");
  useEffect(()=>{
    if(!enabled)return;
    let live=true,timer=0;const controller=new AbortController();
    async function poll(){
      try{const r=await fetch(api+path,{signal:controller.signal,cache:"no-store"});
        if(!r.ok)throw new Error(r.status===404?"Restart the updated API to enable this panel.":`HTTP ${r.status}`);
        const result=await r.json();if(live){setData(result);setError("")}}
      catch(e){if(live)setError(e instanceof Error?e.message:"API unavailable")}
      finally{if(live)timer=window.setTimeout(poll,interval)}
    }
    void poll();return()=>{live=false;controller.abort();window.clearTimeout(timer)};
  },[enabled,api,path,interval]);
  return {data,error};
}
export function useDeviceMonitoring(api:string,enabled:boolean){
  return usePoll(api,"/api/device-monitoring",5000,enabled);
}
export type DeviceMonitoringSnapshot=ReturnType<typeof useDeviceMonitoring>;

function Progress({value,color}:{value:number;color:string}){
  return <div className="monitor-track" aria-hidden="true"><i style={{width:Math.max(0,Math.min(100,value))+"%",background:color}}/></div>;
}
const limit=(v:number|null|undefined,unit:string)=>v==null?"—":v===0?"Unlimited":fmt(v)+" "+unit;
const ageLimit=(v:number|null|undefined)=>v==null?"Disabled":duration(v*3600);
function Policy({p}:{p:Row}){
  return <div className="monitor-policy-grid">
    <div><h3>Maintenance</h3><dl><dt>Automatic deletion</dt><dd className={p.enabled?"health-good":"health-warn"}>{p.enabled?"Enabled":"Disabled"}</dd>
      <dt>Check interval</dt><dd>{duration(p.check_interval_seconds)}</dd><dt>Minimum free reserve</dt><dd>{p.minimum_free_mib?bytes(p.minimum_free_mib*1048576):"Disabled"}</dd></dl></div>
    <div><h3>PCAP files</h3><dl><dt>Recording</dt><dd className={p.pcap.enabled?"health-good":"health-muted"}>{p.pcap.enabled?"Enabled":"Disabled"}</dd>
      <dt>Age limit</dt><dd>{limit(p.pcap.max_age_days,"days")}</dd><dt>Total budget</dt><dd>{limit(p.pcap.max_total_mib,"MiB")}</dd>
      <dt>Rotate by size</dt><dd>{limit(p.pcap.rotate_mib,"MiB")}</dd><dt>Rotate by time</dt><dd>{limit(p.pcap.rotate_minutes,"min")}</dd></dl></div>
    <div><h3>SQLite packets</h3><dl><dt>Age limit</dt><dd>{limit(p.database.max_age_days,"days")}</dd>
      <dt>Row limit</dt><dd>{limit(p.database.max_rows,"rows")}</dd><dt>In-use size target</dt><dd>{limit(p.database.max_size_mib,"MiB")}</dd></dl></div>
  </div>;
}
function StoragePanelImpl({api}:{api:string}){
  const {data:d,error}=usePoll(api,"/api/storage",15000,useViewActive());
  const p=d?.pcap,db=d?.database,a=d?.alerts_database,applied=d?.applied_retention,configured=d?.configured_retention;
  const policy=applied||configured;
  const pcapBudget=policy?.enabled&&policy.pcap.max_total_mib?policy.pcap.max_total_mib*1048576:null;
  const dbBudget=policy?.enabled&&policy.database.max_size_mib?policy.database.max_size_mib*1048576:null;
  const reserve=policy?.enabled?policy.minimum_free_mib*1048576:0;
  return <section className="panel" id="storage-usage">
    <div className="panel-head"><div><h2>Storage & retention</h2><p>Capture files, SQLite allocation and available filesystem space</p></div><small className="monitor-updated">{d?stamp(d.timestamp):"Loading storage…"}</small></div>
    {error&&<div className="alert" role="status">{error}{d?" · showing last successful reading":""}</div>}
    {d&&<>
      <div className="monitor-storage-grid">
        <div className="monitor-card"><span>PCAP recordings</span><strong>{bytes(p.total_bytes)}</strong><small>{fmt(p.file_count,0)} files · {bytes(p.managed_bytes)} managed</small>
          {pcapBudget&&<><Progress value={100*p.managed_bytes/pcapBudget} color={p.managed_bytes>pcapBudget?"#ed8282":"#54c6a5"}/><small>{fmt(100*p.managed_bytes/pcapBudget)}% of {bytes(pcapBudget)} quota</small></>}
          <small>{p.unmanaged_count} unmanaged · {bytes(p.unmanaged_bytes)}{!p.directory_exists?" · directory absent":""}</small></div>
        <div className="monitor-card"><span>Capture database</span><strong>{bytes(db.total_bytes)}</strong><small>DB {bytes(db.main_bytes)} · WAL {bytes(db.wal_bytes)} · SHM/journal {bytes(db.shm_bytes+db.journal_bytes)}</small>
          {dbBudget&&db.in_use_bytes!=null&&<><Progress value={100*db.in_use_bytes/dbBudget} color={db.in_use_bytes>dbBudget?"#ed8282":"#54c6a5"}/><small>{fmt(100*db.in_use_bytes/dbBudget)}% of {bytes(dbBudget)} in-use target</small></>}
          <small>{bytes(db.in_use_bytes)} in use · {bytes(db.reusable_bytes)} reusable</small><small>{db.auto_vacuum===2?"Incremental vacuum":db.auto_vacuum===0?"Legacy DB · offline compaction available":db.auto_vacuum===1?"Full auto-vacuum":"Page information unavailable"}</small></div>
        <div className="monitor-card"><span>Alert database</span><strong>{bytes(a.total_bytes)}</strong><small>Incidents and durable MQTT outbox (not pruned by capture policy)</small></div>
      </div>
      <h3 className="monitor-subheading">Filesystems</h3>
      <div className="monitor-storage-grid">{d.filesystems.map((f:Row,i:number)=>{
        const percent=f.total_bytes?100*f.used_bytes/f.total_bytes:0;
        const warn=reserve>0&&f.available_bytes<reserve;
        return <div className="monitor-card" key={i}><span>{f.roles.join(" · ")}</span><strong className={warn?"health-poor":""}>{bytes(f.available_bytes)} <small>available</small></strong><Progress value={percent} color={warn?"#ed8282":percent>=90?"#e1b45c":"#54c6a5"}/><small>{bytes(f.used_bytes)} used of {bytes(f.total_bytes)} · {fmt(percent)}% used</small>{warn&&<small className="health-poor">Below configured free-space reserve</small>}</div>
      })}</div>
      <h3 className="monitor-subheading">Retention policy {applied?(d.capture_session?.live?"· applied by running capture":"· last capture"):"· configured (not verified)"}</h3>
      {d.retention_config_error&&<div className="alert">Cannot read retention config: {d.retention_config_error}</div>}
      {policy&&<Policy p={policy}/>}
      {applied&&configured&&!d.retention_matches_config&&<details className="health-thresholds"><summary>Configured policy differs from applied settings (restart or CLI override)</summary><Policy p={configured}/></details>}
      {!applied&&<p className="footnote">Restart the upgraded capture supervisor to report its actual startup policy.</p>}
      <p className="footnote">PCAP directory: <code>{p.path}</code> · Configuration: <code>{d.retention_config_path}</code>. File lengths include SQLite sidecars; available space is measured on the containing filesystem. Limits are retention targets, not hard quotas. Unmanaged files and alert history are not automatically deleted.</p>
    </>}
    {!d&&!error&&<p className="empty">Reading storage statistics…</p>}
  </section>;
}
const batteryLabels:Record<string,string>={not_identified:"Not identified",unknown:"No valid % report",stale:"Stale reading",low:"Low battery",ok:"Normal"};
const idleLabels:Record<string,string>={disabled:"Not monitored",capture_unavailable:"Capture unavailable",network_unobserved:"Network not observed",warming_up:"Observing",learning:"Learning / irregular",inactive:"Inactive",active:"Active"};
function DeviceMonitorImpl({api,snapshot,onOpenHistory}:{api:string;snapshot:DeviceMonitoringSnapshot;onOpenHistory:(key:string,peer?:number,windowSeconds?:number,sessionId?:number)=>void}){
  const active=useViewActive();
  const {data:d,error}=snapshot;
  const [network,setNetwork]=useState("all"),[filter,setFilter]=useState("all"),[query,setQuery]=useState("");
  const [manufacturer,setManufacturer]=useState("all"),[model,setModel]=useState("all"),[verification,setVerification]=useState("all");
  const [selected,setSelected]=useState<Row|null>(null);
  const [events,setEvents]=useState<Row[]>([]),[historyError,setHistoryError]=useState("");
  const [historySeconds,setHistorySeconds]=useState(604800),[historyRevision,setHistoryRevision]=useState(0);
  const [historyTruncated,setHistoryTruncated]=useState(false),[historyLoading,setHistoryLoading]=useState(false);
  const historyKey=selected?.stable_key||selected?.device_key;
  useEffect(()=>{
    if(!active)return;
    if(!historyKey){setEvents([]);setHistoryLoading(false);return}
    const controller=new AbortController();
    setEvents([]);setHistoryError("");setHistoryTruncated(false);setHistoryLoading(true);
    fetch(api+"/api/battery-history?"+new URLSearchParams({device_key:historyKey,window_seconds:String(historySeconds),limit:"5000"}),{signal:controller.signal})
      .then(r=>{if(!r.ok)throw Error("Battery history unavailable");return r.json()})
      .then(r=>{if(!controller.signal.aborted){setEvents(r.events||[]);setHistoryTruncated(Boolean(r.truncated));}})
      .catch(e=>{if(!controller.signal.aborted)setHistoryError(String(e))})
      .finally(()=>{if(!controller.signal.aborted)setHistoryLoading(false)});
    return ()=>controller.abort();
  },[active,api,historyKey,historySeconds,historyRevision]);
  const all:Row[]=d?.devices||[],cfg=d?.settings;
  const manufacturers=[...new Set(all.map(r=>r.manufacturer).filter(Boolean))].sort();
  const models=[...new Set(all.filter(r=>manufacturer==="all"||r.manufacturer===manufacturer).map(r=>r.model_id).filter(Boolean))].sort();
  const matching=all.filter(r=>(network==="all"||r.network_id===network)&&
    (manufacturer==="all"||r.manufacturer===manufacturer)&&(model==="all"||r.model_id===model)&&
    (verification==="all"||[r.percentage_verification_level,r.voltage_verification_level,r.low_verification_level,r.state_verification_level].includes(verification))&&
    (filter==="all"||filter==="battery"&&r.battery_powered||filter==="low"&&r.battery_status==="low"||
     filter==="critical"&&r.battery_fresh&&r.battery_critical_threshold_pct!=null&&r.battery_pct<=r.battery_critical_threshold_pct||
     filter==="missing"&&r.battery_missing_ready&&r.battery_missing_seconds>=r.battery_missing_threshold_seconds||
     filter==="inactive"&&r.inactivity_status==="inactive"||filter==="unknown"&&r.battery_powered&&["stale","unknown"].includes(r.battery_status))&&
    (!query||[r.name,r.device_key,r.stable_key,r.network_name,r.device_type,r.manufacturer,r.model_id].join(" ").toLowerCase().includes(query.toLowerCase())));
  const selectedLive=selected&&(all.find(r=>r.device_key===selected.device_key)||selected);
  const rows=matching.slice().sort((a,b)=>Number(b.inactivity_status==="inactive")-Number(a.inactivity_status==="inactive")||Number(b.battery_status==="low")-Number(a.battery_status==="low")||a.name.localeCompare(b.name));
  return <section className="panel" id="device-monitoring">
    <div className="panel-head"><div><h2>Battery & device activity</h2><p>Latest observed battery values and source transmissions by coordinator</p></div><small className="monitor-updated">{d?stamp(d.as_of):"Loading devices…"}</small></div>
    {error&&<div className="alert" role="status">{error}{d?" · showing last successful reading":""}</div>}
    {d?.status==="upgrade_capture"&&<div className="alert">Restart the upgraded capture supervisor to initialize device telemetry.</div>}
    {d?.status==="capture_unavailable"&&<div className="alert">Capture is not live. Last reported values are shown; absence of packets is not evidence of device inactivity.</div>}
    <div className="monitor-storage-grid monitor-activity-grid">
      {[
        ["Known devices",all.length,"Latest exported map"],
        ["Battery devices",all.filter(r=>r.battery_powered).length,"Exported or observed battery evidence"],
        ["Low battery",all.filter(r=>r.battery_status==="low").length,"Valid recent percentage readings"],
        ["Inactive devices",all.filter(r=>r.inactivity_status==="inactive").length,"Full observation window"],
      ].map(([label,count,sub])=><div className="monitor-card" key={String(label)}><span>{label}</span><strong className={count&&["Low battery","Inactive devices"].includes(String(label))?"health-poor":""}>{d?fmt(Number(count),0):"—"}</strong><small>{sub}</small></div>)}
    </div>
    {cfg&&<div className="monitor-rule-line"><span>Low battery ≤ {cfg.battery_low_pct==null?"disabled":fmt(cfg.battery_low_pct)+"%"}</span><span>Recovery +{fmt(cfg.battery_recovery_margin_pct)} points</span><span>Report freshness {ageLimit(cfg.battery_max_age_hours)}</span><span>Inactivity ≥ {ageLimit(cfg.inactivity_hours)} · {cfg.inactivity_scope.replaceAll("_"," ")}</span><span className={d?.alerts_enabled?"health-good":"health-muted"}>{d?.alerts_enabled?"Alerts enabled":"Alerts disabled"}</span><small>{Object.keys(cfg.devices||{}).length} device overrides</small></div>}
    <div className="communication-controls">
      <label>Coordinator<select aria-label="Device activity coordinator" value={network} onChange={e=>setNetwork(e.target.value)}><option value="all">All coordinators</option>{(d?.networks||[]).map((n:Row)=><option key={n.id} value={n.id}>{n.name}{n.observed?"":" (not observed)"}</option>)}</select></label>
      <label>Show<select aria-label="Battery and activity filter" value={filter} onChange={e=>setFilter(e.target.value)}><option value="all">All known devices</option><option value="battery">Battery devices</option><option value="low">Low battery</option><option value="critical">Critical battery</option><option value="missing">Missing battery reports</option><option value="inactive">Inactive devices</option><option value="unknown">Unknown / stale battery</option></select></label>
      <label>Manufacturer<select value={manufacturer} onChange={e=>{setManufacturer(e.target.value);setModel("all")}}><option value="all">All manufacturers</option>{manufacturers.map(x=><option key={x} value={x}>{x}</option>)}</select></label>
      <label>Model<select value={model} onChange={e=>setModel(e.target.value)}><option value="all">All models</option>{models.map(x=><option key={x} value={x}>{x}</option>)}</select></label>
      <label>Decoder verification<select value={verification} onChange={e=>setVerification(e.target.value)}><option value="all">All levels</option>{Object.entries(verificationLabels).map(([v,label])=><option key={v} value={v}>{label}</option>)}</select></label>
      <label className="communication-grow">Find device<input className="alert-search" value={query} onChange={e=>setQuery(e.target.value)} placeholder="Name, address or coordinator"/></label>
    </div>
    <div className="table-wrap monitor-device-table"><SortableTable><thead><tr><th>Device</th><th>Battery</th><th>Last battery report</th><th>Voltage</th><th>Last transmission</th><th>Activity / threshold</th><th>Investigation</th></tr></thead><tbody>
      {rows.map(r=><tr key={r.device_key}>
        <td data-sort-value={r.name}><strong>{r.name}</strong><small className="subline">{r.network_name} · {r.device_type.replaceAll("_"," ")}</small><small className="subline mono">{r.stable_key||r.device_key}</small><small className="subline">{[r.manufacturer,r.model_id,r.metadata?.software_build_id].filter(Boolean).join(" · ")}</small></td>
        <td data-sort-value={r.battery_pct}><div className={r.battery_status==="low"?"health-poor":r.battery_status==="stale"?"health-warn":""}><strong>{r.battery_pct==null?"—":fmt(r.battery_pct)+"%"}</strong></div>
          {r.battery_pct!=null&&<Progress value={r.battery_pct} color={r.battery_status==="low"?"#ed8282":r.battery_status==="stale"?"#91a4b7":"#54c6a5"}/>}
          <small className="subline">{batteryLabels[r.battery_status]||r.battery_status} · {r.battery_evidence}</small><small className="subline">{[r.percentage_source,r.percentage_decoder].filter(Boolean).join(" · ")}</small><VerificationBadge level={r.percentage_verification_level} legacy={r.percentage_experimental}/>{r.battery_low!=null&&<small className={"subline "+(!r.battery_low_fresh?"health-warn":r.battery_low===1?"health-poor":"")}>{r.battery_low===1?"Battery-low alarm":"No low-battery alarm"}{!r.battery_low_fresh?" · last known (stale)":""} <VerificationBadge level={r.low_verification_level}/>{r.low_decoder&&<span> · {r.low_decoder}</span>} · {stamp(r.battery_low_at)}</small>}{r.battery_state!=null&&<small className="subline">{r.battery_state} <VerificationBadge level={r.state_verification_level}/>{r.state_decoder&&<span> · {r.state_decoder}</span>}</small>}{r.battery_powered&&<small className="subline">Limit {r.battery_threshold_pct==null?"off":fmt(r.battery_threshold_pct)+"%"}</small>}</td>
        <td data-sort-value={r.last_battery_report??r.battery_pct_at}>{stamp(r.last_battery_report??r.battery_pct_at)}<small className="subline">{duration(r.battery_report_age_seconds??r.battery_age_seconds)} ago</small><small className="subline">Next {stamp(r.expected_next_battery_report)}</small><small className="subline">Changed {stamp(r.last_battery_change)}</small></td>
        <td data-sort-value={r.battery_voltage_v}>{r.battery_voltage_v==null?"—":fmt(r.battery_voltage_v*1000,0)+" mV"}<small className="subline">{stamp(r.battery_voltage_at)}</small><small className="subline">{r.voltage_decoder}</small><VerificationBadge level={r.voltage_verification_level} legacy={r.voltage_experimental}/>{voltageLabels[r.voltage_source_status]&&<small className="subline">{voltageLabels[r.voltage_source_status]}</small>}</td>
        <td data-sort-value={r.last_tx}>{stamp(r.last_tx)}<small className="subline">{r.last_tx==null?"Not observed":duration(r.last_tx_age_seconds)+" ago"}</small><small className="subline">Next {stamp(r.expected_next_transmission)}</small></td>
        <td data-sort-value={idleLabels[r.inactivity_status]||r.inactivity_status} data-sort-secondary={r.inactivity_threshold_seconds}><span className={r.inactivity_status==="inactive"?"tag alert-open":r.inactivity_status==="active"?"tag known":"tag"}>{idleLabels[r.inactivity_status]||r.inactivity_status}</span><small className="subline">Limit {duration(r.inactivity_threshold_seconds)}</small>
          {r.inactivity_status==="warming_up"&&<small className="subline">Coverage {duration(r.coverage_seconds)}</small>}</td>
        <td data-sort-value={r.name}><button className="graph-button" onClick={()=>setSelected(r)}>Battery detail</button><button className="graph-button" onClick={()=>onOpenHistory(r.device_key,undefined,3600,d?.session?.id)}>Device history</button></td>
      </tr>)}
      {!rows.length&&<tr><td colSpan={7} className="empty">{d?(all.length?"No matching devices.":"No known devices in the latest capture inventory."):"Loading…"}</td></tr>}
    </tbody></SortableTable></div>
    {selectedLive&&<div className="monitor-detail">
      <div className="panel-head"><div><h3>{selectedLive.name} · battery detail</h3><small>{selectedLive.stable_key||selectedLive.device_key}</small></div><button className="graph-button" onClick={()=>setSelected(null)}>Close</button></div>
      <div className="monitor-storage-grid">
        {["transmission","battery"].map(kind=>{const l=selectedLive[kind+"_learning"]||{};return <div className="monitor-card" key={kind}><span>{kind==="transmission"?"Transmission cadence":"Battery report cadence"}</span><strong>{l.status||"Unavailable"}</strong><Progress value={(l.progress||0)*100} color="#54c6a5"/><small>{fmt((l.progress||0)*100,0)}% learning · {l.count||0} intervals</small><small>Median {duration(l.median_seconds)} · mean {duration(l.average_seconds)} · maximum {duration(l.maximum_seconds)}</small></div>})}
        <div className="monitor-card"><span>Battery lifetime estimate</span><strong>{selectedLive.analytics?.remaining_days==null?"Not enough evidence":fmt(selectedLive.analytics.remaining_days)+" days"}</strong><small>Confidence {selectedLive.analytics?.confidence||"unknown"} · {selectedLive.analytics?.days||0} observed days</small><small>{selectedLive.analytics?.reason}</small><small>Discharge {fmt(selectedLive.analytics?.discharge_pct_per_day,2)} %/day</small><small>Possible replacement {stamp(selectedLive.analytics?.replacement_at)}</small></div>
      </div>
      <div className="communication-controls">
        <label>Battery history time range<select aria-label="Battery history time range" value={historySeconds} onChange={e=>setHistorySeconds(Number(e.target.value))}>
          {[[3600,"Last hour"],[21600,"Last 6 hours"],[86400,"Last 24 hours"],[172800,"Last 2 days"],[604800,"Last 7 days"],[1209600,"Last 14 days"],[2592000,"Last 30 days"],[0,"All retained events"]].map(([n,label])=><option key={n} value={n}>{label}</option>)}
        </select></label><button className="graph-button" disabled={historyLoading} onClick={()=>setHistoryRevision(v=>v+1)}>{historyLoading?"Loading…":"Refresh history"}</button>
      </div>
      {historyTruncated&&<div className="graph-limit-note">Showing the newest 5,000 events in this range. Choose a shorter period to inspect earlier detail.</div>}
      {historyError&&<p className="alert">{historyError}</p>}
      {events.some(e=>e.battery_pct!=null)&&<div className="monitor-battery-chart"><svg viewBox="0 0 640 160" role="img" aria-label="Historical reported and estimated battery percentage">
        {[0,25,50,75,100].map(v=><g key={v}><line x1="30" x2="630" y1={145-v*1.3} y2={145-v*1.3} stroke="#526072" opacity=".4"/><text x="0" y={149-v*1.3} fill="currentColor" fontSize="10">{v}%</text></g>)}
        {events.filter(e=>e.battery_pct!=null).map((e,i)=><circle key={i} cx={30+600*(e.timestamp-events[0].timestamp)/Math.max(1,events[events.length-1].timestamp-events[0].timestamp)} cy={145-e.battery_pct*1.3} r="3" fill={e.percentage_source==="estimated"?"#e1b45c":"#54c6a5"}/>)}
      </svg><small>Green: reported · gold: estimated · {stamp(events[0].timestamp)} — {stamp(events[events.length-1].timestamp)}</small></div>}
      {events.some(e=>e.battery_voltage_mv!=null)&&(()=>{const voltages=events.filter(e=>e.battery_voltage_mv!=null),min=Math.min(...voltages.map(e=>e.battery_voltage_mv)),max=Math.max(...voltages.map(e=>e.battery_voltage_mv)),extent=Math.max(100,max-min),lower=min-(extent-(max-min))/2;
        return <div className="monitor-battery-chart"><svg viewBox="0 0 640 160" role="img" aria-label="Historical battery voltage in millivolts">
        {[0,1,2,3,4].map(i=><g key={i}><line x1="52" x2="630" y1={145-i*32} y2={145-i*32} stroke="#526072" opacity=".4"/><text x="0" y={149-i*32} fill="currentColor" fontSize="10">{fmt(lower+i*extent/4,0)}</text></g>)}
        {voltages.map((e,i)=><circle key={i} cx={52+578*(e.timestamp-events[0].timestamp)/Math.max(1,events[events.length-1].timestamp-events[0].timestamp)} cy={145-(e.battery_voltage_mv-lower)/extent*128} r="3" fill={e.voltage_preference_seconds?"#54c6a5":"#70a9e3"}/>)}
        </svg><small>Battery voltage (mV) · green: preferred source · blue: other source · {stamp(events[0].timestamp)} — {stamp(events[events.length-1].timestamp)}</small></div>})()}
      <div className="table-wrap"><SortableTable pageSize={40} resetKey={selected?.device_key+"|"+historySeconds}><thead><tr><th>Report</th><th>Percentage</th><th>Voltage</th><th>Alarm / state</th><th>Decoder</th><th>Verification</th></tr></thead><tbody>{events.slice().reverse().map(e=><tr key={e.id}><td data-sort-value={e.timestamp}>{stamp(e.timestamp)}</td><td data-sort-value={e.battery_pct}>{e.battery_pct==null?"—":fmt(e.battery_pct)+"%"} {e.percentage_source}</td><td data-sort-value={e.battery_voltage_mv}>{e.battery_voltage_mv==null?"—":fmt(e.battery_voltage_mv)+" mV"}</td><td data-sort-value={e.battery_low==null?e.battery_state:e.battery_low?"Low":"Clear"}>{e.battery_low==null?"—":e.battery_low?"Low":"Clear"} {e.battery_state}</td><td data-sort-value={e.decoder}>{e.decoder}{e.voltage_preference_seconds?" (preferred voltage)":""}{e.software_build_id&&<small className="subline">Build {e.software_build_id}</small>}</td><td data-sort-value={e.verification_level}><VerificationBadge level={e.verification_level} legacy={e.experimental}/></td></tr>)}</tbody></SortableTable></div>
      {!events.length&&!historyError&&!historyLoading&&<p className="empty">No retained battery events.</p>}
    </div>}
    <p className="footnote">IEEE-identified devices retain state and learned intervals across restarts. Legacy maps retain session-local state. Unknown readings stay unknown; voltage-derived estimates are separate from reported percentages. Learning cannot prove that the sniffer received every packet. Alert rules are configured in <code>config/alerts.json</code>.</p>
  </section>;
}
export const StoragePanel=memo(StoragePanelImpl);
export const DeviceMonitor=memo(DeviceMonitorImpl);
