import {useMemo} from "react";
import {formatAlertValue,type AlertMonitorSnapshot} from "./NetworkAlerts";
import type {DeviceMonitoringSnapshot} from "./MonitoringPanels";
import type {ViewId} from "./dashboardViews";

type Row=Record<string,any>;
const fmt=(n:number|null|undefined,d=0)=>n==null?"—":n.toLocaleString(undefined,{maximumFractionDigits:d});
const stamp=(t:number|null|undefined)=>t==null?"—":new Date(t*1000).toLocaleTimeString();
function Metric({label,value,detail,warning=false}:{label:string;value:string;detail:string;warning?:boolean}){
  return <div className="metric"><span>{label}</span><strong className={warning?"health-warn":undefined}>{value}</strong><small>{detail}</small></div>;
}
function OverviewCard({title,note,onOpen,link,children}:{title:string;note:string;onOpen:()=>void;link:string;children:React.ReactNode}){
  return <section className="panel overview-card"><div className="panel-head overview-card-head"><div><h2>{title}</h2><p>{note}</p></div><button className="overview-link" onClick={onOpen}>{link} <span aria-hidden="true">→</span></button></div>{children}</section>;
}
export default function DashboardOverview({status,networks,devices,packets,airtime,alerts,battery,onNavigate}:{
  status:Row;networks:Row[];devices:Row[];packets:Row[];airtime:Row;
  alerts:AlertMonitorSnapshot;battery:DeviceMonitoringSnapshot;onNavigate:(view:ViewId)=>void;
}){
  const alertData=alerts.data,monitor=alertData?.monitor;
  const usableAlerts=!!alertData&&!alerts.error&&monitor?.status!=="error";
  const monitoring=usableAlerts&&monitor?.status==="monitoring"&&Number(monitor.usable_rules)>0;
  const all= battery.data?.devices as Row[]|undefined;
  const powered=all?.filter(r=>r.battery_powered);
  const recent=useMemo(()=>{
    // This is the existing bounded live packet cache, not a database
    // histogram or a claim that the full sixty-second interval was observed.
    const times=packets.filter(p=>p.timestamp!=null).map(p=>Number(p.timestamp)).filter(Number.isFinite);
    const latest=times.length?Math.max(...times):null;
    const end=latest==null?null:Math.floor(latest/5)*5+5;
    const buckets=Array.from({length:12},(_,i)=>({timestamp:(end??0)-60+i*5,count:0}));
    // Do not fill the unknown part of the window with zeros.
    for(const t of times){if(end===null)continue;const i=Math.floor((t-(end-60))/5);if(i>=0&&i<12)buckets[i].count++}
    const oldest=times.length?Math.min(...times):null;
    return {buckets,end,oldest,count:buckets.reduce((n,b)=>n+b.count,0),max:Math.max(1,...buckets.map(b=>b.count))};
  },[packets]);
  const monitoredNetworks=battery.data?.networks as Row[]|undefined;
  const coordinatorRows=monitoredNetworks?.length?monitoredNetworks.map(n=>({id:String(n.id),name:String(n.name||n.id)})):
    networks.filter(n=>n.epid&&n.pan_id!=null).map(n=>({id:String(n.epid)+":"+Number(n.pan_id).toString(16).padStart(4,"0"),name:String(n.coordinator_name||n.epid)}));
  const alertRows=alertData?.active||[];
  const low=powered?.filter(r=>r.battery_status==="low").length;
  const unknown=powered?.filter(r=>["stale","unknown"].includes(r.battery_status)).length;
  return <>
    <section className="metrics" aria-label="Live capture summary">
      <Metric label="Packets retained" value={fmt(status.packet_count)} detail={`Last packet ${stamp(status.last_packet_at)}`}/>
      <Metric label="Networks seen" value={networks.length.toLocaleString()} detail="PAN ID / ExtPANID groups"/>
      <Metric label="Devices resolved" value={devices.length.toLocaleString()} detail="Cross-layer device identities"/>
      <Metric label="Active incidents" value={usableAlerts?fmt(alertData?.active_count):"—"} detail={monitor?.status==="monitoring"?"Automatic monitoring":"Monitor "+(monitor?.status||"unavailable").replace(/_/g," ")} warning={!!(usableAlerts&&alertData?.active_count)}/>
    </section>
    <div className="overview-grid">
      <OverviewCard title="Packet activity" note="Latest captured packet sample · 5-second buckets" link="Traffic history" onOpen={()=>onNavigate("traffic/history")}>
        <div className="overview-airtime"><div><span>Channel {status.session?.channel??"—"}</span><strong>{airtime.total_utilization_pct==null?"—":fmt(airtime.total_utilization_pct,2)+"%"}</strong><small>Estimated rolling airtime</small></div><div><span>Recent packet sample</span><strong>{fmt(recent.count)}</strong><small>Cached frames in latest minute</small></div></div>
        {recent.end===null?<div className="empty">Waiting for captured packets…</div>:<>
          <div className="overview-activity-plot" role="img" aria-label="Cached frame counts per five seconds; empty shaded buckets precede the cached sample">
           {recent.buckets.map(b=><div className={"overview-activity-slot"+(recent.oldest!==null&&b.timestamp+5<=recent.oldest?" unavailable":"")} key={b.timestamp} title={`${stamp(b.timestamp)} · ${recent.oldest!==null&&b.timestamp+5<=recent.oldest?"Not covered by cache":b.count+" cached frames"}`}><i style={{height:100*b.count/recent.max+"%"}}/></div>)}
          </div><div className="overview-axis"><span>{stamp(recent.end-60)}</span><span>{stamp(recent.end-30)}</span><span>{stamp(recent.end)}</span></div>
        </>}
        <p className="footnote">Sample only; older cache entries may be missing. Open Traffic history for complete retained-window counts.</p>
      </OverviewCard>
      <OverviewCard title="Active alerts" note={monitoring?"Current automatic monitoring": "Current monitor status · "+(monitor?.status||"unavailable").replace(/_/g," ")} link="All alerts" onOpen={()=>onNavigate("alerts/active")}>
        {alerts.error&&<p className="health-warn" role="status">{alerts.error} · last response may be stale</p>}
        {alertRows.length?<div className="overview-list">{alertRows.slice(0,5).map(a=><div className="overview-row" key={a.id}><div><strong>{a.label}</strong><small>{a.name} · {a.scope}</small></div><span className="health-warn">{formatAlertValue(a.last_value,a.metric)}</span></div>)}</div>:<div className="empty">{monitoring?"No active incidents reported.":"No active incidents available; monitoring evidence may be limited."}</div>}
        {alertRows.length>5&&<p className="footnote">Showing 5 of {alertRows.length} active incidents.</p>}
      </OverviewCard>
      <OverviewCard title="Network health snapshot" note="Active network and device incidents by coordinator" link="Health details" onOpen={()=>onNavigate("networks/health")}>
        {coordinatorRows.length?<div className="overview-list">{coordinatorRows.map(n=>{
          const count=alertRows.filter(a=>a.network_id===n.id||a.scope==="network"&&a.scope_id===n.id).length;
          return <div className="overview-row" key={n.id}><div><strong>{n.name}</strong><small className="mono">{n.id}</small></div><span className={count?"health-warn":"health-muted"}>{!usableAlerts?"—":count?count+" active":monitoring?"No active incidents":"Not evaluated"}</span></div>;
        })}</div>:<div className="empty">No known coordinator summary available.</div>}
        <p className="footnote">Based on incidents, not a complete link-quality assessment. Channel-wide incidents appear under Alerts.</p>
      </OverviewCard>
      <OverviewCard title="Battery & device activity" note={battery.data?"Last observation "+stamp(battery.data.as_of):"Waiting for device inventory"} link="Battery details" onOpen={()=>onNavigate("devices/battery")}>
        {battery.error&&<p className="health-warn" role="status">{battery.error} · last response may be stale</p>}
        {battery.data?.status==="capture_unavailable"&&<p className="health-warn">Capture unavailable; values are last observed.</p>}
        <div className="overview-list">{[
          ["Battery-powered devices",powered?.length,false],
          ["Low battery",low,true],
          ["Unknown / stale battery",unknown,false],
          ["Inactive devices",all?.filter(r=>r.inactivity_status==="inactive").length,true],
        ].map(([label,count,warn])=><div className="overview-row" key={String(label)}><strong>{label}</strong><span className={warn&&count?"health-warn":undefined}>{fmt(count as number|undefined)}</span></div>)}</div>
        <p className="footnote">Battery alarms, voltage, learning and individual reporting intervals are available in Devices.</p>
      </OverviewCard>
    </div>
  </>;
}
