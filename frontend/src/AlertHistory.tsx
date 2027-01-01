import {useViewActive} from "./DashboardTabs";
import {useEffect,useMemo,useState} from "react";
import ReactECharts from "echarts-for-react";
import SortableTable from "./SortableTable";
import {HistoryRange,HistorySearch,ResultPages,duration,fmt,stamp} from "./HistoricalControls";

type Outcome="active"|"recovered"|"closed";
type Incident={id:number;name:string;scope:string;scope_id:string;network_id:string|null;session_id:number;channel:number;
  metric:string;label:string;status:Outcome;opened_at:number;ended_at:number|null;end_reason:string|null;
  duration_seconds:number;window_duration_seconds:number;opened_before_window:boolean;peak_value:number|null;threshold:number|null;
  stable_key?:string;last_observed_at?:number;evidence_available?:boolean};
type Bucket={timestamp:number;end:number;raised:number;recovered:number;closed:number};
type Response={window_start:number;window_end:number;window_seconds:number;bucket_seconds:number;available:boolean;
  buckets:Bucket[];totals:{raised:number;recovered:number;closed:number;active_at_start:number;active_at_end:number;overlapping:number};
  incidents:Incident[];total_incidents:number;metrics:{metric:string;label:string}[];networks:{epid:string;name:string}[];invalid_records:number};
const outcomes:Record<Outcome,string>={active:"Open",recovered:"Recovered",closed:"Administrative closure"};
const reasons:Record<string,string>={threshold_cleared:"Recovery threshold met",configuration_changed:"Rules changed",disabled:"Monitoring disabled",capture_changed:"Capture changed",capture_ended:"Capture ended"};
const colors:Record<Outcome,string>={active:"#ef8181",recovered:"#54c6a5",closed:"#91a4b7"};
const scopes:Record<string,string>={channel:"Channel",network:"Coordinator",device:"Device"};
const PAGE=1000;

export default function AlertHistory({api,onOpenHistory}:{api:string;onOpenHistory:(key:string,peer?:number,windowSeconds?:number,sessionId?:number)=>void}){
  const active=useViewActive();
  const [seconds,setSeconds]=useState(86400),[scope,setScope]=useState("all"),[metric,setMetric]=useState(""),[outcome,setOutcome]=useState("all");
  const [network,setNetwork]=useState(""),[search,setSearch]=useState(""),[offset,setOffset]=useState(0),[revision,setRevision]=useState(0);
  const [last,setLast]=useState<{key:string;data:Response}|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
  const p=new URLSearchParams({window_seconds:String(seconds),scope,outcome,search,limit:String(PAGE),offset:String(offset)});
  if(metric)p.set("metric",metric);if(network)p.set("network_id",network);
  const query=p.toString(),data=last?.key===query?last.data:null;
  useEffect(()=>{
    if(!active)return;
    const abort=new AbortController();let alive=true,timer=0;
    async function load(){
      setBusy(true);setError("");
      try{
        const r=await fetch(api+"/api/alert-history?"+query,{signal:abort.signal,cache:"no-store"});
        if(!r.ok)throw Error("Alert history: HTTP "+r.status);
        const d:Response=await r.json();if(alive)setLast({key:query,data:d});
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Alert history unavailable")}
      finally{if(alive){setBusy(false);if(seconds<=86400)timer=window.setTimeout(load,60000)}}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer)};
  },[active,api,query,revision,seconds]);
  const chart=useMemo(()=>{
    if(!data)return null;
    const points=data.buckets;
    const series=(name:string,key:"raised"|"recovered"|"closed",color:string)=>({name,type:"bar",itemStyle:{color},data:points.map(b=>b[key])});
    return {animation:false,grid:{left:45,right:20,top:32,bottom:45},legend:{top:0,textStyle:{color:"#9badba"}},
      tooltip:{trigger:"axis",confine:true,renderMode:"richText",formatter:(params:any[])=>{const b=points[params[0]?.dataIndex];return b?stamp(b.timestamp)+" – "+stamp(b.end)+"\n"+params.map(p=>p.seriesName+": "+fmt(p.value)).join("\n"):""}},
      xAxis:{type:"category",data:points.map(b=>stamp(b.timestamp)),axisLabel:{color:"#91a4b7",hideOverlap:true}},
      yAxis:{type:"value",minInterval:1,axisLabel:{color:"#91a4b7"},splitLine:{lineStyle:{color:"#253746"}}},
      series:[series("Raised","raised",colors.active),series("Recovered","recovered",colors.recovered),series("Administrative closure","closed",colors.closed)]};
  },[data]);
  const metricOptions=last?.data.metrics||[],networkOptions=last?.data.networks||[];
  const reset=()=>setOffset(0);
  return <section className="panel" id="alert-history">
    <div className="panel-head"><div><h2>Alert &amp; recovery timeline</h2><p>Stored incidents across capture sessions — independent of current alert rules</p></div></div>
    <div className="communication-controls">
      <HistoryRange label="Alert history time range" seconds={seconds} maxDays={365} onChange={v=>{setSeconds(v);reset()}}/>
      <label>Scope<select aria-label="Historical alert scope" value={scope} onChange={e=>{setScope(e.target.value);reset()}}><option value="all">All scopes</option>{Object.entries(scopes).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>
      <label>Coordinator<select aria-label="Historical alert coordinator" value={network} onChange={e=>{setNetwork(e.target.value);reset()}}><option value="">All coordinators</option>{network&&!networkOptions.some(n=>n.epid===network)&&<option value={network}>{network}</option>}{networkOptions.map(n=><option key={n.epid} value={n.epid}>{n.name} · {n.epid}</option>)}</select></label>
      <label>Issue<select aria-label="Historical alert metric" value={metric} onChange={e=>{setMetric(e.target.value);reset()}}><option value="">All metrics</option>{metric&&!metricOptions.some(m=>m.metric===metric)&&<option value={metric}>{metric}</option>}{metricOptions.map(m=><option key={m.metric} value={m.metric}>{m.label}</option>)}</select></label>
      <label>Outcome<select aria-label="Historical alert outcome" value={outcome} onChange={e=>{setOutcome(e.target.value);reset()}}><option value="all">All outcomes</option>{Object.entries(outcomes).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>
      <button className="graph-button" disabled={busy} onClick={()=>setRevision(v=>v+1)}>{busy?"Loading…":"Refresh timeline"}</button>
    </div>
    <div className="communication-controls"><HistorySearch value={search} onApply={v=>{setSearch(v);reset()}} placeholder="Incident, device, coordinator or address"/></div>
    {error&&<div className="alert" role="status">{error}{data?" · Showing last successful update":""}</div>}
    {!data&&!error&&<div className="empty" role="status">Loading incident timeline…</div>}
    {data&&!data.available&&<div className="empty">No stored alert history yet.</div>}
    {data&&data.available&&<>
      <div className="traffic-meta"><span>{stamp(data.window_start)} – {stamp(data.window_end)}</span><span>{duration(data.bucket_seconds)} buckets · {seconds<=86400?"Refreshes every minute":"Manual refresh"}</span></div>
      <div className="communication-summary">
        <div><span>Raised in range</span><strong className="health-poor">{fmt(data.totals.raised)}</strong><small>{fmt(data.totals.active_at_start)} carried in from earlier</small></div>
        <div><span>Recovered in range</span><strong className="health-good">{fmt(data.totals.recovered)}</strong><small>Recovery threshold met</small></div>
        <div><span>Administrative closures</span><strong>{fmt(data.totals.closed)}</strong><small>Not confirmed recoveries</small></div>
        <div><span>Open at range end</span><strong>{fmt(data.totals.active_at_end)}</strong><small>{fmt(data.total_incidents)} incident lifetimes intersect range</small></div>
      </div>
      {data.invalid_records>0&&<div className="graph-limit-note">{fmt(data.invalid_records)} stored incident records with invalid timestamps or status were excluded.</div>}
      <div className="history-chart-card"><div className="history-card-head"><h3>Alert lifecycle events</h3><span>Counts by actual incident event time</span></div>
        {chart&&<ReactECharts option={chart} notMerge lazyUpdate style={{height:285}}/>}
      </div>
      {data.incidents.length>0&&<div className="history-chart-card incident-lifetimes">
        <div className="history-card-head"><h3>Incident lifetimes</h3><span>Up to 12 newest matching incidents on this result page</span></div>
        <div className="incident-axis"><span>{stamp(data.window_start)}</span><span>{stamp(data.window_end)}</span></div>
        {data.incidents.slice(0,12).map(a=>{
          const left=100*(Math.max(data.window_start,a.opened_at)-data.window_start)/data.window_seconds;
          const right=100*(Math.min(data.window_end,a.ended_at??data.window_end)-data.window_start)/data.window_seconds;
          const title=`#${a.id} · ${a.name} · ${a.label} · ${stamp(a.opened_at)} – ${a.ended_at?stamp(a.ended_at):"Open"} · ${duration(a.duration_seconds)}`;
          return <div className="incident-life-row" key={a.id} title={title}>
            <span className="incident-life-label"><strong>#{a.id} {a.name}</strong><small>{a.label}</small></span>
            <div className="incident-life-track" role="img" aria-label={title}><span className="incident-life-bar" style={{left:`${left}%`,width:`${Math.max(0,right-left)}%`,background:colors[a.status]}}/></div>
            <span className="incident-life-duration" style={{color:colors[a.status]}}>{duration(a.duration_seconds)} · {outcomes[a.status]}</span>
          </div>;
        })}
      </div>}
      <div className="graph-list-head"><h3>Incident history</h3><span>{fmt(data.total_incidents)} matching incidents</span></div>
      {data.incidents.length?<div className="table-wrap alert-table"><SortableTable pageSize={25} resetKey={query}>
        <thead><tr><th>Incident</th><th>Scope</th><th>Issue</th><th>Raised</th><th>Ended</th><th>Duration</th><th>Outcome</th><th>Investigation</th></tr></thead>
        <tbody>{data.incidents.map(a=><tr key={a.id}>
          <td data-sort-value={a.id}>#{a.id}<small className="subline">Ch {a.channel} · session #{a.session_id}</small></td>
          <td data-sort-value={a.name}><strong>{a.name}</strong><small className="subline">{scopes[a.scope]||a.scope}</small><small className="subline mono">{a.stable_key||a.scope_id}</small></td>
          <td data-sort-value={a.label}>{a.label}</td>
          <td data-sort-value={a.opened_at}>{stamp(a.opened_at)}{a.opened_before_window&&<small className="subline">Before selected range</small>}</td>
          <td data-sort-value={a.ended_at}>{stamp(a.ended_at)}</td>
          <td data-sort-value={a.duration_seconds}>{duration(a.duration_seconds)}{a.opened_before_window&&<small className="subline">{duration(a.window_duration_seconds)} in range</small>}</td>
          <td data-sort-value={outcomes[a.status]}><span className={a.status==="active"?"tag alert-open":a.status==="recovered"?"tag known":"tag"}>{outcomes[a.status]}</span><small className="subline">{a.end_reason?reasons[a.end_reason]||a.end_reason:a.evidence_available===false?"Evidence unavailable":"Still open"}</small></td>
          <td data-sort-value={a.scope_id}>{a.scope==="device"?<button className="graph-button" onClick={()=>onOpenHistory(a.scope_id,undefined,0,a.session_id)}>Capture session history</button>:<a className="alert-link" href={a.scope==="network"?"#network-health":"#traffic-history"}>Related history</a>}</td>
        </tr>)}</tbody>
      </SortableTable></div>:<div className="empty">No incidents intersect this range and filters.</div>}
      <ResultPages offset={offset} total={data.total_incidents} pageSize={PAGE} onChange={setOffset}/>
      <p className="footnote">Durations use persisted alert evaluation times, not the precise onset of a radio failure. Configuration changes, capture changes and disabled monitoring close incidents administratively; only a met recovery threshold counts as recovery. A quiet timeline does not imply uninterrupted monitoring.</p>
    </>}
  </section>;
}
