import {useViewActive} from "./DashboardTabs";
import {useEffect,useState} from "react";
import SortableTable from "./SortableTable";
import {HistoryRange,duration,fmt,stamp} from "./HistoricalControls";

type Attribution="source"|"mac";
type Rank="packets"|"bytes"|"airtime";
type HeatMetric="rate"|"count"|"coverage";
type Cell={weekday?:number;hour?:number;requested_seconds:number;coverage_seconds:number;packets:number|null;packets_per_hour:number|null;overlapping_sessions:boolean};
type Talker={rank:number;entity_key:string;identity:string;name:string;epid:string;packets:number;length_packets:number;recorded_bytes:number|null;airtime_ms:number|null;share_pct:number|null;session_count:number;last_seen:number};
type Response={window_start:number;window_end:number;window_seconds:number;channel:number|null;channels:number[];network_id:string|null;timezone:string;networks:{epid:string;name:string}[];scope_packets:number;attributed_packets:number;unattributed_packets:number;total_talkers:number;talkers:Talker[];calendar:{cells:Cell[];hours:Cell[];weekdays:Cell[];total:Cell}};
const DAYS=["Mon","Tue","Wed","Thu","Fri","Sat","Sun"];
const HOURS=Array.from({length:24},(_,i)=>String(i).padStart(2,"0"));
const METRICS:Record<HeatMetric,string>={rate:"Frames / covered hour",count:"Recorded frames",coverage:"Session coverage (%)"};
const RANKS:Record<Rank,string>={packets:"Frames",bytes:"Recorded bytes",airtime:"Estimated airtime (ms)"};
const heatValue=(c:Cell,m:HeatMetric)=>m==="rate"?c.packets_per_hour:m==="count"?c.packets:c.requested_seconds?100*c.coverage_seconds/c.requested_seconds:null;
const rankValue=(r:Talker,m:Rank)=>m==="packets"?r.packets:m==="bytes"?r.recorded_bytes:r.airtime_ms;
const compactNumber=new Intl.NumberFormat(undefined,{notation:"compact",maximumFractionDigits:1});
const heatName=(c:Cell)=>[c.weekday==null?"":DAYS[c.weekday],c.hour==null?"":HOURS[c.hour]+":00"].filter(Boolean).join(" ");
function HeatCell({cell,metric,max}:{cell:Cell;metric:HeatMetric;max:number}){
  const v=heatValue(cell,metric);
  const title=heatName(cell)+" · "+fmt(cell.packets)+" frames · "+fmt(cell.packets_per_hour,1)+" frames/covered h · "+duration(cell.coverage_seconds)+" / "+duration(cell.requested_seconds)+" requested"+(cell.overlapping_sessions?" · overlapping sessions":"");
  const scaled=v==null?0:Math.min(1,Math.max(0,v/max));
  const style=v!=null&&v>0?{backgroundColor:`rgba(84,198,165,${0.17+0.69*Math.sqrt(scaled)})`,color:scaled>.45?"#0c2220":"#dceae8"}:undefined;
  return <div role="img" aria-label={title} title={title} className={"pattern-cell"+(v==null?(cell.overlapping_sessions&&metric==="rate"?" pattern-overlap":" pattern-missing"):v===0?" pattern-zero":"")} style={style}>{v==null?"·":v>=1000?compactNumber.format(v):fmt(v,metric==="count"?0:1)}</div>;
}
export function Heatmap({cells,metric,kind}:{cells:Cell[];metric:HeatMetric;kind:"matrix"|"hours"|"days"}){
  const max=metric==="coverage"?100:Math.max(1,...cells.map(c=>heatValue(c,metric)||0));
  const matrix=kind==="matrix", labels=kind==="days"?DAYS:HOURS;
  return <>
    <div className="pattern-legend"><span>{METRICS[metric]}</span><span className="pattern-scale" aria-hidden="true"/><span>0 – {fmt(max,1)}</span><span>· = unavailable</span></div>
    <div className="pattern-scroll">
      <div className={"pattern-grid pattern-"+kind}>
        {matrix&&<span/>}{labels.map(x=><span className="pattern-axis" key={x}>{x}</span>)}
        {matrix?DAYS.map((day,d)=><div className="pattern-row" key={day}><span className="pattern-day">{day}</span>{cells.slice(d*24,d*24+24).map(c=><HeatCell key={c.hour} cell={c} metric={metric} max={max}/>)}</div>):cells.map((c,i)=><HeatCell key={i} cell={c} metric={metric} max={max}/>)}
      </div>
    </div>
  </>;
}

export default function TrafficPatterns({api}:{api:string}){
  const active=useViewActive();
  const [seconds,setSeconds]=useState(3600),[channel,setChannel]=useState(""),[network,setNetwork]=useState("");
  const [attribution,setAttribution]=useState<Attribution>("source"),[rank,setRank]=useState<Rank>("packets"),[limit,setLimit]=useState(25);
  const [metric,setMetric]=useState<HeatMetric>("rate"),[zone,setZone]=useState(()=>Intl.DateTimeFormat().resolvedOptions().timeZone||"UTC");
  const [zoneDraft,setZoneDraft]=useState(zone),[revision,setRevision]=useState(0);
  const [last,setLast]=useState<{key:string;data:Response}|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
  const p=new URLSearchParams({window_seconds:String(seconds),attribution,rank_by:rank,limit:String(limit),timezone:zone});
  if(channel)p.set("channel",channel);if(network)p.set("network_id",network);
  const query=p.toString(),data=last?.key===query?last.data:null;
  useEffect(()=>{
    if(!active)return;
    const abort=new AbortController();let alive=true;
    async function load(){
      setBusy(true);setError("");
      try {
        const r=await fetch(api+"/api/traffic-patterns?"+query,{signal:abort.signal,cache:"no-store"});
        if(!r.ok){const detail=await r.json().catch(()=>null);throw Error(typeof detail?.detail==="string"?detail.detail:"Traffic patterns: HTTP "+r.status)}
        const d:Response=await r.json();if(alive)setLast({key:query,data:d});
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Traffic patterns unavailable")}
      finally{if(alive)setBusy(false)}
    }
    void load();return()=>{alive=false;abort.abort()};
  },[active,api,query,revision]);
  const nets=last?.data.networks||[],names=new Map(nets.map(n=>[n.epid,n.name]));
  const topMax=Math.max(1,...(data?.talkers||[]).map(r=>rankValue(r,rank)||0));
  return <section className="panel" id="historical-traffic-patterns">
    <div className="panel-head"><div><h2>Historical top talkers &amp; activity patterns</h2><p>Rank retained traffic and compare recurring activity by local hour and weekday</p></div></div>
    <div className="communication-controls">
      <HistoryRange label="Traffic patterns time range" seconds={seconds} onChange={setSeconds}/>
      <label>Channel<select aria-label="Traffic patterns capture channel" value={channel} onChange={e=>{setChannel(e.target.value);setNetwork("")}}><option value="">Latest capture channel</option>{(last?.data.channels||[]).map(c=><option key={c} value={c}>Channel {c}</option>)}</select></label>
      <label>Coordinator<select aria-label="Traffic patterns coordinator" value={network} onChange={e=>setNetwork(e.target.value)}><option value="">All channel traffic</option>{network&&!nets.some(n=>n.epid===network)&&<option value={network}>{network}</option>}{nets.map(n=><option key={n.epid} value={n.epid}>{n.name} · {n.epid}</option>)}</select></label>
      <button className="graph-button" disabled={busy} onClick={()=>setRevision(v=>v+1)}>{busy?"Loading…":"Refresh history"}</button>
    </div>
    <div className="communication-controls">
      <label>Talker attribution<select value={attribution} onChange={e=>setAttribution(e.target.value as Attribution)}><option value="source">Logical message source</option><option value="mac">Physical MAC transmitter</option></select></label>
      <label>Rank by<select value={rank} onChange={e=>setRank(e.target.value as Rank)}>{Object.entries(RANKS).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>
      <label>Top<select value={limit} onChange={e=>setLimit(Number(e.target.value))}>{[10,25,50,100].map(n=><option key={n} value={n}>{n}</option>)}</select></label>
      <form className="pattern-zone" onSubmit={e=>{e.preventDefault();setZone(zoneDraft.trim())}}>
        <label>Heatmap time zone<input className="history-range-number pattern-zone-input" aria-label="IANA time zone" value={zoneDraft} onChange={e=>setZoneDraft(e.target.value)} maxLength={96} required placeholder="Europe/Vienna"/></label>
        <button className="graph-button" type="submit" disabled={!zoneDraft.trim()||zoneDraft.trim()===zone}>Apply zone</button>
      </form>
    </div>
    {error&&<div className="alert" role="status">{error}{data?" · Showing last successful update":""}</div>}
    {!data&&!error&&<div className="empty" role="status">Loading retained traffic patterns…</div>}
    {data&&<>
      <div className="traffic-meta"><span>Channel {data.channel??"—"} · {stamp(data.window_start)} – {stamp(data.window_end)}</span><span>Heatmaps: {data.timezone} · Manual refresh</span></div>
      <div className="communication-summary">
        <div><span>Frames in scope</span><strong>{fmt(data.scope_packets)}</strong><small>{network?"Selected coordinator":"Entire selected channel"}</small></div>
        <div><span>Attributed frames</span><strong>{fmt(data.attributed_packets)}</strong><small>{fmt(data.unattributed_packets)} without eligible talker attribution</small></div>
        <div><span>Ranked talker identities</span><strong>{fmt(data.total_talkers)}</strong><small>Showing top {fmt(data.talkers.length)}</small></div>
        <div><span>Recorded session coverage</span><strong>{fmt(100*data.calendar.total.coverage_seconds/data.window_seconds,1)}%</strong><small>{duration(data.calendar.total.coverage_seconds)} / {duration(data.window_seconds)}</small></div>
      </div>
      {data.calendar.total.overlapping_sessions&&<div className="graph-limit-note">Overlapping captures may count frames more than once. Normalized rates are unavailable for overlapping calendar cells.</div>}
      <div className="history-chart-card pattern-talker-card">
        <div className="history-card-head"><h3>Top talkers</h3><span>{RANKS[rank]}</span></div>
        {data.talkers.length?<div className="pattern-bars">{data.talkers.slice(0,10).map(r=><div className="pattern-bar-row" key={r.entity_key}>
          <div className="pattern-bar-label" title={r.name+" · "+r.entity_key}><strong>{r.rank}. {r.name}</strong><small>{names.get(r.epid)||r.epid} · {r.entity_key}</small></div>
          <div className="pattern-bar-track" aria-hidden="true"><div style={{width:100*(rankValue(r,rank)||0)/topMax+"%"}}/></div><span>{fmt(rankValue(r,rank),rank==="airtime"?2:0)}</span>
        </div>)}</div>:<div className="empty">No attributable talkers in the selected time range.</div>}
        {data.talkers.length>0&&<div className="table-wrap pattern-table"><SortableTable pageSize={25} resetKey={query}>
          <thead><tr><th>Rank</th><th>Talker</th><th>Coordinator</th><th>Identity</th><th>Frames</th><th>Share of scope</th><th>Recorded bytes</th><th>Est. airtime (ms)</th><th>Length coverage</th><th>Sessions</th><th>Last observed</th></tr></thead>
          <tbody>{data.talkers.map(r=><tr key={r.entity_key}>
            <td data-sort-value={r.rank}>{r.rank}</td><td data-sort-value={r.name}>{r.name}<small className="subline mono">{r.entity_key}</small></td>
            <td data-sort-value={names.get(r.epid)||r.epid}>{names.get(r.epid)||r.epid}<small className="subline mono">{r.epid}</small></td>
            <td data-sort-value={r.identity}>{r.identity==="stable_ieee"?"ExtPANID + IEEE":"Session address"}</td>
            <td data-sort-value={r.packets}>{fmt(r.packets)}</td><td data-sort-value={r.share_pct}>{fmt(r.share_pct,2)}%</td>
            <td data-sort-value={r.recorded_bytes}>{fmt(r.recorded_bytes)}</td><td data-sort-value={r.airtime_ms}>{fmt(r.airtime_ms,2)}</td>
            <td data-sort-value={r.length_packets/r.packets}>{fmt(100*r.length_packets/r.packets,1)}%</td>
            <td data-sort-value={r.session_count}>{fmt(r.session_count)}</td><td data-sort-value={r.last_seen}>{stamp(r.last_seen)}</td>
          </tr>)}</tbody>
        </SortableTable></div>}
        <p className="footnote">{attribution==="source"?"Logical NWK origin (MAC fallback); forwarded frames count toward their original source. Stable identities merge across retained sessions.":"Observed short MAC transmitter, scoped to capture session and PAN; a forwarding router receives credit for its transmission. Rows are not merged across restarts."} Counts include repeated observations and exclude explicitly invalid frames from attribution. Bytes and estimated PHY airtime use available frame lengths only; incomplete length coverage means a lower bound.</p>
      </div>
      <div className="communication-controls">
        <label>Heatmap metric<select value={metric} onChange={e=>setMetric(e.target.value as HeatMetric)}>{Object.entries(METRICS).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>
      </div>
      <div className="pattern-charts">
        <div className="history-chart-card"><div className="history-card-head"><h3>Day of week × hour of day</h3><span>{data.timezone}</span></div><Heatmap cells={data.calendar.cells} metric={metric} kind="matrix"/></div>
        <div className="history-chart-card"><div className="history-card-head"><h3>Hour of day</h3><span>All selected days combined</span></div><Heatmap cells={data.calendar.hours} metric={metric} kind="hours"/></div>
        <div className="history-chart-card"><div className="history-card-head"><h3>Day of week</h3><span>All selected weeks combined</span></div><Heatmap cells={data.calendar.weekdays} metric={metric} kind="days"/></div>
      </div>
      <p className="footnote">Rates divide observed frames by recorded channel session hours, not by the full requested duration. Missing coverage remains unknown; observed zero is distinct. All-channel heatmaps include foreign and invalid frames; coordinator heatmaps only include eligible, attributed frames. Calendar time uses the selected IANA zone with daylight-saving transitions. Each heatmap has its own scale.</p>
    </>}
  </section>;
}
