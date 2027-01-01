import {useViewActive} from "./DashboardTabs";
import {useEffect,useMemo,useState} from "react";
import ReactECharts from "echarts-for-react";
import SortableTable from "./SortableTable";
import {HistoryRange,HistorySearch,ResultPages,duration,fmt,stamp} from "./HistoricalControls";

type Scope="coordinator"|"device";
type Metric="packets"|"source"|"destination";
type Entity={entity_key:string;name:string;epid:string;identity:string;packets:number;source:number|null;destination:number|null;session_count:number;last_seen:number|null};
type Bucket={timestamp:number;end:number;duration_seconds:number;coverage_seconds:number;overlapping_sessions:boolean;packets:number|null;source:number|null;destination:number|null};
type Series={entity_key:string;name:string;identity:string;buckets:Bucket[];packets:number;source:number|null;destination:number|null};
type Response={window_start:number;window_end:number;window_seconds:number;bucket_seconds:number;channel:number|null;channels:number[];sessions:unknown[];
  scope:Scope;network_id:string|null;networks:Entity[];entities:Entity[];total_entities:number;series:Series[];coverage:Bucket[];
  total_packets:number;unassigned_packets:number;coverage_seconds:number;overlapping_sessions:boolean};
const COLORS=["#54c6a5","#70a9e3","#e1b45c","#b4a1ed","#ec8282"];
const identityLabel=(v:string)=>v==="stable_ieee"?"ExtPANID + IEEE":v==="session_address"?"Session address":"ExtPANID";
const metricLabel:Record<Metric,string>={packets:"Involved frames",source:"Source appearances",destination:"Destination appearances"};
const PAGE=1000;

export default function ActivityHistory({api}:{api:string}){
  const active=useViewActive();
  const [scope,setScope]=useState<Scope>("coordinator"),[seconds,setSeconds]=useState(3600),[channel,setChannel]=useState("");
  const [network,setNetwork]=useState(""),[search,setSearch]=useState(""),[offset,setOffset]=useState(0),[revision,setRevision]=useState(0);
  const [keys,setKeys]=useState<string[]>([]),[metric,setMetric]=useState<Metric>("packets");
  const [last,setLast]=useState<{key:string;data:Response}|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
  const p=new URLSearchParams({scope,window_seconds:String(seconds),limit:String(PAGE),offset:String(offset),search,keys:keys.join(",")});
  if(channel)p.set("channel",channel);if(network)p.set("network_id",network);
  const query=p.toString(),data=last?.key===query?last.data:null;
  const reset=()=>{setKeys([]);setOffset(0)};
  useEffect(()=>{
    if(!active)return;
    const abort=new AbortController();let alive=true,timer=0;
    async function load(){
      setBusy(true);setError("");
      try{
        const r=await fetch(api+"/api/activity-history?"+query,{signal:abort.signal,cache:"no-store"});
        if(!r.ok)throw Error("Activity history: HTTP "+r.status);
        const d:Response=await r.json();if(alive)setLast({key:query,data:d});
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Activity history unavailable")}
      finally{if(alive){setBusy(false);if(seconds<=(scope==="device"?900:3600))timer=window.setTimeout(load,60000)}}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer)};
  },[active,api,query,revision,seconds,scope]);
  const selected=data?.series.map(s=>s.entity_key)||keys;
  const chart=useMemo(()=>{
    if(!data)return null;
    const points=data.coverage;
    const singleDevice=scope==="device"&&data.series.length===1;
    const lines=data.series.flatMap((s,i)=>{
      const fields:Metric[]=singleDevice?["source","destination"]:[scope==="coordinator"?"packets":metric];
      return fields.map((f,j)=>({name:singleDevice?metricLabel[f]:s.name+" · "+s.entity_key,type:"line",showSymbol:false,connectNulls:false,
        itemStyle:{color:COLORS[singleDevice?j:i]},lineStyle:{width:2},data:s.buckets.map(b=>b[f])}));
    });
    return {animation:false,color:COLORS,legend:{type:"scroll",top:0,textStyle:{color:"#9badba"},pageTextStyle:{color:"#9badba"}},
      grid:{left:55,right:55,top:42,bottom:45},tooltip:{trigger:"axis",confine:true,renderMode:"richText",
      formatter:(params:any[])=>{const b=points[params[0]?.dataIndex];if(!b)return "";return stamp(b.timestamp)+" – "+stamp(b.end)+"\nChannel session coverage: "+duration(b.coverage_seconds)+" / "+duration(b.duration_seconds)+"\n"+params.map(p=>p.seriesName+": "+fmt(typeof p.value==="number"?p.value:null,1)).join("\n")}},
      xAxis:{type:"category",data:points.map(b=>stamp(b.timestamp)),axisLabel:{color:"#91a4b7",hideOverlap:true}},
      yAxis:[{type:"value",minInterval:1,axisLabel:{color:"#91a4b7"},splitLine:{lineStyle:{color:"#253746"}}},
        {type:"value",min:0,max:100,axisLabel:{color:"#91a4b7",formatter:"{value}%"},splitLine:{show:false}}],
      series:[...lines,{name:"Channel session coverage %",type:"line",showSymbol:false,yAxisIndex:1,
        itemStyle:{color:"#91a4b7"},lineStyle:{type:"dashed"},data:points.map(b=>100*b.coverage_seconds/b.duration_seconds)}]};
  },[data,scope,metric]);
  const channelOptions=last?.data.channels||[],networkOptions=last?.data.networks||[];
  const networkNames=new Map(networkOptions.map(n=>[n.epid,n.name]));
  const matching=(data?.entities||[]);
  const scopeText=scope==="coordinator"?"Coordinators":"Devices";
  function choose(key:string){setKeys([key])}
  function compare(key:string){
    if(selected.includes(key)){if(selected.length>1)setKeys(selected.filter(k=>k!==key))}
    else if(selected.length<5)setKeys([...selected,key]);
  }
  return <section className="panel" id="historical-activity">
    <div className="panel-head"><div><h2>Coordinator &amp; device activity history</h2><p>Compare captured activity across retained sessions on a selected channel</p></div></div>
    <div className="communication-controls">
      <label>Group by<select aria-label="Activity history scope" value={scope} onChange={e=>{setScope(e.target.value as Scope);reset();setMetric("packets")}}><option value="coordinator">Coordinator</option><option value="device">Device</option></select></label>
      <HistoryRange label="Activity history time range" seconds={seconds} onChange={v=>{setSeconds(v);setOffset(0)}}/>
      <label>Channel<select aria-label="Activity capture channel" value={channel} onChange={e=>{setChannel(e.target.value);setNetwork("");reset()}}><option value="">Latest capture channel</option>{channelOptions.map(c=><option key={c} value={c}>Channel {c}</option>)}</select></label>
      <label>Coordinator<select aria-label="Activity coordinator" value={network} onChange={e=>{setNetwork(e.target.value);reset()}}><option value="">All identified coordinators</option>{network&&!networkOptions.some(n=>n.epid===network)&&<option value={network}>{network}</option>}{networkOptions.map(n=><option key={n.epid} value={n.epid}>{n.name} · {n.epid}</option>)}</select></label>
      <button className="graph-button" disabled={busy} onClick={()=>setRevision(v=>v+1)}>{busy?"Loading…":"Refresh history"}</button>
    </div>
    <div className="communication-controls">
      <HistorySearch value={search} onApply={v=>{setSearch(v);reset()}} placeholder={scope==="device"?"Device name or address":"Coordinator name or ExtPANID"}/>
      <button className="graph-button" disabled={!keys.length} onClick={()=>setKeys([])}>Show top matches</button>
      {scope==="device"&&(data?.series.length||0)>1&&<label>Compare<select aria-label="Device activity metric" value={metric} onChange={e=>setMetric(e.target.value as Metric)}>{Object.entries(metricLabel).map(([v,n])=><option key={v} value={v}>{n}</option>)}</select></label>}
    </div>
    {error&&<div className="alert" role="status">{error}{data?" · Showing last successful update":""}</div>}
    {!data&&!error&&<div className="empty" role="status">Loading retained activity…</div>}
    {data&&<>
      <div className="traffic-meta"><span>Channel {data.channel??"—"} · {stamp(data.window_start)} – {stamp(data.window_end)}</span><span>{duration(data.bucket_seconds)} buckets · {seconds<=(scope==="device"?900:3600)?"Refreshes every minute":"Manual refresh"}</span></div>
      <div className="communication-summary">
        <div><span>Matching {scopeText.toLowerCase()}</span><strong>{fmt(data.total_entities)}</strong><small>Observed or mapped identities in range</small></div>
        <div><span>Captured frames (channel)</span><strong>{fmt(data.total_packets)}</strong><small>{fmt(data.unassigned_packets)} outside identified coordinator attribution</small></div>
        <div><span>Recorded session coverage</span><strong>{fmt(100*data.coverage_seconds/data.window_seconds,1)}%</strong><small>{duration(data.coverage_seconds)} / {duration(data.window_seconds)}</small></div>
        <div><span>Chart selection</span><strong>{data.series.length} / 5</strong><small>{scope==="coordinator"?"Captured frames":"Logical source / destination activity"}</small></div>
      </div>
      {data.overlapping_sessions&&<div className="graph-limit-note">Overlapping captures may count the same frames more than once.</div>}
      {scope==="device"&&<p className="footnote">New packets use ExtPANID + IEEE when inventory mapping is available. Legacy and unresolved addresses remain session-local; they may appear as separate rows. IEEE series have gaps where the device had no frozen identity mapping, not false zeroes. Source and destination are NWK endpoints (short MAC fallback), not proof of radio transmission or reception.</p>}
      <div className="history-chart-card">
        <div className="history-card-head"><h3>{scope==="coordinator"?"Coordinator frames over time":"Device activity over time"}</h3><span>{scope==="device"&&data.series.length===1?"Source and destination appearances":scope==="device"?metricLabel[metric]:"Frames per bucket"}</span></div>
        {chart&&data.series.length>0?<ReactECharts option={chart} notMerge lazyUpdate style={{height:320}}/>:<div className="empty">No matching activities for this time range.</div>}
        {data.series.map(s=><div key={s.entity_key} className="activity-series-label"><strong>{s.name}</strong><span className="mono">{s.entity_key}</span><span>{fmt(s.packets)} {scope==="device"?"involved frames":"frames"}{scope==="device"?` · ${fmt(s.source)} source · ${fmt(s.destination)} destination`:""}</span></div>)}
      </div>
      <div className="graph-list-head"><h3>{scopeText} in selected range</h3><span>Choose an entity or compare up to five</span></div>
      {matching.length?<div className="table-wrap activity-history-table"><SortableTable pageSize={25} resetKey={scope+"|"+seconds+"|"+channel+"|"+network+"|"+search+"|"+offset}>
        <thead><tr><th>Compare</th><th>{scope==="coordinator"?"Coordinator":"Device"}</th>{scope==="device"&&<th>Coordinator</th>}<th>Identity</th><th>{scope==="device"?"Involved frames":"Frames"}</th>{scope==="device"&&<><th>Source</th><th>Destination</th></>}<th>Sessions</th><th>Last observed</th></tr></thead>
        <tbody>{matching.map(r=><tr key={r.entity_key}>
          <td data-sort-value={selected.includes(r.entity_key)}><input type="checkbox" aria-label={"Compare "+r.name+" "+r.entity_key} checked={selected.includes(r.entity_key)} disabled={selected.includes(r.entity_key)?selected.length===1:selected.length>=5} onChange={()=>compare(r.entity_key)}/></td>
          <td data-sort-value={r.name}><button className="device-link" onClick={()=>choose(r.entity_key)}>{r.name}</button><small className="subline mono">{r.entity_key}</small></td>
          {scope==="device"&&<td data-sort-value={networkNames.get(r.epid)||r.epid}>{networkNames.get(r.epid)||r.epid}<small className="subline mono">{r.epid}</small></td>}
          <td data-sort-value={identityLabel(r.identity)}><span className={r.identity==="session_address"?"tag":"tag known"}>{identityLabel(r.identity)}</span></td>
          <td data-sort-value={r.packets}>{fmt(r.packets)}</td>{scope==="device"&&<><td data-sort-value={r.source}>{fmt(r.source)}</td><td data-sort-value={r.destination}>{fmt(r.destination)}</td></>}
          <td data-sort-value={r.session_count}>{fmt(r.session_count)}</td><td data-sort-value={r.last_seen}>{stamp(r.last_seen)}</td>
        </tr>)}</tbody>
      </SortableTable></div>:<div className="empty">No matching observed or mapped identities.</div>}
      <ResultPages offset={offset} total={data.total_entities} pageSize={PAGE} onChange={setOffset}/>
      <p className="footnote">Counts include repeated observations but exclude explicitly bad FCS, truncated and malformed frames from attribution. The channel coverage line is not device availability; no observed frames does not establish that a device was offline.</p>
    </>}
  </section>;
}
