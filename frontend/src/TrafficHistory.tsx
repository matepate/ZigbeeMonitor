import {useViewActive} from "./DashboardTabs";
import {useEffect,useMemo,useState} from "react";
import ReactECharts from "echarts-for-react";

type Bucket={timestamp:number;end:number;duration_seconds:number;coverage_seconds:number;overlapping_sessions:boolean;
  packets:number|null;packets_per_second:number|null;length_packets:number;airtime_ms:number|null;utilization_pct:number|null;
  malformed:number|null;truncated:number|null;expert:number|null;fcs_present:number;incorrect_fcs:number|null};
type History={window_start:number;window_end:number;window_seconds:number;bucket_seconds:number;channel:number|null;channels:number[];
  sessions:{id:number;start:number;end:number;retained_from:number|null;ended_at:number|null}[];
  coverage_seconds:number;overlapping_sessions:boolean;totals:{packets:number;length_packets:number;airtime_ms:number;malformed:number|null;truncated:number|null;expert:number|null;fcs_present:number;incorrect_fcs:number|null};buckets:Bucket[]};
const presets=[[900,"Last 15 minutes"],[3600,"Last hour"],[21600,"Last 6 hours"],[86400,"Last 24 hours"],[172800,"Last 2 days"],[604800,"Last 7 days"],[1209600,"Last 14 days"],[2592000,"Last 30 days"]] as const;
const format=(v:number|null|undefined,digits=0)=>v==null?"—":v.toLocaleString(undefined,{maximumFractionDigits:digits});
const date=(t:number)=>new Date(t*1000).toLocaleString();
const duration=(t:number)=>t>=86400?format(t/86400,1)+" d":t>=3600?format(t/3600,1)+" h":t>=60?format(t/60,1)+" min":format(t,1)+" s";

export default function TrafficHistory({api}:{api:string}){
  const active=useViewActive();
  const [preset,setPreset]=useState("3600"),[quantity,setQuantity]=useState("12"),[unit,setUnit]=useState("3600");
  const [channel,setChannel]=useState(""),[revision,setRevision]=useState(0);
  const [customSeconds,setCustomSeconds]=useState(43200);
  const draft=Math.round(Number(quantity)*Number(unit));
  const valid=Number.isFinite(draft)&&draft>=60&&draft<=2592000;
  const seconds=preset==="custom"?customSeconds:Number(preset);
  const [last,setLast]=useState<{key:string;data:History}|null>(null),[error,setError]=useState(""),[busy,setBusy]=useState(false);
  const key=channel+"|"+seconds, data=last?.key===key?last.data:null;
  // Do not repeatedly scan days of packet data during a long-running capture.
  // Long selections are refreshed explicitly; 1h or less refresh every minute.
  useEffect(()=>{
    if(!active)return;
    const abort=new AbortController();let alive=true,timer=0;
    async function load(){
      setBusy(true);setError("");
      const p=new URLSearchParams({window_seconds:String(seconds)});
      if(channel)p.set("channel",channel);
      try{
        const r=await fetch(api+"/api/traffic-history?"+p,{signal:abort.signal});
        if(!r.ok)throw Error("Traffic history: HTTP "+r.status);
        const d:History=await r.json();
        if(alive)setLast({key,data:d});
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Traffic history unavailable")}
      finally{if(alive){setBusy(false);if(seconds<=3600)timer=window.setTimeout(load,60000)}}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer)};
  },[active,api,key,revision,channel,seconds]);
  const options=useMemo(()=>{
    if(!data)return null;
    const points=data.buckets;
    const labels=points.map(b=>date(b.timestamp));
    const base={animation:false,grid:{left:65,right:20,top:26,bottom:48},legend:{textStyle:{color:"#a6bbc9"},top:0},
      tooltip:{trigger:"axis",confine:true,renderMode:"richText",backgroundColor:"#17242e",textStyle:{color:"#e8eef3"},formatter:(params:any[])=>{
        const i=params[0]?.dataIndex,b=points[i];if(!b)return "";
        return date(b.timestamp)+" – "+date(b.end)+"\nRecorded coverage: "+duration(b.coverage_seconds)+" / "+duration(b.duration_seconds)+
          (b.overlapping_sessions?" · overlapping sessions":"")+"\n"+params.map(p=>p.seriesName+": "+format(typeof p.value==="number"?p.value:null,5)).join("\n");
      }},
      xAxis:{type:"category",data:labels,axisLabel:{color:"#91a4b7",hideOverlap:true,formatter:(v:string)=>v}},
      yAxis:{type:"value",axisLabel:{color:"#91a4b7"},splitLine:{lineStyle:{color:"#253746"}}}};
    const series=(name:string,field:keyof Bucket,color:string,kind:"bar"|"line"="line")=>({name,type:kind,showSymbol:false,connectNulls:false,itemStyle:{color},lineStyle:{width:2},data:points.map(p=>p[field])});
    return {
      activity:{...base,grid:{...base.grid,right:55},yAxis:[base.yAxis,{type:"value",min:0,max:100,axisLabel:{color:"#91a4b7",formatter:"{value}%"},splitLine:{show:false}}],series:[series("Packets","packets","#54c6a5","bar"),{name:"Session coverage %",type:"line",yAxisIndex:1,showSymbol:false,step:"middle",itemStyle:{color:"#91a4b7"},lineStyle:{type:"dashed",width:1.5},data:points.map(p=>100*p.coverage_seconds/p.duration_seconds)}]},
      airtime:{...base,yAxis:{...base.yAxis,axisLabel:{color:"#91a4b7",formatter:"{value}%"}},series:[series("Estimated airtime %","utilization_pct","#70a9e3")]},
      diagnostics:{...base,series:[series("Incorrect FCS","incorrect_fcs","#ed8282"),series("Malformed","malformed","#e1b45c"),series("Truncated","truncated","#9c9ae8"),series("Expert","expert","#70a9e3")]},
    };
  },[data]);
  const channels=last?.data.channels||[];
  const totals=data?.totals,coverage=data?100*data.coverage_seconds/data.window_seconds:0;
  const utilization=data&&totals&&data.coverage_seconds>0&&!data.overlapping_sessions&&totals.packets===totals.length_packets?
    totals.airtime_ms/(data.coverage_seconds*10):null;
  return <section className="panel traffic-history" id="traffic-history">
    <div className="panel-head"><div><h2>Packet activity &amp; historical traffic</h2><p>All retained capture sessions on the selected channel · packet counts, airtime and diagnostics</p></div></div>
    <div className="communication-controls">
      <label>Time range<select aria-label="Packet activity time range" value={preset} onChange={e=>setPreset(e.target.value)}>
        {presets.map(([n,label])=><option key={n} value={n}>{label}</option>)}<option value="custom">Custom duration</option>
      </select></label>
      {preset==="custom"&&<><label>Duration<input aria-label="Custom history duration" type="number" step="any" min="1" value={quantity} onChange={e=>setQuantity(e.target.value)}/></label>
        <label>Unit<select aria-label="History duration unit" value={unit} onChange={e=>setUnit(e.target.value)}><option value="60">Minutes</option><option value="3600">Hours</option><option value="86400">Days</option></select></label><button className="graph-button" disabled={!valid||draft===customSeconds} onClick={()=>setCustomSeconds(draft)}>Apply range</button></>}
      <label>Channel<select aria-label="Historical capture channel" value={channel} onChange={e=>setChannel(e.target.value)}><option value="">Latest capture channel</option>
        {channels.map(c=><option value={c} key={c}>Channel {c}</option>)}</select></label>
      <button className="graph-button" disabled={busy} onClick={()=>setRevision(v=>v+1)}>{busy?"Loading…":"Refresh history"}</button>
    </div>
    {preset==="custom"&&!valid&&<div className="alert">Select a duration between 1 minute and 30 days.</div>}
    {error&&<div className="alert" role="status">{error}{data?" · Showing last successful update.":""}</div>}
    {!data&&!error&&<div className="empty" role="status">Loading retained history…</div>}
    {data&&totals&&options&&<>
      <div className="traffic-meta"><span>Channel {data.channel??"—"} · {date(data.window_start)} – {date(data.window_end)}</span><span>{duration(data.bucket_seconds)} buckets · {data.sessions.length} sessions · {seconds<=3600?"Refreshes every minute":"Manual refresh"}</span></div>
      <div className="communication-summary">
        <div><span>Captured packets</span><strong>{format(totals.packets)}</strong><small>All retained frames, including invalid FCS</small></div>
        <div><span>Recorded session coverage</span><strong>{format(coverage,1)}%</strong><small>{duration(data.coverage_seconds)} / {duration(data.window_seconds)}</small></div>
        <div><span>Average packets / second</span><strong>{format(data.coverage_seconds>0&&!data.overlapping_sessions?totals.packets/data.coverage_seconds:null,2)}</strong><small>During recorded session coverage</small></div>
        <div><span>Estimated channel airtime</span><strong>{utilization==null?"—":format(utilization,4)+"%"}</strong><small>{format(totals.length_packets)} frames with lengths</small></div>
      </div>
      {coverage<99.99&&<div className="graph-limit-note">Some of this range has no recorded session coverage (capture stopped, changed channel or retention pruned data). Empty intervals are gaps, not evidence of zero traffic.</div>}
      {data.overlapping_sessions&&<div className="graph-limit-note">Overlapping capture sessions were found. Counts may include duplicate observations; utilization and rates are withheld where sessions overlap.</div>}
      <div className="history-chart-card"><div className="history-card-head"><h3>Packet activity</h3><span>Captured frames per bucket</span></div>
        <ReactECharts option={options.activity} notMerge lazyUpdate style={{height:285}}/></div>
      <div className="grid-two traffic-chart-grid">
        <div className="history-chart-card"><div className="history-card-head"><h3>Channel airtime history</h3><span>Estimated percentage of covered time</span></div><ReactECharts option={options.airtime} notMerge lazyUpdate style={{height:265}}/></div>
        <div className="history-chart-card"><div className="history-card-head"><h3>Error &amp; diagnostic history</h3><span>Observed counters per bucket</span></div><ReactECharts option={options.diagnostics} notMerge lazyUpdate style={{height:265}}/></div>
      </div>
      <div className="traffic-meta"><span>Malformed: {format(totals.malformed)} · Truncated: {format(totals.truncated)} · Expert: {format(totals.expert)} · Incorrect FCS: {format(totals.incorrect_fcs)} ({format(totals.fcs_present)} frames with FCS status)</span></div>
      <div className="footnote">Recorded session coverage is inferred from capture start, end, heartbeat and retention bounds. Silent intervals within a session do not establish that the receiver was working or that the channel was idle. Missing lengths or overlapping sessions suppress airtime estimates. No PCAP files required.</div>
    </>}
  </section>;
}
