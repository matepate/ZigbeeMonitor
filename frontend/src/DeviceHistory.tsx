import {useViewActive} from "./DashboardTabs";
import {SESSION_RANGES,refreshInterval} from "./historyRanges";
import SortableTable from "./SortableTable";
import { memo, useEffect, useMemo, useRef, useState } from "react";
import ReactECharts from "echarts-for-react";

type Session={id:number;started_at:number;ended_at:number|null;channel:number;retained_from?:number|null};
type Device={device_key:string;name:string;pan_id:number;epid:string;address:number};
type Peer={address:number;device_key:string;name:string;incoming_frames:number;outgoing_frames:number;cost_reports:number;neighbor_lqi_reports:number;last_seen:number|null};
type Point={timestamp:number;incoming_frames:number;outgoing_frames:number;incoming_sniffer_lqi:number|null;outgoing_sniffer_lqi:number|null;incoming_sniffer_samples:number;outgoing_sniffer_samples:number;incoming_cost:number|null;outgoing_cost:number|null;incoming_neighbor_lqi:number|null;outgoing_neighbor_lqi:number|null;incoming_cost_source:string|null;outgoing_cost_source:string|null;cost_reports:number;neighbor_lqi_reports:number};
type Kind="outgoing_next_hop"|"incoming_last_hop"|"forwarded_next_hop"|"advertised_route";
type Change={kind:Kind;timestamp:number;source:number;destination:number;previous:number[];current:number[];previous_seen:number};
type RecordPath={timestamp:number;source:number;destination:number;path:number[];reaches_destination:boolean};
type History={session_id:number|null;session:Session|null;device_key:string;device_name:string;address:number;epid:string;pan_id:number;window_start:number;window_end:number;bucket_seconds:number;buckets:number[];peers:Peer[];series:{address:number;points:Point[]}[];observed_frames:number;legacy_frames:number;metadata_packets:number;metadata_supported:boolean;observations:Record<string,number>;route_changes:Record<Kind,number>;flow_baselines:Record<Kind,number>;events:Change[];event_count:number;change_timeline:({timestamp:number}&Partial<Record<Kind,number>>)[];route_records:RecordPath[];route_record_count:number;names:Record<string,string>};
export type HistoryRequest={device:string;peer?:number;windowSeconds?:number;sessionId?:number;nonce:number};

const kinds:Kind[]=["outgoing_next_hop","incoming_last_hop","forwarded_next_hop","advertised_route"];
const titles:Record<Kind,string>={outgoing_next_hop:"Outgoing next hop",incoming_last_hop:"Incoming last hop",forwarded_next_hop:"Forwarded next hop",advertised_route:"Advertised source route"};
const colors=["#54c6a5","#77a9ea","#d8ae68","#b59ce6","#ef9695","#7cc4ce","#c2cb79","#d39ac4"];
const fmt=(n:number)=>n.toLocaleString();
const hex=(n:number)=>"0x"+n.toString(16).padStart(4,"0").toUpperCase();
const date=(v:number)=>new Date(v*1000).toLocaleString();
const sessionName=(s:Session)=>`#${s.id} · ${date(s.started_at)} · ch ${s.channel}${s.ended_at==null?" · live":""}${s.retained_from!=null?" · pruned":""}`;
const optionLabel=(d:Device)=>`${d.name} · PAN ${hex(d.pan_id)} · ${hex(d.address)} · ${d.epid}`;
const pointMap=(data:History|null,a:number|undefined)=>new Map((data?.series.find(s=>s.address===a)?.points||[]).map(p=>[p.timestamp,p]));
const labelStyle={color:"#91a4b7",hideOverlap:true};
const axisLine={lineStyle:{color:"#253746"}};

// Use one fixed UTC-aligned bucket grid. Missing measurements are explicitly
// null, not zero or carried forward. The user can zoom on the time charts.
function chartBase(data:History|null,yName:string,max?:number){
  const buckets=data?.buckets||[];
  const x=buckets.map(t=>t*1000);
  return {animation:false,backgroundColor:"transparent",
    tooltip:{trigger:"axis",confine:true,backgroundColor:"#17242e",borderColor:"#38505d",textStyle:{color:"#e8eef3"},
      axisPointer:{type:"cross"}},
    legend:{type:"scroll",top:0,textStyle:{color:"#a6bbc9",fontSize:11},pageTextStyle:{color:"#a6bbc9"}},
    grid:{left:46,right:20,top:50,bottom:63},
    xAxis:{type:"time",splitNumber:4,axisLabel:{...labelStyle,fontSize:10},min:x[0],max:x.length?x[x.length-1]+(data?.bucket_seconds||1)*1000:undefined,splitLine:{show:false}},
    yAxis:{type:"value",name:yName,min:0,max,nameTextStyle:{color:"#91a4b7"},axisLabel:labelStyle,splitLine:axisLine,minInterval:1},
    dataZoom:[{type:"inside",filterMode:"none"},{type:"slider",filterMode:"none",height:17,bottom:9,brushSelect:false,showDetail:false,borderColor:"#304653",backgroundColor:"#101a22",fillerColor:"#54c6a52a",textStyle:{color:"#91a4b7"}}]};
}

// In addition to the chart library's resize sensor, observe the width of
// the enclosing grid card. This prevents a desktop canvas from being
// clipped when a two-column grid collapses to a mobile stack.
function HistoryChart({option,height}:{option:any;height:number}){
  const host=useRef<HTMLDivElement>(null);
  const chart=useRef<ReactECharts>(null);
  useEffect(()=>{
    if(!host.current)return;
    let frame=0;
    const resize=()=>{
      window.cancelAnimationFrame(frame);
      frame=window.requestAnimationFrame(()=>{
        const width=host.current?.clientWidth;
        if(!width)return;
        try{
          chart.current?.getEchartsInstance().resize({width,height});
        }catch{/* Chart may not yet be initialized. */}
      });
    };
    const observer=new ResizeObserver(resize);
    observer.observe(host.current);
    window.addEventListener("resize",resize);
    resize();
    return()=>{observer.disconnect();window.removeEventListener("resize",resize);window.cancelAnimationFrame(frame);};
  },[height]);
  return <div ref={host} className="history-chart-host"><ReactECharts ref={chart} option={option} style={{height,width:"100%"}} replaceMerge={["series"]} lazyUpdate/></div>;
}

function DeviceHistory({api,liveSessionId,request}:{api:string;liveSessionId?:number;request:HistoryRequest|null}){
  const active=useViewActive();
  const [session,setSession]=useState<number|0>(0);
  const [sessions,setSessions]=useState<Session[]>([]);
  const [choices,setChoices]=useState<Device[]>([]);
  const [device,setDevice]=useState("");
  const [peer,setPeer]=useState<number|undefined>(undefined);
  const [seconds,setSeconds]=useState(3600);
  const [direction,setDirection]=useState<"both"|"outgoing"|"incoming">("both");
  const [eventFilter,setEventFilter]=useState<Kind|"all">("all");
  const [result,setResult]=useState<{key:string;data:History}|null>(null);
  const [error,setError]=useState(""),[catalogError,setCatalogError]=useState("");
  const [rangeRevision,setRangeRevision]=useState(0);
  const [chartRevision,setChartRevision]=useState(0);
  const sid=session||liveSessionId;
  // Open a history directly from any current topology/message detail view.
  useEffect(()=>{
    if(!request)return;
    setSession(request.sessionId||0);setDevice(request.device);setPeer(request.peer);if(request.windowSeconds!==undefined)setSeconds(request.windowSeconds);setEventFilter("all");setChartRevision(v=>v+1);
  },[request]);

  useEffect(()=>{
    if(!active)return;
    let alive=true,timer:number|undefined;const abort=new AbortController();
    async function load(){
      try{
        const r=await fetch(api+"/api/history/sessions",{signal:abort.signal});
        if(!r.ok)throw new Error(r.status===404?"History API not found. Restart the updated backend.":`History API status ${r.status}`);
        const s:Session[]=await r.json();
        if(alive){setSessions(s);setCatalogError("");}
      }catch(e){if(alive)setCatalogError(e instanceof Error?e.message:"Cannot load sessions");}
      finally{if(alive)timer=window.setTimeout(load,30000);}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  },[active,api,liveSessionId]);

  useEffect(()=>{
    if(!active)return;
    let alive=true,timer:number|undefined;const abort=new AbortController();
    setChoices([]);
    async function load(){
      try{
        const r=await fetch(api+"/api/history/devices"+(sid?`?session_id=${sid}`:""),{signal:abort.signal});
        if(!r.ok)throw new Error(`Device list: API status ${r.status}`);
        const d:Device[]=await r.json();
        if(alive){setChoices(d);setCatalogError("");setDevice(old=>old||d[0]?.device_key||"");}
      }catch(e){if(alive)setCatalogError(e instanceof Error?e.message:"Cannot load devices");}
      finally{if(alive&&!session)timer=window.setTimeout(load,30000);}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  },[active,api,sid,session]);

  const query=useMemo(()=>{
    const p=new URLSearchParams({device_key:device,window_seconds:String(seconds)});
    if(sid)p.set("session_id",String(sid));if(peer!==undefined)p.set("peer_address",String(peer));return p.toString();
  },[device,seconds,sid,peer]);
  const data=result?.key===query?result.data:null;
  // Keep the other controls on screen while a new query loads; do not show
  // quality from a different selected session/device.
  useEffect(()=>{
    if(!active)return;
    if(!device)return;
    let alive=true,timer:number|undefined;const abort=new AbortController();
    setError("");
    async function load(){
      try{
        const r=await fetch(api+"/api/device-history?"+query,{signal:abort.signal});
        if(!r.ok)throw new Error(r.status===404?"History endpoint or session unavailable. Restart the API if needed.":`History API status ${r.status}`);
        const h:History=await r.json();
        if(alive){setResult({key:query,data:h});setError("");}
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Cannot load device history");}
      finally{const interval=refreshInterval(seconds,15000);if(alive&&interval!==null&&(!session||session===liveSessionId))timer=window.setTimeout(load,interval);}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  },[active,api,query,device,session,liveSessionId,rangeRevision]);

  const effectivePeer=peer??data?.peers[0]?.address;
  const peerInfo=data?.peers.find(p=>p.address===effectivePeer);
  const points=useMemo(()=>pointMap(data,effectivePeer),[data,effectivePeer]);
  const directions=direction==="both"?["outgoing","incoming"] as const:direction==="outgoing"?["outgoing"] as const:["incoming"] as const;
  const name=(a:number)=>data?.names[String(a)]||hex(a);
  const nodeLabel=(a:number)=>data?.names[String(a)]?`${name(a)} (${hex(a)})`:hex(a);
  const path=(p:number[])=>p.map(nodeLabel).join(" → ");
  const activityChart=useMemo(()=>{
    const ranked=data?.peers.filter(p=>p.incoming_frames+p.outgoing_frames>0).slice(0,8)||[];
    const bars=ranked.map((p,i)=>{
      const map=pointMap(data,p.address);
      return {type:"bar",name:`${p.name} · ${hex(p.address)}`,stack:"frames",itemStyle:{color:colors[i]},
        data:(data?.buckets||[]).map(t=>[t*1000,(map.get(t)?.outgoing_frames||0)+(map.get(t)?.incoming_frames||0)])};
    });
    // The title explicitly discloses the top-eight visualization limit.
    return {...chartBase(data,"Frames"),series:bars};
  },[data]);
  const lqiChart=useMemo(()=>{
    const line=(d:"outgoing"|"incoming",metric:"neighbor"|"sniffer",i:number)=>{
      const field=`${d}_${metric}_lqi` as keyof Point;
      return {type:"line",name:`${d==="outgoing"?"Outgoing":"Incoming"} ${metric==="neighbor"?"reported":"sniffer"}`,
        showSymbol:true,symbolSize:5,connectNulls:false,lineStyle:{width:2,type:metric==="sniffer"?"dashed":"solid"},
        itemStyle:{color:colors[i]},data:(data?.buckets||[]).map(t=>[t*1000,points.get(t)?.[field]??null])};
    };
    return {...chartBase(data,"LQI",255),series:directions.flatMap(d=>[line(d,"neighbor",d==="outgoing"?0:1),line(d,"sniffer",d==="outgoing"?2:3)])};
  },[data,points,direction]);
  const costChart=useMemo(()=>({...chartBase(data,"Cost",7),yAxis:{...chartBase(data,"Cost",7).yAxis,min:1,interval:1},
    series:directions.map(d=>({type:"line",name:d==="outgoing"?"Outgoing reported":"Incoming reported",showSymbol:true,symbolSize:6,
      connectNulls:false,lineStyle:{width:2},itemStyle:{color:colors[d==="outgoing"?0:1]},
      data:(data?.buckets||[]).map(t=>[t*1000,points.get(t)?.[d==="outgoing"?"outgoing_cost":"incoming_cost"]??null])}))}),[data,points,direction]);
  const changesChart=useMemo(()=>{
    const byTime=new Map((data?.change_timeline||[]).map(p=>[p.timestamp,p]));
    return {...chartBase(data,"Changes"),series:kinds.filter(k=>eventFilter==="all"||eventFilter===k).map(k=>({type:"bar",name:titles[k],stack:"changes",itemStyle:{color:colors[kinds.indexOf(k)]},data:(data?.buckets||[]).map(t=>[t*1000,byTime.get(t)?.[k]||0])}))};
  },[data,eventFilter]);
  const latest=[...points.values()].sort((a,b)=>b.timestamp-a.timestamp);
  const last=(field:keyof Point)=>{
    const p=latest.find(p=>p[field]!=null);return {value:p?.[field],timestamp:p?.timestamp};
  };
  const qualityAvailable=latest.some(p=>p.incoming_neighbor_lqi!=null||p.outgoing_neighbor_lqi!=null||p.incoming_sniffer_lqi!=null||p.outgoing_sniffer_lqi!=null||p.incoming_cost!=null||p.outgoing_cost!=null);
  const events=data?.events.filter(e=>eventFilter==="all"||e.kind===eventFilter)||[];
  const peerChoices=data?.peers||[];

  return <section className="panel communication-panel device-history" id="device-history">
    <div className="panel-head"><h2>Device link &amp; routing history</h2><p>Directional link quality, physical peers and observed routing changes · selected capture session; long ranges use manual refresh</p></div>
    <div className="communication-controls">
      <label className="communication-grow">Capture session<select aria-label="History capture session" value={session} onChange={e=>{setSession(Number(e.target.value));setDevice("");setPeer(undefined);setResult(null);setChartRevision(v=>v+1);}}><option value={0}>Latest capture</option>{sessions.map(s=><option key={s.id} value={s.id}>{sessionName(s)}</option>)}</select></label>
      <label className="communication-grow">Device<select aria-label="History device" value={device} onChange={e=>{setDevice(e.target.value);setPeer(undefined);setChartRevision(v=>v+1);}}>{!device&&<option value="">Select a device</option>}{device&&!choices.some(d=>d.device_key===device)&&<option value={device}>{device}</option>}{choices.map(d=><option key={d.device_key} value={d.device_key}>{optionLabel(d)}</option>)}</select></label>
      <label>Time range<select aria-label="History time range" value={seconds} onChange={e=>{setSeconds(Number(e.target.value));setChartRevision(v=>v+1);}}>{SESSION_RANGES.map(([n,label])=><option key={n} value={n}>{label}</option>)}</select></label>
      <button className="graph-button" onClick={()=>setRangeRevision(v=>v+1)}>Refresh range</button>{refreshInterval(seconds,15000)===null&&<span className="graph-limit-note">Long range: manual refresh</span>}
      <button className="graph-button" onClick={()=>setChartRevision(v=>v+1)}>Reset zoom</button>
    </div>
    {(catalogError||error)&&<div className="alert" role="status">{catalogError||error}{data?" · Showing last successful update.":""}</div>}
    {!device?<div className="empty">Select a resolved device to view its history.</div>:!data?<div className="empty">{error?"Device history unavailable.":"Loading device history…"}</div>:<>
      {data.session?.retained_from!=null&&<div className="graph-limit-note">Earlier packet evidence was pruned; history starts no earlier than {date(data.session.retained_from)}.</div>}<div className="history-heading"><h3>{data.device_name}</h3><span>PAN {hex(data.pan_id)} · {hex(data.address)} · {date(data.window_start)} – {date(data.window_end)} · {data.bucket_seconds}s buckets</span></div>
      <div className="communication-summary history-summary">
        <div><span>Observed radio frames</span><strong>{fmt(data.observed_frames)}</strong><small>Addressed MAC hops</small></div>
        <div><span>Physical / reported peers</span><strong>{fmt(data.peers.length)}</strong><small>In the selected window</small></div>
        <div><span>Observed hop changes</span><strong>{fmt(data.route_changes.outgoing_next_hop+data.route_changes.incoming_last_hop+data.route_changes.forwarded_next_hop)}</strong><small>Compared within the same logical flow</small></div>
        <div><span>Advertised route changes</span><strong>{fmt(data.route_changes.advertised_route)}</strong><small>Source-route headers</small></div>
      </div>
      {(!data.metadata_supported||data.legacy_frames>0)&&<div className="graph-limit-note">Older capture rows may lack decoded routing metadata or individual MAC PAN fields. Available observed MAC hops remain usable; missing measurements are not invented.</div>}
      <div className="history-chart-card"><div className="history-card-head"><h3>Radio peer activity</h3><span>Incoming + outgoing frames · up to 8 busiest peers{data.peers.filter(p=>p.incoming_frames+p.outgoing_frames>0).length>8?" · other peers omitted from this chart":""}</span></div>
        {data.observed_frames>0?<HistoryChart key={"activity"+chartRevision} option={activityChart} height={275}/>:<div className="empty">No addressed MAC hops in this window.</div>}
      </div>
      <div className="communication-controls history-peer-controls">
        <label className="communication-grow">Link to peer<select aria-label="History link peer" value={effectivePeer??""} onChange={e=>{setPeer(e.target.value===""?undefined:Number(e.target.value));setChartRevision(v=>v+1);}}>{effectivePeer===undefined&&<option value="">No peers in this window</option>}{effectivePeer!==undefined&&!peerChoices.some(p=>p.address===effectivePeer)&&<option value={effectivePeer}>{hex(effectivePeer)} (not observed)</option>}{peerChoices.map(p=><option key={p.address} value={p.address}>{p.name} · {hex(p.address)} · {fmt(p.incoming_frames+p.outgoing_frames)} frames</option>)}</select></label>
        <label>Quality direction<select aria-label="History quality direction" value={direction} onChange={e=>setDirection(e.target.value as typeof direction)}><option value="both">Both directions</option><option value="outgoing">Device → peer</option><option value="incoming">Peer → device</option></select></label>
      </div>
      {peerInfo?<><div className="history-peer-summary"><span><strong>{fmt(peerInfo.outgoing_frames)}</strong> sent</span><span><strong>{fmt(peerInfo.incoming_frames)}</strong> received</span><span><strong>{fmt(peerInfo.neighbor_lqi_reports)}</strong> neighbor LQI entries</span><span><strong>{fmt(peerInfo.cost_reports)}</strong> link-cost entries</span></div>
        {!qualityAvailable&&<div className="graph-limit-note">No quality measurement for this link in the selected window. Counts may still be available.</div>}
        <div className="history-quality-grid">
          <div className="history-chart-card"><div className="history-card-head"><h3>LQI over time</h3><span>Reported neighbor LQI · dashed: mean sniffer LQI</span></div><HistoryChart key={"lqi"+chartRevision} option={lqiChart} height={300}/></div>
          <div className="history-chart-card"><div className="history-card-head"><h3>Reported link cost over time</h3><span>1 = lowest cost · 7 = highest · gap = no usable report</span></div><HistoryChart key={"cost"+chartRevision} option={costChart} height={300}/></div>
        </div>
        <div className="history-latest">{[["Outgoing reported LQI","outgoing_neighbor_lqi"],["Incoming reported LQI","incoming_neighbor_lqi"],["Outgoing cost","outgoing_cost"],["Incoming cost","incoming_cost"]].map(([title,field])=>{const v=last(field as keyof Point);return <div key={field}><span>{title}</span><strong>{v.value==null?"—":String(v.value)}</strong><small>{v.timestamp==null?"No measurement":`Bucket ${date(v.timestamp)}`}</small></div>})}</div>
      </>:<div className="empty">No link-quality peer selected or observed.</div>}
      <div className="graph-list-head"><h3>Routing changes</h3><label className="history-event-select">Evidence<select aria-label="History routing evidence" value={eventFilter} onChange={e=>setEventFilter(e.target.value as Kind|"all")}><option value="all">All route changes</option>{kinds.map(k=><option key={k} value={k}>{titles[k]}</option>)}</select></label></div>
      <div className="history-change-summary">{kinds.map((k,i)=><div key={k}><i style={{background:colors[i]}}/><span>{titles[k]}</span><b>{fmt(data.route_changes[k])}</b><small>{fmt(data.flow_baselines[k])} observed flows</small></div>)}</div>
      <div className="history-chart-card"><div className="history-card-head"><h3>Change frequency</h3><span>New next hops, last hops and advertised paths per bucket</span></div><HistoryChart key={"changes"+chartRevision} option={changesChart} height={250}/></div>
      <div className="graph-list-head"><h3>Change event timeline</h3><span>{events.length} displayed · {fmt(data.event_count)} changes total · latest 400 overall</span></div>
      <div className="table-wrap graph-connections history-events"><SortableTable><thead><tr><th>Observed at</th><th>Evidence</th><th>Logical flow</th><th>Previous</th><th>New</th><th>Previous seen</th></tr></thead><tbody>
        {events.map((e,i)=><tr key={e.timestamp+":"+i}><td data-sort-value={e.timestamp}>{date(e.timestamp)}</td><td data-sort-value={titles[e.kind]}>{titles[e.kind]}</td><td data-sort-value={nodeLabel(e.source)+" → "+nodeLabel(e.destination)}>{nodeLabel(e.source)} → {nodeLabel(e.destination)}</td><td data-sort-value={path(e.previous)}>{path(e.previous)}</td><td data-sort-value={path(e.current)}><strong>{path(e.current)}</strong></td><td data-sort-value={e.previous_seen}>{date(e.previous_seen)}</td></tr>)}
        {!events.length&&<tr><td className="empty" colSpan={6}>No matching transitions observed. Initial observations establish a baseline, not a change.</td></tr>}
      </tbody></SortableTable></div>
      <details className="history-records"><summary>Route Record observations ({fmt(data.route_record_count)})</summary><div className="table-wrap graph-connections"><SortableTable><thead><tr><th>Observed</th><th>Intended destination</th><th>Recorded prefix</th><th>Coverage</th></tr></thead><tbody>{data.route_records.map((r,i)=><tr key={r.timestamp+":"+i}><td data-sort-value={r.timestamp}>{date(r.timestamp)}</td><td data-sort-value={nodeLabel(r.destination)}>{nodeLabel(r.destination)}</td><td data-sort-value={path(r.path)}>{path(r.path)}</td><td data-sort-value={r.reaches_destination}>{r.reaches_destination?"Includes final hop":"Partial prefix"}</td></tr>)}{!data.route_records.length&&<tr><td colSpan={4} className="empty">No decoded Route Records for this device.</td></tr>}</tbody></SortableTable></div></details>
      <div className="footnote">Reported LQI comes from the receiving device’s neighbor table; reported cost prefers the receiver’s incoming cost, falling back to the sender’s outgoing cost within the bucket. Sniffer LQI measures reception at the sniffer only. Each bucket uses the latest report per reporter and mean captured sniffer LQI, with no interpolation or carry-forward. A hop change compares consecutive observations of the same network-scoped logical source/destination and direction within this session and window; it is not proof of a routing-table update, parent change or failed link. Route Record prefixes are separate observations, not detected route changes. Captures are never merged across sessions; short addresses can be reassigned. No new Zigbee traffic is sent.</div>
    </>}
  </section>;
}
export default memo(DeviceHistory);
