import {useViewActive} from "./DashboardTabs";
import {SESSION_RANGES,refreshInterval} from "./historyRanges";
import SortableTable from "./SortableTable";
import { memo, useEffect, useMemo, useState } from "react";
import ReactECharts from "echarts-for-react";

type Network={id:string;name:string;epid:string;pan_id:number;observed_frames:number;reported_neighbors:number;matching_links:number;shown_links:number;shown_frames:number;visible_endpoints:number};
type DeviceType="coordinator"|"router"|"end_device"|"unknown";
type TypeEvidence={device_type:DeviceType;source:string};
type QualityMode="auto"|"cost"|"neighbor_lqi"|"sniffer_lqi"|"network";
type QualityBand="all"|"good"|"moderate"|"poor"|"unknown";
type Assessment={metric:Exclude<QualityMode,"auto"|"network">;value:number|null;band:Exclude<QualityBand,"all">;partial:boolean};
type Measurement={value:number;reporter:string;source:string;last_seen:number};
type DirectionalQuality={a_to_b:Measurement|null;b_to_a:Measurement|null;worst:number|null;directions:number};
type Node={id:string;device_key:string;name:string;network_id:string;address:number;pan_id:number;status:string;role:string;forwarded_frames:number;observed_frames:number;link_status_reporter:boolean;device_type:DeviceType;type_conflict:boolean;type_evidence:TypeEvidence[]};
type Report={reporter:string;neighbor:string;incoming_cost:number;outgoing_cost:number;last_seen:number;reports:number};
type LqiReport={reporter:string;neighbor:string;lqi:number;last_seen:number;reports:number};
type Link={id:string;source:string;target:string;network_id:string;evidence:"observed"|"reported"|"both";observed_frames:number;a_to_b:number;b_to_a:number;forwarded_frames:number;next_hop_frames:number;mac_data_requests:number;legacy_frames:number;mean_sniffer_lqi:number|null;lqi_samples:number;last_observed:number|null;last_reported:number|null;reports:Report[];lqi_reports:LqiReport[];link_quality:{cost:DirectionalQuality;neighbor_lqi:DirectionalQuality};quality_assessment:Assessment};
type Path={id:string;kind:"source_route"|"route_record";network_id:string;nodes:string[];destination:string;packet_count:number;last_seen:number;reaches_destination:boolean};
type Result={window_packets:number;incorrect_fcs_packets:number;metadata_packets:number;observed_frames:number;legacy_hop_frames:number;unassigned_frames:number;observed_links:number;reported_links:number;matching_links:number;shown_links:number;shown_frames:number;networks:Network[];device_options:Node[];nodes:Node[];links:Link[];paths:Path[];matching_paths:number;path_nodes:Node[]};

const colors=["#54c6a5","#77a9ea","#d8ae68","#b59ce6","#ef9695","#7cc4ce","#c2cb79"];
const fmt=(n:number)=>n.toLocaleString();
const hex=(n:number)=>"0x"+n.toString(16).padStart(4,"0").toUpperCase();
const clock=(s:number|null)=>s==null?"—":new Date(s*1000).toLocaleTimeString();
const typeName=(type:DeviceType|undefined)=>type==="coordinator"?"Coordinator":type==="router"?"Router":type==="end_device"?"End device":"Unknown type";
const sourceName=(source:string)=>({network_address:"NWK address 0x0000",device_map:"ioBroker device map",node_descriptor:"ZDP Node Descriptor",neighbor_table:"ZDP neighbor table",forwarding_observed:"Forwarding observed",link_status:"NWK Link Status",incoming_cost:"Receiver incoming cost",outgoing_cost:"Sender outgoing cost"}[source]||source);
const typeDetails=(n:Node)=>n.type_conflict?"Conflict: "+(n.type_evidence||[]).map(e=>typeName(e.device_type)+" via "+sourceName(e.source)).join(" · "):(n.type_evidence||[]).map(e=>sourceName(e.source)).join(" · ")||"No device-type evidence";
const typeSymbol=(n:Node)=>n.device_type==="coordinator"?"roundRect":n.device_type==="router"?"diamond":n.device_type==="end_device"?"circle":"emptyCircle";
const qualityColors={good:"#52c9a0",moderate:"#e1b45c",poor:"#ed8282",unknown:"#758b99"};
const number=(n:number|null|undefined)=>n==null?"—":String(n);
const qualityTitle=(mode:QualityMode)=>mode==="auto"?"Reported LQI / cost":mode==="cost"?"Reported link cost":mode==="neighbor_lqi"?"Reported neighbor LQI":mode==="sniffer_lqi"?"Sniffer LQI":"Network";
function qualityInfo(l:Link,mode:QualityMode){
  if(mode==="network")return {value:null,partial:false,text:"",color:qualityColors.unknown,metric:qualityTitle(mode)};
  const q=l.quality_assessment;
  if(!q)return {value:null,partial:false,text:"—",color:qualityColors.unknown,metric:qualityTitle(mode)};
  const unit=q.metric==="cost"?"C":q.metric==="neighbor_lqi"?"LQI":"Sniff";
  return {value:q.value,partial:q.partial,text:`${unit} ${number(q.value)}${q.partial?"*":""}`,color:qualityColors[q.band],metric:qualityTitle(q.metric)};
}

const evidenceName=(l:Link)=>l.evidence==="both"?"Observed + reported":l.evidence==="observed"?"Observed MAC hop":"Reported neighbor only";
const netName=(n:Network)=>n.name===`PAN ${hex(n.pan_id)}`?n.name:`${n.name} · PAN ${hex(n.pan_id)}`;
const short=(s:string)=>s.length>24?s.slice(0,23)+"…":s;
const nodeLabel=(name:string)=>{
  const separator=name.indexOf(" — ");
  if(separator===-1)return short(name);
  return short(name.slice(0,separator))+"\n"+short(name.slice(separator+3).replace(/ \[[^\]]+\]$/,""));
};
const cost=(n:number)=>n===0?"Unknown (0)":String(n);

/* Connected components receive separate cells. BFS rings provide a stable,
   coordinator-centered arrangement but do not claim a shortest/active route.
   Only actual or reported edges from the selected evidence enter this layout. */
function layout(nodes:Node[],links:Link[],focus:string) {
  const adjacency=new Map(nodes.map(n=>[n.id,[] as string[]]));
  links.forEach(l=>{adjacency.get(l.source)?.push(l.target);adjacency.get(l.target)?.push(l.source);});
  const byId=new Map(nodes.map(n=>[n.id,n]));
  const visited=new Set<string>(),components:{depth:Map<string,number>;radius:number}[]=[];
  const order=[...nodes].sort((a,b)=>a.network_id.localeCompare(b.network_id)||(a.id===focus?-1:b.id===focus?1:a.address===0?-1:b.address===0?1:a.id.localeCompare(b.id)));
  for(const n of order) {
    if(visited.has(n.id))continue;
    const queue=[n.id],depth=new Map([[n.id,0]]);visited.add(n.id);
    for(let i=0;i<queue.length;i++) {
      const current=queue[i];
      for(const neighbor of [...(adjacency.get(current)||[])].sort()) {
        if(visited.has(neighbor))continue;
        visited.add(neighbor);depth.set(neighbor,depth.get(current)!+1);queue.push(neighbor);
      }
    }
    const rings=new Map<number,number>();depth.forEach(d=>rings.set(d,(rings.get(d)||0)+1));
    let radius=0;
    for(const [d,count] of [...rings].sort(([a],[b])=>a-b))if(d>0)radius=Math.max(radius+145,count*31);
    radius=Math.max(radius,150);
    components.push({depth,radius});
  }
  const cell=Math.max(410,...components.map(c=>2*c.radius+180));
  const cols=Math.max(1,Math.ceil(Math.sqrt(components.length)));
  const positions=new Map<string,{x:number;y:number}>();
  components.forEach((c,i)=>{
    const x=(i%cols)*cell,y=Math.floor(i/cols)*cell;
    const levels=new Map<number,string[]>();
    c.depth.forEach((d,id)=>{const a=levels.get(d)||[];a.push(id);levels.set(d,a);});
    let lastRadius=0;
    for(const [d,ids] of [...levels].sort(([a],[b])=>a-b)){
      if(d===0){positions.set(ids[0],{x,y});continue;}
      const r=Math.max(lastRadius+145,ids.length*31);lastRadius=r;
      ids.sort((a,b)=>byId.get(a)!.address-byId.get(b)!.address);
      ids.forEach((id,j)=>{const angle=ids.length===1 ? 0.12+(d-1)*0.45 : 2*Math.PI*j/ids.length-Math.PI/2+d*0.85;
        positions.set(id,{x:x+r*Math.cos(angle),y:y+r*Math.sin(angle)});});
    }
  });
  return positions;
}

function RoutingTopology({api,sessionId,onOpenDevice,onOpenHistory}:{api:string;sessionId?:number;onOpenDevice:(key:string)=>void;onOpenHistory:(key:string,peer?:number)=>void}) {
  const active=useViewActive();
  const [rangeRevision,setRangeRevision]=useState(0);
  const [seconds,setSeconds]=useState(900),[network,setNetwork]=useState(""),[focus,setFocus]=useState("");
  const [evidence,setEvidence]=useState("all"),[limit,setLimit]=useState(100),[labels,setLabels]=useState(true);
  const [view,setView]=useState(0),[selected,setSelected]=useState("");
  const [localViews,setLocalViews]=useState<Record<string,number>>({});
  const [qualityMode,setQualityMode]=useState<QualityMode>("auto");
  const [qualityBand,setQualityBand]=useState<QualityBand>("all");
  const [deviceType,setDeviceType]=useState<DeviceType|"">("");
  const [deviceMatch,setDeviceMatch]=useState("any");
  const [viewMode,setViewMode]=useState<"separate"|"combined">("separate");
  const [latest,setLatest]=useState<{key:string;data:Result}|null>(null),[error,setError]=useState("");
  const query=useMemo(()=>{
    const p=new URLSearchParams({window_seconds:String(seconds),evidence,max_links:String(limit),
      per_network:String(viewMode==="separate"),quality_mode:qualityMode,quality_band:qualityBand,device_match:deviceMatch});
    if(deviceType)p.set("device_types",deviceType);
    if(network)p.set("network_id",network);if(focus)p.set("focus",focus);return p.toString();
  },[seconds,network,focus,evidence,limit,viewMode,qualityMode,qualityBand,deviceType,deviceMatch]);
  const key=`${sessionId??""}:${query}`;
  const data=latest?.key===key?latest.data:null;
  const options=latest?.data;
  useEffect(()=>{
    if(!active)return;
    let alive=true,timer:number|undefined;const abort=new AbortController();setError("");
    const load=async()=>{try{
      const response=await fetch(`${api}/api/topology?${query}`,{signal:abort.signal});
      if(!response.ok)throw new Error(response.status===404?"Topology endpoint not found. Restart the updated API.":`API status ${response.status}`);
      const result:Result=await response.json();if(!("filters" in result))throw new Error("Restart the updated API to enable coordinator and quality filters.");if(alive){setLatest({key,data:result});setError("");}
    }catch(e){if(alive)setError(e instanceof Error?e.message:"Unable to load topology");}
    finally{const interval=refreshInterval(seconds,10000);if(alive&&interval!==null)timer=window.setTimeout(load,interval);}};
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  }, [active,api,key,query,rangeRevision]);

  const nodes=useMemo(()=>new Map((data?.nodes||[]).map(n=>[n.id,n])),[data]);
  const allNodes=useMemo(()=>new Map([...(data?.device_options||[]),...(data?.path_nodes||[])].map(n=>[n.id,n])),[data]);
  const colorByNet=useMemo(()=>new Map((data?.networks||[]).map((n,i)=>[n.id,colors[i]||`hsl(${(i*137.5)%360},60%,65%)`])),[data]);
  const selectedLink=data?.links.find(l=>l.id===selected)||data?.links[0];
  const a=selectedLink?nodes.get(selectedLink.source):undefined,b=selectedLink?nodes.get(selectedLink.target):undefined;
  const name=(id:string)=>allNodes.get(id)?.name||id;
  const selectedQuality=selectedLink?qualityInfo(selectedLink,qualityMode):null;
  const chartGroups=useMemo(()=>{
    if(!data)return [];
    const makeChart=(ns:Node[],ls:Link[])=>{
    const pos=layout(ns,ls,focus);
    const max=Math.max(1,...ls.map(l=>l.observed_frames));
    return {animation:false,backgroundColor:"transparent",
      tooltip:{trigger:"item",renderMode:"richText",confine:true,backgroundColor:"#17242e",borderColor:"#38505d",textStyle:{color:"#e8eef3",fontSize:12},
        formatter:(p:any)=>{
          if(p.dataType==="edge"){
            const l:Link=p.data.link;return [nodes.get(l.source)?.name+" ↔ "+nodes.get(l.target)?.name,evidenceName(l),
              `${fmt(l.observed_frames)} observed frames`,
              `Cost A → B / B → A: ${number(l.link_quality?.cost.a_to_b?.value)} / ${number(l.link_quality?.cost.b_to_a?.value)}`,
              `Neighbor LQI A → B / B → A: ${number(l.link_quality?.neighbor_lqi.a_to_b?.value)} / ${number(l.link_quality?.neighbor_lqi.b_to_a?.value)}`,
              `Mean sniffer LQI: ${number(l.mean_sniffer_lqi)}`,
              `A → B: ${fmt(l.a_to_b)} · B → A: ${fmt(l.b_to_a)}`,"Click for directional counts and link costs"].join("\n");
          }
          const n:Node=p.data.node;return [n.name,`PAN ${hex(n.pan_id)} · ${hex(n.address)}`,typeName(n.device_type),typeDetails(n),
            `${fmt(n.forwarded_frames)} forwarded frames`,"Click to focus connections"].join("\n");
        }},
      series:[{type:"graph",id:"routing-topology",layout:"none",roam:true,scaleLimit:{min:.5,max:6},left:"center",top:"center",width:"70%",height:"76%",
        label:{show:true,position:"bottom",distance:6,fontSize:11,color:"#e8eef3",formatter:(p:any)=>nodeLabel(p.data.node.name),lineHeight:15,width:104,overflow:"truncate"},
        edgeLabel:{show:labels,position:"middle",fontSize:10,opacity:1,color:"#dce8ee",backgroundColor:"#15232d",padding:[3,5],borderRadius:3,
          formatter:(p:any)=>{
            const l:Link=p.data.link;
            const count=l.observed_frames?`${fmt(l.observed_frames)}f`:"Reported";
            return qualityMode==="network"?count:`${qualityInfo(l,qualityMode).text} · ${count}`;
          }},
        emphasis:{focus:"adjacency",lineStyle:{opacity:1}},
        data:ns.map(n=>({id:n.id,name:n.name,node:n,...pos.get(n.id),symbol:typeSymbol(n),
          symbolSize:n.device_type==="coordinator"?45:n.device_type==="router"?34:24,
          itemStyle:{color:colorByNet.get(n.network_id),borderColor:n.id===focus?"#ffffff":n.type_conflict?"#e1b45c":"#203745",borderWidth:n.id===focus||n.type_conflict?3:2}})),
        links:ls.map(l=>({id:l.id,source:l.source,target:l.target,link:l,lineStyle:{color:qualityMode==="network"?colorByNet.get(l.network_id):qualityInfo(l,qualityMode).color,
          type:l.evidence==="reported"?"dashed":"solid",width:(l.observed_frames?1.8+5*Math.sqrt(l.observed_frames/max):2)+(l.id===selectedLink?.id?1.4:0),
          opacity:l.id===selectedLink?.id?1:.75}}))}]};
    };
    if(viewMode==="combined")return [{id:"combined",title:network?(data.networks.find(n=>n.id===network)?netName(data.networks.find(n=>n.id===network)!):network):"All resolved networks",shown:data.shown_links,matched:data.matching_links,count:data.nodes.length,chart:makeChart(data.nodes,data.links)}];
    return data.networks.filter(n=>(!network||n.id===network)&&(!focus||focus.startsWith(n.id+":"))).map(n=>{
      const ns=data.nodes.filter(x=>x.network_id===n.id),ls=data.links.filter(l=>l.network_id===n.id);
      return {id:n.id,title:netName(n),shown:n.shown_links,matched:n.matching_links,count:ns.length,chart:makeChart(ns,ls)};
    });
  },[data,focus,labels,nodes,colorByNet,selectedLink?.id,qualityMode,network,viewMode]);
  const events=useMemo(()=>({click:(p:any)=>{if(p.dataType==="edge")setSelected(p.data.link.id);else if(p.dataType==="node"){setFocus(old=>old===p.data.node.id?"":p.data.node.id);setSelected("");setView(v=>v+1);}}}),[]);
  const reset=()=>{setSeconds(900);setNetwork("");setFocus("");setEvidence("all");setLimit(100);setQualityMode("auto");setQualityBand("all");setDeviceType("");setDeviceMatch("any");setViewMode("separate");setSelected("");setView(v=>v+1);};
  const deviceOptions=(options?.device_options||[]).filter(n=>!network||n.network_id===network);

  return <section className="panel communication-panel topology-panel" id="routing-topology">
    <div className="panel-head"><h2>Zigbee routing topology</h2><p>Observed radio hops, router neighbor reports and source-route evidence · latest capture; wide windows show historical evidence, not current routes</p></div>
    <div className="communication-controls">
      <label>Display<select aria-label="Topology display" value={viewMode} onChange={e=>{setViewMode(e.target.value as "separate"|"combined");setSelected("");setView(v=>v+1);}}><option value="separate">Separate coordinators</option><option value="combined">Combined topology</option></select></label>
      <label>Time range<select aria-label="Topology time range" value={seconds} onChange={e=>{setSeconds(Number(e.target.value));setSelected("");}}>{SESSION_RANGES.map(([n,label])=><option key={n} value={n}>{label}</option>)}</select></label>
      <button className="graph-button" onClick={()=>setRangeRevision(v=>v+1)}>Refresh range</button>{refreshInterval(seconds,10000)===null&&<span className="graph-limit-note">Long range: manual refresh</span>}
      <label className="communication-grow">Network<select aria-label="Topology network" value={network} onChange={e=>{setNetwork(e.target.value);setFocus("");setSelected("");setView(v=>v+1);}}><option value="">All resolved networks</option>{network&&!(options?.networks||[]).some(n=>n.id===network)&&<option value={network}>{network} (not in window)</option>}{(options?.networks||[]).map(n=><option key={n.id} value={n.id}>{netName(n)}</option>)}</select></label>
      <label className="communication-grow">Focus endpoint<select aria-label="Topology focus endpoint" value={focus} onChange={e=>{setFocus(e.target.value);setSelected("");setView(v=>v+1);}}><option value="">All endpoints</option>{focus&&!deviceOptions.some(n=>n.id===focus)&&<option value={focus}>{focus} (not in window)</option>}{deviceOptions.map(n=><option key={n.id} value={n.id}>{n.name} · {typeName(n.device_type)} · {hex(n.address)} · PAN {hex(n.pan_id)}</option>)}</select></label>
      <label>Link evidence<select aria-label="Topology evidence" value={evidence} onChange={e=>{setEvidence(e.target.value);setSelected("");setView(v=>v+1);}}><option value="all">Observed + reported</option><option value="observed">Observed MAC hops</option><option value="reported">Reported neighbors</option></select></label>
    </div>
    <div className="communication-controls communication-secondary">
      <label>{viewMode==="separate"?"Max links per network":"Maximum links"}<select aria-label="Topology maximum links" value={limit} onChange={e=>setLimit(Number(e.target.value))}>{[30,60,100,200].map(n=><option key={n} value={n}>{n}</option>)}</select></label>
      <label>Link colors<select aria-label="Topology link quality" value={qualityMode} onChange={e=>{const mode=e.target.value as QualityMode;setQualityMode(mode);if(mode==="network")setQualityBand("all");}}><option value="auto">Auto: reported LQI / cost</option><option value="cost">Reported link cost</option><option value="neighbor_lqi">Reported neighbor LQI</option><option value="sniffer_lqi">Sniffer LQI (capture only)</option><option value="network">Network colors</option></select></label>
      <label>Device type<select aria-label="Topology device type" value={deviceType} onChange={e=>{setDeviceType(e.target.value as DeviceType|"");setSelected("");}}><option value="">All device types</option><option value="coordinator">Coordinators</option><option value="router">Routers</option><option value="end_device">End devices</option><option value="unknown">Unknown / conflicting</option></select></label>
      <label>Type matching<select aria-label="Topology type matching" value={deviceMatch} disabled={!deviceType} onChange={e=>setDeviceMatch(e.target.value)}><option value="any">Include connected peers</option><option value="both">Both endpoints match</option></select></label>
      <label>Link quality filter<select aria-label="Topology quality filter" value={qualityBand} disabled={qualityMode==="network"} onChange={e=>{setQualityBand(e.target.value as QualityBand);setSelected("");}}><option value="all">All qualities</option><option value="good">Good</option><option value="moderate">Moderate</option><option value="poor">Poor</option><option value="unknown">Unknown / no measurement</option></select></label>
      <label className="communication-check"><input type="checkbox" checked={labels} onChange={e=>setLabels(e.target.checked)}/> Link labels</label>
      <button className="graph-button" onClick={reset}>Clear filters</button><button className="graph-button" onClick={()=>setView(v=>v+1)}>Reset view</button>
    </div>
    {error&&<div className="alert" role="status">{error}{data?" · Showing last successful update.":""}</div>}
    {!data?<div className="empty">{error?"No topology available.":"Loading routing topology…"}</div>:<>
      <div className="communication-summary topology-summary">
        <div><span>Visible links</span><strong>{fmt(data.shown_links)} <small>/ {fmt(data.matching_links)} matched</small></strong></div>
        <div><span>Observed MAC hops</span><strong>{fmt(data.observed_links)}</strong><small>{fmt(data.observed_frames)} frames in window</small></div>
        <div><span>Reported neighbor pairs</span><strong>{fmt(data.reported_links)}</strong><small>Link Status or neighbor table</small></div>
        <div><span>Visible radio frames</span><strong>{fmt(data.shown_frames)}</strong><small>{fmt(data.nodes.length)} graph endpoints</small></div>
      </div>
      {data.legacy_hop_frames>0&&<div className="graph-limit-note">{fmt(data.legacy_hop_frames)} observed hop frames from older captures lack separate MAC PAN fields. Restart the updated capture supervisor to record full routing evidence.</div>}
      {data.matching_links>data.shown_links&&<div className="graph-limit-note">Showing the busiest matching links {viewMode==="separate"?"per network":"across networks"}. Focus a device or network to reveal other links.</div>}
      <div className="graph-network-legend topology-legend">
        {data.networks.filter(n=>data.nodes.some(x=>x.network_id===n.id)).map(n=><span key={n.id}><i style={{background:colorByNet.get(n.id)}}/>{netName(n)}</span>)}
        <span><i className="topology-line"/> Observed hop</span><span><i className="topology-line reported"/> Reported only</span><span><i className="topology-shape coordinator"/> Coordinator ({data.nodes.filter(n=>n.device_type==="coordinator").length})</span><span><i className="topology-shape relay"/> Router ({data.nodes.filter(n=>n.device_type==="router").length})</span><span><i className="topology-shape end-device"/> End device ({data.nodes.filter(n=>n.device_type==="end_device").length})</span><span><i className="topology-shape unknown"/> Unknown ({data.nodes.filter(n=>!n.device_type||n.device_type==="unknown").length})</span>
      </div>
      {qualityMode!=="network"&&<div className="topology-quality-legend"><strong>{qualityTitle(qualityMode)}</strong>{(qualityMode==="auto"?[["good","LQI 170–255 / cost 1–2"],["moderate","LQI 85–169 / cost 3–4"],["poor","LQI 0–84 / cost 5–7"]]:qualityMode==="cost"?[["good","1–2"],["moderate","3–4"],["poor","5–7"]]:[["good","170–255"],["moderate","85–169"],["poor","0–84"]]).map(([band,label])=><span key={band}><i style={{background:qualityColors[band as keyof typeof qualityColors]}}/>{label}</span>)}<span><i style={{background:qualityColors.unknown}}/> Unknown</span><small>{qualityMode==="sniffer_lqi"?"Mean at the sniffer only · not inter-device quality":"Worst available direction · * one direction only"}</small></div>}
      {data.nodes.some(n=>n.type_conflict)&&<div className="graph-limit-note">Amber node outlines indicate conflicting type evidence; inspect the node or link for sources.</div>}

      {deviceType&&deviceMatch==="any"&&<p className="graph-hint topology-filter-note">Showing links touching the selected device type; connected peers of other types remain visible.</p>}
      {chartGroups.length>0&&<div className={data.links.length?"topology-layout":"topology-layout no-detail"}>
        <div className={"topology-network-grid"+(viewMode==="combined"?" combined":"")}>
          {chartGroups.map(group=><article className="graph-stage topology-network-card" key={group.id}>
            <div className="topology-network-head"><div><h3>{group.title}</h3><small>{fmt(group.shown)} / {fmt(group.matched)} matched links · {fmt(group.count)} endpoints</small></div>{group.shown>0&&<button className="graph-button" onClick={()=>setLocalViews(old=>({...old,[group.id]:(old[group.id]||0)+1}))} title="Reset graph zoom and positions">Reset zoom</button>}</div>
            {group.shown>0?<ReactECharts key={view+":"+(localViews[group.id]||0)} option={group.chart} style={{height:viewMode==="combined"?690:440,width:"100%"}} onEvents={events} lazyUpdate/>:<div className="empty topology-empty-card">No links match in this network.</div>}
            {group.shown>0&&<p className="graph-hint">Zoom · pan · click a node to focus or a link for evidence</p>}
          </article>)}
        </div>
        {data.links.length>0&&<aside className="graph-link-detail" aria-label="Selected topology link">{selectedLink&&a&&b&&<>
          <h3>Selected radio / neighbor link</h3><small className="topology-type-evidence">{data.networks.find(n=>n.id===selectedLink.network_id)?.name} · PAN {hex(a.pan_id)}</small><div className="graph-route"><strong>{a.name}</strong><small className="mono">{hex(a.address)} · {typeName(a.device_type)}</small><small className="topology-type-evidence">{typeDetails(a)}</small><span className="graph-route-arrow">↕</span><strong>{b.name}</strong><small className="mono">{hex(b.address)} · {typeName(b.device_type)}</small><small className="topology-type-evidence">{typeDetails(b)}</small></div>
          <div className="topology-evidence">{evidenceName(selectedLink)}</div><div className="graph-count"><strong>{fmt(selectedLink.observed_frames)}</strong><span> observed frames</span></div>
          <div className="topology-directions"><div><span>A → B</span><b>{fmt(selectedLink.a_to_b)}</b></div><div><span>B → A</span><b>{fmt(selectedLink.b_to_a)}</b></div></div>
          <h3>Directional link quality</h3>
          <div className="topology-quality-box">
            {selectedQuality&&qualityMode!=="network"&&<div className="topology-quality-current"><i style={{background:selectedQuality.color}}/><strong>{selectedQuality.metric}</strong><b>{number(selectedQuality.value)}{selectedQuality.partial?"*":""}</b></div>}
            <SortableTable><thead><tr><th>Metric</th><th>A → B</th><th>B → A</th></tr></thead><tbody>
              <tr><td data-sort-value={"Reported cost"}>Reported cost</td><td data-sort-value={selectedLink.link_quality?.cost.a_to_b?.value}>{number(selectedLink.link_quality?.cost.a_to_b?.value)}{selectedLink.link_quality?.cost.a_to_b&&<small>{sourceName(selectedLink.link_quality.cost.a_to_b.source)}</small>}</td><td data-sort-value={selectedLink.link_quality?.cost.b_to_a?.value}>{number(selectedLink.link_quality?.cost.b_to_a?.value)}{selectedLink.link_quality?.cost.b_to_a&&<small>{sourceName(selectedLink.link_quality.cost.b_to_a.source)}</small>}</td></tr>
              <tr><td data-sort-value={"Neighbor LQI"}>Neighbor LQI</td><td data-sort-value={selectedLink.link_quality?.neighbor_lqi.a_to_b?.value}>{number(selectedLink.link_quality?.neighbor_lqi.a_to_b?.value)}</td><td data-sort-value={selectedLink.link_quality?.neighbor_lqi.b_to_a?.value}>{number(selectedLink.link_quality?.neighbor_lqi.b_to_a?.value)}</td></tr>
            </tbody></SortableTable>
            <small>Incoming cost at receiver preferred; outgoing cost at sender is the fallback. LQI = receiver's neighbor table.</small>
          </div>
          <div className="topology-meta"><span>Forwarded frames <b>{fmt(selectedLink.forwarded_frames)}</b></span><span>Next-hop vs NWK destination <b>{fmt(selectedLink.next_hop_frames)}</b></span><span>MAC data requests <b>{fmt(selectedLink.mac_data_requests)}</b></span><span>Mean sniffer LQI <b>{selectedLink.mean_sniffer_lqi??"—"} ({fmt(selectedLink.lqi_samples)} samples)</b></span><span>Last observed <b>{clock(selectedLink.last_observed)}</b></span></div>
          <h3>Latest neighbor reports</h3>
          <div className="topology-reports">{selectedLink.reports.length?selectedLink.reports.map(r=><div key={r.reporter} className="topology-report"><strong>{name(r.reporter)}</strong><small>reports {name(r.neighbor)} · {fmt(r.reports)} reports</small><span>Incoming cost <b>{cost(r.incoming_cost)}</b></span><span>Outgoing cost <b>{cost(r.outgoing_cost)}</b></span><small>{clock(r.last_seen)}</small></div>):<div className="footnote">No Link Status report for this pair in the selected window.</div>}{(selectedLink.lqi_reports||[]).map(r=><div key={r.reporter+":lqi"} className="topology-report"><strong>{name(r.reporter)}</strong><small>receives {name(r.neighbor)} · {fmt(r.reports)} neighbor-table reports</small><span>Reported LQI <b>{r.lqi}</b></span><small>{clock(r.last_seen)}</small></div>)}</div>
          <div className="graph-device-actions"><button className="graph-button" onClick={()=>onOpenDevice(a.device_key)}>Device A details</button><button className="graph-button" onClick={()=>onOpenDevice(b.device_key)}>Device B details</button></div><div className="graph-device-actions"><button className="graph-button" onClick={()=>onOpenHistory(a.device_key,b.address)}>Device A link history</button><button className="graph-button" onClick={()=>onOpenHistory(b.device_key,a.address)}>Device B link history</button></div>
        </>}</aside>}
      </div>}
      {data.links.length>0?<><div className="graph-list-head"><h3>Radio and neighbor links</h3><span>{fmt(data.links.length)} pairs · select a row for details</span></div><div className="table-wrap graph-connections"><SortableTable><thead><tr><th>Endpoint A</th><th>Endpoint B</th><th>Evidence</th><th>A → B</th><th>B → A</th><th>Cost A→B / B→A</th><th>Neighbor LQI A→B / B→A</th><th>Sniffer LQI</th><th>Forwarded</th><th>Last observed</th></tr></thead><tbody>
        {data.links.map(l=><tr key={l.id} className={selectedLink?.id===l.id?"graph-selected":""}><td data-sort-value={name(l.source)}><button className="device-link" aria-label={`Inspect topology ${name(l.source)} and ${name(l.target)}`} onClick={()=>setSelected(l.id)}>{name(l.source)}</button><small className="subline mono">{hex(nodes.get(l.source)!.address)} · {typeName(nodes.get(l.source)!.device_type)}</small></td><td data-sort-value={name(l.target)}>{name(l.target)}<small className="subline mono">{hex(nodes.get(l.target)!.address)} · {typeName(nodes.get(l.target)!.device_type)} · PAN {hex(nodes.get(l.target)!.pan_id)}</small></td><td data-sort-value={evidenceName(l)}>{evidenceName(l)}</td><td data-sort-value={l.a_to_b}>{fmt(l.a_to_b)}</td><td data-sort-value={l.b_to_a}>{fmt(l.b_to_a)}</td><td data-sort-value={l.link_quality?.cost.a_to_b?.value} data-sort-secondary={l.link_quality?.cost.b_to_a?.value}>{number(l.link_quality?.cost.a_to_b?.value)} / {number(l.link_quality?.cost.b_to_a?.value)}</td><td data-sort-value={l.link_quality?.neighbor_lqi.a_to_b?.value} data-sort-secondary={l.link_quality?.neighbor_lqi.b_to_a?.value}>{number(l.link_quality?.neighbor_lqi.a_to_b?.value)} / {number(l.link_quality?.neighbor_lqi.b_to_a?.value)}</td><td data-sort-value={l.mean_sniffer_lqi}>{number(l.mean_sniffer_lqi)}</td><td data-sort-value={l.forwarded_frames}>{fmt(l.forwarded_frames)}</td><td data-sort-value={l.last_observed}>{clock(l.last_observed)}</td></tr>)}
      </tbody></SortableTable></div></>:chartGroups.length===0?<div className="empty communication-empty">No radio or reported neighbor links match this view. Try a longer capture window or clear the filters.</div>:null}
      <div className="graph-list-head"><h3>Source routes and Route Records</h3><span>{data.paths.length} / {data.matching_paths} distinct records · newest first · not filtered by link quality</span></div>
      {data.paths.length?<div className="table-wrap graph-connections"><SortableTable><thead><tr><th>Evidence</th><th>Network</th><th>Advertised route / recorded prefix</th><th>Intended destination</th><th>Frames</th><th>Last seen</th></tr></thead><tbody>
        {data.paths.map(p=><tr key={p.id}><td data-sort-value={p.kind==="source_route"?"Source route header":p.reaches_destination?"Route Record incl. final hop":"Route Record prefix"}>{p.kind==="source_route"?"Source route header":p.reaches_destination?"Route Record incl. final hop":"Route Record prefix"}</td><td data-sort-value={allNodes.get(p.nodes[0])!.pan_id}>{hex(allNodes.get(p.nodes[0])!.pan_id)}</td><td data-sort-value={p.nodes.map(id=>name(id)).join(" → ")}><div className="topology-path">{p.nodes.map((id,i)=><span key={id}>{i>0&&<i>→</i>}{name(id)}</span>)}</div></td><td data-sort-value={name(p.destination)}>{name(p.destination)}</td><td data-sort-value={p.packet_count}>{fmt(p.packet_count)}</td><td data-sort-value={p.last_seen}>{clock(p.last_seen)}</td></tr>)}
      </tbody></SortableTable></div>:<div className="empty topology-no-paths">No decoded source-route headers or Route Records in this view. These may appear later as routes are used or discovered.</div>}
      <div className="footnote">Solid links are addressed MAC transmissions, not confirmed receptions. Dashed links are neighbor reports only; 0 link cost means unknown. Device types come from the captured map, decoded descriptors/neighbor tables or forwarding evidence; an unknown type is never assumed to be an end device. Link-color bands are visualization thresholds, not standardized reliability grades. Source routes are advertised paths and Route Records may be partial; neither creates a solid graph link. Layout is not physical distance or a routing table. {fmt(data.observed_frames)} of {fmt(data.window_packets)} frames had usable unicast MAC pairs; {fmt(data.unassigned_frames)} did not, and {fmt(data.incorrect_fcs_packets)} explicit bad-FCS frames were excluded. Sniffer LQI is measured at the sniffer, not at the destination; reported neighbor LQI comes from the receiving device’s table. A single passive sniffer cannot see every hop or prove the complete current mesh.</div>
    </>}
  </section>;
}
export default memo(RoutingTopology);
