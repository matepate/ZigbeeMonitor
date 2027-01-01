import {useViewActive} from "./DashboardTabs";
import {SESSION_RANGES,refreshInterval} from "./historyRanges";
import SortableTable from "./SortableTable";
import { memo, useEffect, useMemo, useState } from "react";
import ReactECharts from "echarts-for-react";

type Network = {id:string; name:string; epid:string; pan_id:number; packets:number};
type Node = {id:string; device_key:string|null; name:string; network_id:string; epid:string; pan_id:number; address:number; status:string; is_broadcast:boolean; incoming:number; outgoing:number};
type Message = {message_type:string; cluster_id:number|null; cluster_name:string|null; packet_count:number};
type Link = {id:string; source:string; target:string; network_id:string; packet_count:number; nwk_packets:number; wpan_packets:number; last_seen:number; top_message_type:string; messages:Message[]};
type Graph = {session_id:number|null; window_start:number; window_end:number; window_packets:number; attributed_packets:number; unattributed_packets:number; incorrect_fcs_packets:number; broadcast_packets:number; matching_packets:number; matching_links:number; shown_packets:number; shown_links:number; networks:Network[]; device_options:Node[]; message_types:{name:string; packet_count:number}[]; nodes:Node[]; links:Link[]};
type Labels = "messages" | "counts" | "none";

const palette = ["#54c6a5", "#77a9ea", "#d8ae68", "#b59ce6", "#ef9695", "#7cc4ce", "#c2cb79", "#c598bf"];
const fmt = (n:number) => n.toLocaleString();
const hex = (n:number) => `0x${n.toString(16).padStart(4,"0").toUpperCase()}`;
const shorten = (s:string, length=23) => s.length>length ? `${s.slice(0,length-1)}…` : s;
const commandName = (s:string) => s.replace(/^(MAC|NWK|APS|ZDP|ZCL):\s*/, "");
const networkLabel = (n:Network) => `${n.name}${n.name === `PAN ${hex(n.pan_id)}` ? "" : ` · PAN ${hex(n.pan_id)}`}`;
const clock = (s:number) => new Date(s*1000).toLocaleTimeString();
const nodeLabel = (n:Node) => `${n.name} · ${hex(n.address)} · PAN ${hex(n.pan_id)}`;
// Unique colors for the visible network set; the API keeps all network
// options available even when a particular network/device is selected.
const networkColors=(networks:Network[])=>new Map(networks.map((n,i)=>[n.id,palette[i]||`hsl(${(i*137.508)%360}, 64%, 65%)`]));

// A deterministic logical layout, not physical coordinates. Coordinators (or
// the focused endpoint) sit at the center of network-scoped rings. Counts do
// not influence node coordinates, which avoids re-running a force simulation
// on every five-second update.
function positions(nodes:Node[], focus:string) {
  const groups = new Map<string,Node[]>();
  for (const node of nodes) {
    const group=groups.get(node.network_id)||[]; group.push(node); groups.set(node.network_id,group);
  }
  const ordered=[...groups.entries()].sort(([a],[b])=>a.localeCompare(b));
  const cellSize=Math.max(440, ...ordered.map(([,ns])=>2*Math.max(155,ns.length*22)+190));
  const cols=ordered.length>1 ? Math.ceil(Math.sqrt(ordered.length)) : 1;
  const out = new Map<string,{x:number;y:number}>();
  ordered.forEach(([,ns],groupIndex)=>{
    const cx=(groupIndex%cols)*cellSize, cy=Math.floor(groupIndex/cols)*cellSize;
    const anchor=ns.find(n=>n.id===focus)||ns.find(n=>n.address===0&&!n.is_broadcast);
    if(anchor)out.set(anchor.id,{x:cx,y:cy});
    const ring=ns.filter(n=>n.id!==anchor?.id).sort((a,b)=>a.id.localeCompare(b.id));
    const radius=Math.max(140,ring.length*22);
    ring.forEach((n,i)=>{
      const angle=ring.length===1 ? 0 : (2*Math.PI*i/ring.length-Math.PI/2);
      out.set(n.id,{x:cx+Math.cos(angle)*radius,y:cy+Math.sin(angle)*radius});
    });
  });
  return out;
}

function CommunicationGraph({api,sessionId,onOpenDevice}:{api:string;sessionId?:number;onOpenDevice:(key:string)=>void}) {
  const active=useViewActive();
  const [rangeRevision,setRangeRevision]=useState(0);
  const [windowSeconds,setWindowSeconds]=useState(300);
  const [network,setNetwork]=useState("");
  const [focus,setFocus]=useState("");
  const [message,setMessage]=useState("");
  const [broadcasts,setBroadcasts]=useState(true);
  const [minPackets,setMinPackets]=useState(1);
  const [maxLinks,setMaxLinks]=useState(30);
  const [labels,setLabels]=useState<Labels>("messages");
  const [selectedId,setSelectedId]=useState("");
  const [latest,setLatest]=useState<{key:string;result:Graph}|null>(null);
  const [error,setError]=useState("");
  const [view,setView]=useState(0);
  const params=useMemo(()=>{
    const p=new URLSearchParams({window_seconds:String(windowSeconds),include_broadcasts:String(broadcasts),min_packets:String(minPackets),max_links:String(maxLinks)});
    if(network)p.set("network_id",network); if(focus)p.set("focus",focus); if(message)p.set("message_type",message);
    return p.toString();
  },[windowSeconds,broadcasts,minPackets,maxLinks,network,focus,message]);
  const key=`${sessionId??""}:${params}`;
  const current=latest?.key===key ? latest.result : null;
  // Keep the last filter options while the new query is loading, but never
  // draw old results under new filter labels.
  const options=latest?.result;
  useEffect(()=>{
    if(!active)return;
    let alive=true; let timer:number|undefined;
    const controller=new AbortController();
    setError("");
    const load=async()=>{
      try {
        const response=await fetch(`${api}/api/communication?${params}`,{signal:controller.signal});
        if(!response.ok)throw new Error(response.status===404 ? "Communication endpoint not found. Restart the updated API." : `API status ${response.status}`);
        const result:Graph=await response.json();
        if(alive){setLatest({key,result});setError("");}
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Unable to load communication graph");}
      finally{const interval=refreshInterval(windowSeconds,5000);if(alive&&interval!==null)timer=window.setTimeout(load,interval);}
    };
    void load(); return()=>{alive=false;controller.abort();window.clearTimeout(timer);};
  }, [active,api,key,params,rangeRevision]);

  const graphNodes=useMemo(()=>new Map((current?.nodes||[]).map(n=>[n.id,n])),[current]);
  const selected=current?.links.find(l=>l.id===selectedId)||current?.links[0];
  const selectedSource=selected?graphNodes.get(selected.source):undefined;
  const selectedTarget=selected?graphNodes.get(selected.target):undefined;
  const visibleNetworks=(current?.networks||[]).filter(n=>current?.nodes.some(node=>node.network_id===n.id));
  const colors=useMemo(()=>networkColors(current?.networks||[]),[current]);
  const chart=useMemo(()=>{
    const nodes=current?.nodes||[], links=current?.links||[];
    const loc=positions(nodes,focus);
    const maxCount=Math.max(1,...links.map(l=>l.packet_count));
    const maxNode=Math.max(1,...nodes.map(n=>n.incoming+n.outgoing));
    const linkIds=new Set(links.map(l=>l.id));
    const byId=new Map(nodes.map(n=>[n.id,n]));
    return {
      animation:false, backgroundColor:"transparent",
      tooltip:{trigger:"item",renderMode:"richText",confine:true,backgroundColor:"#17242e",borderColor:"#38505d",textStyle:{color:"#e8eef3",fontSize:12},
        formatter:(p:any)=>{
          if(p.dataType==="edge"){
            const l:Link=p.data.link;
            const detail=l.messages.slice(0,7).map(m=>`${m.message_type}${m.cluster_name?` · ${m.cluster_name}`:""}: ${fmt(m.packet_count)}`);
            return [byId.get(l.source)?.name||l.source,`→ ${byId.get(l.target)?.name||l.target}`,`${fmt(l.packet_count)} observed frames`,...detail,...(l.messages.length>7?[`+ ${l.messages.length-7} more; select link`]:[])].join("\n");
          }
          const n:Node=p.data.node;
          return [n.name,`PAN ${hex(n.pan_id)} · ${hex(n.address)}`,n.is_broadcast?"Broadcast destination group":n.status,`${fmt(n.outgoing)} outgoing · ${fmt(n.incoming)} incoming`,"Select to focus"].join("\n");
        }},
      series:[{
        id:"communication-graph",type:"graph",layout:"none",roam:true,left:60,right:60,top:58,bottom:65,
        scaleLimit:{min:0.6,max:5},edgeSymbol:["none","arrow"],edgeSymbolSize:[0,9],
        label:{show:true,position:"bottom",color:"#e8eef3",fontSize:11,distance:7,overflow:"truncate",width:135,
          formatter:(p:any)=>shorten(p.data.node.name,23)},
        edgeLabel:{show:labels!=="none",position:"middle",fontSize:10,color:"#dce8ee",opacity:1,backgroundColor:"#15232d",padding:[3,5],borderRadius:3,
          formatter:(p:any)=>labels==="messages" ? `${fmt(p.data.link.packet_count)} · ${shorten(commandName(p.data.link.top_message_type),24)}` : fmt(p.data.link.packet_count)},
        emphasis:{focus:"adjacency",lineStyle:{opacity:1,width:3},label:{show:true}},
        data:nodes.map(n=>({id:n.id,name:n.name,node:n,...loc.get(n.id),value:n.incoming+n.outgoing,
          symbol:n.is_broadcast?"diamond":n.address===0?"roundRect":"circle",
          symbolSize:Math.min(49,20+24*Math.sqrt((n.incoming+n.outgoing)/maxNode))+(n.address===0&&!n.is_broadcast?5:0),
          itemStyle:{color:(colors.get(n.network_id)||palette[0]),borderWidth:n.id===focus?3:n.status==="known"?1:2,
            borderColor:n.id===focus?"#f0f7fb":n.is_broadcast?"#f2c16d":n.status==="unknown_device"||n.status==="ambiguous_device"?"#d9b469":"#203745"}})),
        links:links.map(l=>({id:l.id,source:l.source,target:l.target,value:l.packet_count,link:l,
          lineStyle:{width:1.5+5*Math.sqrt(l.packet_count/maxCount),color:l.id===selected?.id?"#e8f4fc":(colors.get(l.network_id)||palette[0]),opacity:l.id===selected?.id?0.98:0.64,
            curveness:linkIds.has(`${l.target}>${l.source}`)?0.25:0.06,type:byId.get(l.target)?.is_broadcast?"dashed":"solid"}}))
      }]
    };
  },[current,focus,labels,selected?.id,colors]);
  const events=useMemo(()=>({click:(p:any)=>{
    if(p.dataType==="edge"){setSelectedId(p.data.link.id);}
    else if(p.dataType==="node"){setFocus(old=>old===p.data.node.id?"":p.data.node.id);setMessage("");setSelectedId("");setView(v=>v+1);}
  }}),[]);

  const changeNetwork=(value:string)=>{setNetwork(value);setFocus("");setMessage("");setSelectedId("");setView(v=>v+1);};
  const changeFocus=(value:string)=>{setFocus(value);setMessage("");setSelectedId("");setView(v=>v+1);};
  const reset=()=>{setWindowSeconds(300);setNetwork("");setFocus("");setMessage("");setMinPackets(1);setMaxLinks(30);setBroadcasts(true);setSelectedId("");setView(v=>v+1);};
  const deviceOptions=(options?.device_options||[]).filter(n=>!network||n.network_id===network);
  const missingNetwork=network&&!(options?.networks||[]).some(n=>n.id===network);
  const missingDevice=focus&&!deviceOptions.some(n=>n.id===focus);
  const missingMessage=message&&!(options?.message_types||[]).some(m=>m.name===message);

  return <section className="panel communication-panel" id="communication-graph">
    <div className="panel-head"><h2>Device communication graph</h2><p>Observed directional frame exchanges · updated every five seconds</p></div>
    <div className="communication-controls">
      <label>Time range<select aria-label="Graph time range" value={windowSeconds} onChange={e=>{setWindowSeconds(Number(e.target.value));setSelectedId("");}}>{SESSION_RANGES.map(([n,label])=><option key={n} value={n}>{label}</option>)}</select></label>
      <button className="graph-button" onClick={()=>setRangeRevision(v=>v+1)}>Refresh range</button>{refreshInterval(windowSeconds,5000)===null&&<span className="graph-limit-note">Long range: manual refresh</span>}
      <label>Network<select aria-label="Graph network" value={network} onChange={e=>changeNetwork(e.target.value)}><option value="">All resolved networks</option>{missingNetwork&&<option value={network}>{network} (not in window)</option>}{(options?.networks||[]).map(n=><option key={n.id} value={n.id}>{networkLabel(n)}</option>)}</select></label>
      <label className="communication-grow">Focus endpoint<select aria-label="Graph focus endpoint" value={focus} onChange={e=>changeFocus(e.target.value)}><option value="">All endpoints</option>{missingDevice&&<option value={focus}>{focus} (not in window)</option>}{deviceOptions.map(n=><option key={n.id} value={n.id}>{nodeLabel(n)}</option>)}</select></label>
      <label className="communication-grow">Message type<select aria-label="Graph message type" value={message} onChange={e=>{setMessage(e.target.value);setSelectedId("");}}><option value="">All message types</option>{missingMessage&&<option value={message}>{message} (not in window)</option>}{(options?.message_types||[]).map(m=><option key={m.name} value={m.name}>{m.name} ({fmt(m.packet_count)})</option>)}</select></label>
    </div>
    <div className="communication-controls communication-secondary">
      <label>Minimum frames<select aria-label="Minimum frames per link" value={minPackets} onChange={e=>{setMinPackets(Number(e.target.value));setSelectedId("");}}>{[1,5,10,25,100].map(n=><option key={n} value={n}>{n}</option>)}</select></label>
      <label>Maximum links<select aria-label="Maximum graph links" value={maxLinks} onChange={e=>{setMaxLinks(Number(e.target.value));setSelectedId("");}}>{[15,30,60,100].map(n=><option key={n} value={n}>{n}</option>)}</select></label>
      <label>Edge labels<select aria-label="Graph edge labels" value={labels} onChange={e=>setLabels(e.target.value as Labels)}><option value="messages">Count + top message</option><option value="counts">Counts only</option><option value="none">Hidden</option></select></label>
      <label className="communication-check"><input aria-label="Include broadcasts" type="checkbox" checked={broadcasts} onChange={e=>{setBroadcasts(e.target.checked);if(!e.target.checked&&focus.startsWith("broadcast:"))setFocus("");setSelectedId("");}}/> Include broadcasts</label>
      <button className="graph-button" onClick={reset}>Clear filters</button><button className="graph-button" onClick={()=>setView(v=>v+1)}>Reset view</button>
    </div>
    {error&&<div className="alert" role="status">{error}{current?" · Showing last successful update.":""}</div>}
    {!current?<div className="empty">{error?"No communication data available.":"Loading communication graph…"}</div>:<>
      <div className="communication-summary" aria-label="Graph summary">
        <div><span>Visible frames</span><strong>{fmt(current.shown_packets)} <small>/ {fmt(current.matching_packets)} matched</small></strong></div>
        <div><span>Directional links</span><strong>{fmt(current.shown_links)} <small>/ {fmt(current.matching_links)} matched</small></strong></div>
        <div><span>Visible endpoints</span><strong>{fmt(current.nodes.length)}</strong></div>
        <div><span>Unassigned frames</span><strong>{fmt(current.unattributed_packets)}</strong><small>{fmt(current.incorrect_fcs_packets)} explicit bad-FCS frames excluded separately</small></div>
      </div>
      {current.shown_links<current.matching_links&&<div className="graph-limit-note">Displaying the busiest links that meet the threshold. Adjust the filters or link limit to reveal less active connections.</div>}
      {!current.links.length?<div className="empty communication-empty">No directed connections match this view. Try a wider time range or clear filters.</div>:<>
        <div className="graph-network-legend">{visibleNetworks.map(n=><span key={n.id}><i style={{background:(colors.get(n.id)||palette[0])}}/>{networkLabel(n)}</span>)}<span><i className="legend-diamond"/> Broadcast group</span></div>
        <div className="communication-grid">
          <div className="graph-stage"><ReactECharts key={view} option={chart} style={{height:480,width:"100%"}} onEvents={events} lazyUpdate/><p className="graph-hint">Scroll to zoom · drag to pan · click a node to focus · click an arrow for details</p></div>
          <aside className="graph-link-detail" aria-label="Selected connection details">
            {selected&&selectedSource&&selectedTarget?<>
              <h3>Selected connection</h3>
              <div className="graph-route"><strong>{selectedSource.name}</strong><small className="mono">{hex(selectedSource.address)} · PAN {hex(selectedSource.pan_id)}</small><span className="graph-route-arrow">↓</span><strong>{selectedTarget.name}</strong><small className="mono">{hex(selectedTarget.address)} · PAN {hex(selectedTarget.pan_id)}</small></div>
              <div className="graph-count"><strong>{fmt(selected.packet_count)}</strong><span> observed frames</span></div>
              <div className="graph-peer-meta"><span>NWK <b>{fmt(selected.nwk_packets)}</b></span><span>MAC-only <b>{fmt(selected.wpan_packets)}</b></span><span>Last seen <b>{clock(selected.last_seen)}</b></span></div>
              <div className="graph-message-list"><h3>Message breakdown</h3>{selected.messages.map((m,i)=><div className="graph-msg" key={`${m.message_type}:${m.cluster_id}:${i}`}><div><span>{m.message_type}</span><b>{fmt(m.packet_count)}</b></div>{m.cluster_id!=null&&<small>{m.cluster_name||"Cluster"} · {hex(m.cluster_id)}</small>}<div className="graph-msg-track"><i style={{width:`${100*m.packet_count/selected.packet_count}%`,background:(colors.get(selected.network_id)||palette[0])}}/></div></div>)}</div>
              <div className="graph-device-actions">{selectedSource.device_key&&<button className="graph-button" onClick={()=>onOpenDevice(selectedSource.device_key!)}>Source details</button>}{selectedTarget.device_key&&<button className="graph-button" onClick={()=>onOpenDevice(selectedTarget.device_key!)}>Destination details</button>}</div>
            </>:<div className="empty">Select an arrow to inspect its messages.</div>}
          </aside>
        </div>
        <div className="graph-list-head"><h3>Observed connections</h3><span>{fmt(current.links.length)} directional links · select a row for message details</span></div>
        <div className="table-wrap graph-connections"><SortableTable><thead><tr><th>Source</th><th>Destination</th><th>Network</th><th>Dominant message</th><th>Frames</th><th>Last seen</th></tr></thead><tbody>
          {current.links.map(l=>{const s=graphNodes.get(l.source),t=graphNodes.get(l.target);return <tr key={l.id} className={selected?.id===l.id?"graph-selected":""}><td data-sort-value={s?.name||l.source}><button className="device-link graph-row-button" aria-label={`Inspect ${s?.name||l.source} to ${t?.name||l.target}`} onClick={()=>setSelectedId(l.id)}>{s?.name||l.source}</button><small className="subline mono">{s?hex(s.address):"—"}</small></td><td data-sort-value={t?.name||l.target}>{t?.name||l.target}<small className="subline mono">{t?hex(t.address):"—"}</small></td><td data-sort-value={s?.pan_id}>{s?hex(s.pan_id):"—"}</td><td data-sort-value={l.top_message_type}>{l.top_message_type}</td><td data-sort-value={l.packet_count}><strong>{fmt(l.packet_count)}</strong></td><td data-sort-value={l.last_seen}>{clock(l.last_seen)}</td></tr>;})}
        </tbody></SortableTable></div>
      </>}
      <div className="footnote">{fmt(current.attributed_packets)} of {fmt(current.window_packets)} captured frames had usable, distinct, same-layer endpoints, including {fmt(current.broadcast_packets)} broadcasts. Unassigned frames include address-less ACKs, mixed-layer addresses and foreign or ambiguous networks. Links represent logical NWK source → destination (or MAC source → destination for MAC-only frames), not physical routing hops, confirmed delivery, or unique application messages. Retries and forwarded observations may repeat.</div>
    </>}
  </section>;
}

export default memo(CommunicationGraph);
