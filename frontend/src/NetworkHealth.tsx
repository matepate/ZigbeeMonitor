import {useViewActive} from "./DashboardTabs";
import {SESSION_RANGES,refreshInterval} from "./historyRanges";
import SortableTable from "./SortableTable";
import { memo, useEffect, useMemo, useState } from "react";
import HealthTrend, { type Timeline } from "./HealthTrend";

type Session={id:number;started_at:number;ended_at:number|null;channel:number;retained_from?:number|null};
type Flag="poor_link"|"frequent_routes"|"retransmissions";
type QualityMode="auto"|"cost"|"neighbor_lqi";
type Quality={metric:"cost"|"neighbor_lqi";value:number;band:"good"|"moderate"|"poor";partial:boolean;peer_name:string;peer_address:number;peer_key:string;last_reported:number|null};
type Device={device_key:string;network_id:string;address:number;name:string;device_type:string;type_conflict:boolean;configured:boolean;
  observed_unicast_tx:number;observed_unicast_rx:number;quality_links:number;poor_links:number;unknown_links:number;worst_link:Quality|null;
  worst_neighbor_lqi:number|null;worst_cost:number|null;sniffer_tx_samples:number;mean_sniffer_tx_lqi:number|null;last_seen:number|null;
  route_changes:Record<string,number>;hop_changes:number;advertised_changes:number;route_flows:number;route_comparisons:number;
  mac_header_frames:number;retry_eligible:number;suspected_retries:number;retry_pct:number|null;retry_top_peer:{address:number;name:string;count:number}|null;
  flags:Flag[];coverage:{quality:boolean;routing:boolean;retries:boolean};status:"attention"|"no_flags"|"limited"};
type Summary={devices:number;flagged_devices:number;poor_devices:number;route_devices:number;retry_devices:number;limited_devices:number;
  quality_covered_devices:number;routing_covered_devices:number;retry_covered_devices:number;observed_unicast_tx:number;
  mac_header_frames:number;retry_eligible:number;suspected_retries:number;retry_pct:number|null};
type Network=Summary&{id:string;name:string;pan_id:number;epid:string};
type Result={session_id:number|null;session:Session|null;window_start:number;window_end:number;window_seconds:number;quality_mode:QualityMode;
  thresholds:{changes:number;retry_pct:number;min_retry_frames:number;retry_window_seconds:number};summary:Summary;
  networks:Network[];devices:Device[];timeline?:Timeline;retry_schema_available:boolean;window_packets:number;incorrect_fcs_packets:number};
type Filter="all"|"flagged"|"limited"|Flag;
type Sort="attention"|"quality"|"routes"|"retry_rate"|"retry_count"|"name";

const fmt=(n:number)=>n.toLocaleString();
const hex=(n:number)=>"0x"+n.toString(16).padStart(4,"0").toUpperCase();
const date=(t:number)=>new Date(t*1000).toLocaleString();
const typeName=(s:string)=>s==="end_device"?"End device":s==="coordinator"?"Coordinator":s==="router"?"Router":"Unknown type";
const flagTitle:Record<Flag,string>={poor_link:"Poor link",frequent_routes:"Route changes",retransmissions:"MAC repeats"};
const qName=(q:Quality)=>q.metric==="cost"?"Cost":"LQI";
const sessionName=(s:Session)=>`#${s.id} · ${date(s.started_at)} · ch ${s.channel}${s.ended_at==null?" · live":""}${s.retained_from!=null?" · pruned":""}`;
const compare=(s:Sort,a:Device,b:Device)=>{
  const changes=(d:Device)=>Math.max(d.hop_changes,d.advertised_changes);
  if(s==="quality")return b.poor_links-a.poor_links||b.quality_links-a.quality_links;
  if(s==="routes")return changes(b)-changes(a);
  if(s==="retry_rate")return Number(b.coverage.retries)-Number(a.coverage.retries)||(b.retry_pct??-1)-(a.retry_pct??-1)||b.suspected_retries-a.suspected_retries;
  if(s==="retry_count")return b.suspected_retries-a.suspected_retries||b.retry_eligible-a.retry_eligible;
  if(s==="name")return a.name.localeCompare(b.name);
  return b.flags.length-a.flags.length||b.poor_links-a.poor_links||changes(b)-changes(a)||b.suspected_retries-a.suspected_retries;
};

function NetworkHealth({api,liveSessionId,onOpenHistory}:{api:string;liveSessionId?:number;onOpenHistory:(key:string,peer?:number,windowSeconds?:number,sessionId?:number)=>void}){
  const active=useViewActive();
  const [session,setSession]=useState(0),[sessions,setSessions]=useState<Session[]>([]);
  const [rangeRevision,setRangeRevision]=useState(0);
  const [seconds,setSeconds]=useState(900),[network,setNetwork]=useState("");
  const [quality,setQuality]=useState<QualityMode>("auto"),[changes,setChanges]=useState(3),[retryRate,setRetryRate]=useState(10),[minFrames,setMinFrames]=useState(20);
  const [filter,setFilter]=useState<Filter>("all"),[sort,setSort]=useState<Sort>("attention"),[search,setSearch]=useState("");
  const [latest,setLatest]=useState<{key:string;data:Result}|null>(null),[error,setError]=useState(""),[catalogError,setCatalogError]=useState("");
  const [primary,setPrimary]=useState(""),[secondary,setSecondary]=useState(""),[bin,setBin]=useState(0);
  const sid=session||liveSessionId;
  const chooseNetwork=(key:string)=>{setNetwork(key);setPrimary("");setSecondary("");};
  const choosePrimary=(key:string)=>{setPrimary(key);if(!key||key===secondary)setSecondary("");};
  useEffect(()=>{setPrimary("");setSecondary("");},[sid]);
  useEffect(()=>{
    if(!active)return;
    let alive=true,timer:number|undefined;const abort=new AbortController();
    async function load(){
      try{
        const r=await fetch(api+"/api/history/sessions",{signal:abort.signal});
        if(!r.ok)throw new Error("Cannot list stored capture sessions.");
        const data:Session[]=await r.json();if(alive){setSessions(data);setCatalogError("");}
      }catch(e){if(alive)setCatalogError(e instanceof Error?e.message:"Cannot list sessions.");}
      finally{if(alive)timer=window.setTimeout(load,30000);}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  },[active,api,liveSessionId]);
  const query=useMemo(()=>{
    const p=new URLSearchParams({window_seconds:String(seconds),quality_mode:quality,change_threshold:String(changes),retry_threshold_pct:String(retryRate),min_retry_frames:String(minFrames),include_timeline:"true",timeline_bin_seconds:String(bin)});
    if(primary)p.set("timeline_devices",[primary,secondary].filter(Boolean).join(","));
    if(sid)p.set("session_id",String(sid));return p.toString();
  },[seconds,quality,changes,retryRate,minFrames,sid,primary,secondary,bin]);
  const data=latest?.key===query?latest.data:null;
  const options=latest?.data.networks||[];
  useEffect(()=>{
    if(!active)return;
    let alive=true,timer:number|undefined;const abort=new AbortController();setError("");
    async function load(){
      try{
        const r=await fetch(api+"/api/network-health?"+query,{signal:abort.signal});
        if(!r.ok)throw new Error(r.status===404?"Network health endpoint or session unavailable. Restart the updated API if needed.":`Health API status ${r.status}`);
        const result:Result=await r.json();
        if(alive){setLatest({key:query,data:result});setError("");}
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Unable to load health overview.");}
      finally{const interval=refreshInterval(seconds,15000);if(alive&&interval!==null&&(!session||session===liveSessionId))timer=window.setTimeout(load,interval);}
    }
    void load();return()=>{alive=false;abort.abort();window.clearTimeout(timer);};
  },[active,api,query,session,liveSessionId,rangeRevision]);
  const stats=network?data?.networks.find(n=>n.id===network):data?.summary;
  const labels=useMemo(()=>new Map((data?.networks||[]).map(n=>[n.id,n.name])),[data]);
  const rows=useMemo(()=>{
    const term=search.trim().toLowerCase();
    return (data?.devices||[]).filter(d=>(!network||d.network_id===network)&&
      (filter==="all"||(filter==="flagged"?d.flags.length>0:filter==="limited"?!Object.values(d.coverage).every(Boolean):d.flags.includes(filter)))&&
      (!term||`${d.name} ${d.device_key} ${labels.get(d.network_id)||""} ${typeName(d.device_type)}`.toLowerCase().includes(term)))
      .sort((a,b)=>compare(sort,a,b)||a.name.localeCompare(b.name)||a.device_key.localeCompare(b.device_key));
  },[data,network,filter,sort,search,labels]);
  const open=(d:Device,peer?:number)=>onOpenHistory(d.device_key,peer,seconds,session||undefined);
  const reset=()=>{setSession(0);setSeconds(900);chooseNetwork("");setBin(0);setQuality("auto");setChanges(3);setRetryRate(10);setMinFrames(20);setFilter("all");setSort("attention");setSearch("");};
  return <section className="panel communication-panel network-health" id="network-health">
    <div className="panel-head"><h2>Network health overview</h2><p>Devices needing attention across coordinators · based on passive capture evidence</p></div>
    <div className="communication-controls">
      <label className="communication-grow">Capture session<select aria-label="Health capture session" value={session} onChange={e=>{setSession(Number(e.target.value));chooseNetwork("");}}><option value={0}>Latest capture</option>{sessions.map(s=><option value={s.id} key={s.id}>{sessionName(s)}</option>)}</select></label>
      <label className="communication-grow">Network<select aria-label="Health network" value={network} onChange={e=>chooseNetwork(e.target.value)}><option value="">All coordinators</option>{network&&!options.some(n=>n.id===network)&&<option value={network}>{network}</option>}{options.map(n=><option value={n.id} key={n.id}>{n.name} · PAN {hex(n.pan_id)}</option>)}</select></label>
      <label>Time range<select aria-label="Health time range" value={seconds} onChange={e=>setSeconds(Number(e.target.value))}>{SESSION_RANGES.map(([n,label])=><option key={n} value={n}>{label}</option>)}</select></label>
      <button className="graph-button" onClick={()=>setRangeRevision(v=>v+1)}>Refresh range</button>{refreshInterval(seconds,15000)===null&&<span className="graph-limit-note">Long range: manual refresh</span>}
      <label>Quality evidence<select aria-label="Health quality metric" value={quality} onChange={e=>setQuality(e.target.value as QualityMode)}><option value="auto">Auto: reported LQI / cost</option><option value="neighbor_lqi">Reported neighbor LQI</option><option value="cost">Reported link cost</option></select></label>
    </div>
    <details className="health-thresholds">
      <summary>Alert thresholds: ≥{changes} changes · ≥{retryRate}% suspected repeats · at least {minFrames} eligible frames</summary>
      <div className="communication-controls">
        <label>Route changes in window<select aria-label="Health change threshold" value={changes} onChange={e=>setChanges(Number(e.target.value))}>{[1,2,3,5,10,20].map(v=><option value={v} key={v}>{v} changes</option>)}</select></label>
        <label>Repeat rate<select aria-label="Health retry threshold" value={retryRate} onChange={e=>setRetryRate(Number(e.target.value))}>{[5,10,15,20,30,50].map(v=><option value={v} key={v}>{v}%</option>)}</select></label>
        <label>Minimum eligible frames<select aria-label="Health minimum retry samples" value={minFrames} onChange={e=>setMinFrames(Number(e.target.value))}>{[5,10,20,50,100].map(v=><option value={v} key={v}>{v} frames</option>)}</select></label>
        <button className="graph-button" onClick={reset}>Restore defaults</button>
      </div>
      <p className="footnote">Poor links use reported LQI 0–84 or cost 5–7. Route alerts compare hop-change and advertised-route-change counts independently, not their sum. Repeat alerts require the selected sample minimum.</p>
    </details>
    {(error||catalogError)&&<div className="alert" role="status">{error||catalogError}{data?" · Showing last successful update.":""}</div>}
    {!data?<div className="empty">{error?"Health overview unavailable.":"Loading network health…"}</div>:<>
      {data.session?.retained_from!=null&&<div className="graph-limit-note">Earlier packet evidence was pruned; this window begins no earlier than {date(data.session.retained_from)}.</div>}<div className="health-window">{date(data.window_start)} – {date(data.window_end)} · {fmt(data.window_packets)} captured frames across networks · {session?"Selected session":"Latest session"}</div>
      {stats?<div className="communication-summary health-summary">
        <button aria-pressed={filter==="flagged"} className={filter==="flagged"?"active":""} onClick={()=>setFilter(f=>f==="flagged"?"all":"flagged")}><span>Devices needing attention</span><strong className={stats.flagged_devices?"health-warn":""}>{fmt(stats.flagged_devices)} <small>/ {fmt(stats.devices)}</small></strong><small>{fmt(stats.limited_devices)} with partial evidence</small></button>
        <button aria-pressed={filter==="poor_link"} className={filter==="poor_link"?"active":""} onClick={()=>setFilter(f=>f==="poor_link"?"all":"poor_link")}><span>Devices with poor links</span><strong className={stats.poor_devices?"health-poor":""}>{fmt(stats.poor_devices)}</strong><small>{fmt(stats.quality_covered_devices)} devices measured</small></button>
        <button aria-pressed={filter==="frequent_routes"} className={filter==="frequent_routes"?"active":""} onClick={()=>setFilter(f=>f==="frequent_routes"?"all":"frequent_routes")}><span>Devices with frequent route changes</span><strong className={stats.route_devices?"health-warn":""}>{fmt(stats.route_devices)}</strong><small>{fmt(stats.routing_covered_devices)} devices with flow comparisons</small></button>
        <button aria-pressed={filter==="retransmissions"} className={filter==="retransmissions"?"active":""} onClick={()=>setFilter(f=>f==="retransmissions"?"all":"retransmissions")}><span>Devices with elevated repeat rate</span><strong className={stats.retry_devices?"health-warn":""}>{stats.retry_covered_devices?fmt(stats.retry_devices):"N/A"}</strong><small>{stats.retry_eligible?`${fmt(stats.suspected_retries)} / ${fmt(stats.retry_eligible)} eligible frames`:"No eligible frames"}</small></button>
      </div>:<div className="empty">The selected network has no evidence in this session.</div>}
      {(!data.retry_schema_available||!data.summary.mac_header_frames)&&<div className="graph-limit-note">MAC retry identifiers are not recorded in this window. Restart the upgraded capture supervisor to collect them. Older sessions retain quality and routing history; retry statistics remain unavailable.</div>}
      {data.summary.mac_header_frames>0&&data.summary.retry_eligible===0&&<div className="graph-limit-note">MAC headers are present, but none meet the retry detector's eligibility rules (addressed unicast data/command, ACK requested, sequence number and valid FCS).</div>}
      <div className="graph-list-head"><h3>By coordinator</h3><span>Click a network to filter devices · categories can overlap</span></div>
      {data.networks.length?<div className="health-network-grid">{data.networks.map(n=><button aria-pressed={network===n.id} className={"health-network-card"+(network===n.id?" active":"")} key={n.id} onClick={()=>chooseNetwork(network===n.id?"":n.id)}>
        <div className="health-network-title"><strong>{n.name}</strong><small>PAN {hex(n.pan_id)} · {n.epid}</small></div>
        <div className="health-network-score"><b className={n.flagged_devices?"health-warn":""}>{n.flagged_devices}</b><span> / {n.devices} flagged</span></div>
        <div className="health-network-track"><i style={{width:`${n.devices?100*n.flagged_devices/n.devices:0}%`}}/></div>
        <div className="health-network-counts"><span><i className="health-dot poor"/>Poor links <b>{n.poor_devices}</b></span><span><i className="health-dot routes"/>Route changes <b>{n.route_devices}</b></span><span><i className="health-dot repeat"/>MAC repeats <b>{n.retry_covered_devices?n.retry_devices:"—"}</b></span></div>
        <small>{n.limited_devices} / {n.devices} with limited evidence · {n.retry_pct==null?"Repeat rate N/A":`${fmt(n.suspected_retries)}/${fmt(n.retry_eligible)} eligible repeats (${n.retry_pct}%)${n.retry_covered_devices?"":" · low sample"}`}</small>
      </button>)}</div>:<div className="empty">No resolved coordinator networks in this session.</div>}
    </>}
    <HealthTrend timeline={data?.timeline} networks={options} devices={latest?.data.devices||[]} network={network}
      primary={primary} secondary={secondary} bin={bin} onPrimary={choosePrimary} onSecondary={setSecondary} onBin={setBin}
      threshold={retryRate} sampleMinimum={minFrames} error={error||(!data?.timeline&&data?"Updated API required":"")}/>
    {data&&<>
      <div className="graph-list-head"><h3>Device diagnostics</h3><span>{fmt(rows.length)} matching devices · {fmt(data.devices.length)} total</span></div>
      <div className="communication-controls health-filters">
        <label className="communication-grow">Find device<input aria-label="Search health devices" placeholder="Device, address, coordinator…" value={search} onChange={e=>setSearch(e.target.value)}/></label>
        <label>Show<select aria-label="Health device filter" value={filter} onChange={e=>setFilter(e.target.value as Filter)}><option value="all">All devices</option><option value="flagged">Needs attention</option><option value="poor_link">Poor reported links</option><option value="frequent_routes">Frequent route changes</option><option value="retransmissions">Elevated MAC repeats</option><option value="limited">Limited evidence</option></select></label>
        <label>Sort by<select aria-label="Health sort" value={sort} onChange={e=>setSort(e.target.value as Sort)}><option value="attention">Attention first</option><option value="quality">Poor link count</option><option value="routes">Routing changes</option><option value="retry_rate">Repeat rate (sample minimum first)</option><option value="retry_count">Repeat count</option><option value="name">Name</option></select></label>
      </div>
      <div className="table-wrap health-table"><SortableTable pageSize={30} resetKey={query+"|"+network+"|"+filter+"|"+sort+"|"+search}><thead><tr><th>Device / coordinator</th><th>Status</th><th>Reported quality</th><th>Routing changes</th><th>Suspected MAC repeats</th><th>Sniffer LQI (TX)</th><th>History</th></tr></thead><tbody>
        {rows.map(d=><tr key={d.device_key}>
          <td data-sort-value={d.name}><strong className="health-device-name">{d.name}</strong><small className="subline">{labels.get(d.network_id)} · {hex(d.address)} · {typeName(d.device_type)}{d.type_conflict?" (conflict)":""}</small><small className="subline mono">{d.network_id}</small></td>
          <td data-sort-value={d.status}><span className={"health-tag "+d.status}>{d.status==="attention"?"Needs attention":d.status==="no_flags"?"No flags":"Limited evidence"}</span><div className="health-flags">{d.flags.map(f=><span className={"health-flag "+f} key={f}>{flagTitle[f]}</span>)}</div>{!Object.values(d.coverage).every(Boolean)&&<small className="subline">Missing / limited: {Object.entries(d.coverage).filter(([,v])=>!v).map(([k])=>k).join(", ")}</small>}</td>
          <td data-sort-value={d.worst_link?.band} data-sort-secondary={d.worst_link?.value}>{d.worst_link?<><strong className={"health-"+d.worst_link.band}>{qName(d.worst_link)} {d.worst_link.value}{d.worst_link.partial?"*":""}</strong><small className="subline">with {d.worst_link.peer_name}</small><small className="subline">{d.poor_links} poor / {d.quality_links} measured{d.unknown_links?` · ${d.unknown_links} unknown`:""}</small></>:<><span className="health-muted">N/A</span><small className="subline">No usable reported quality</small></>}</td>
          <td data-sort-value={d.route_comparisons>0?d.hop_changes+d.advertised_changes:null}>{d.route_comparisons>0?<><strong className={d.flags.includes("frequent_routes")?"health-warn":""}>{fmt(d.hop_changes)} hop · {fmt(d.advertised_changes)} path</strong><small className="subline">{fmt(d.route_changes.outgoing_next_hop)} out · {fmt(d.route_changes.incoming_last_hop)} in · {fmt(d.route_changes.forwarded_next_hop)} relay</small><small className="subline">{fmt(d.route_comparisons)} flow comparisons</small></>:<><span className="health-muted">N/A</span><small className="subline">No repeated flow observation</small></>}</td>
          <td data-sort-value={d.retry_pct}>{d.retry_pct!=null?<><strong className={d.flags.includes("retransmissions")?"health-warn":""}>{d.retry_pct}%</strong><small className="subline">{fmt(d.suspected_retries)} / {fmt(d.retry_eligible)} eligible</small>{!d.coverage.retries&&<small className="subline">Below sample minimum</small>}{d.retry_top_peer&&<small className="subline">Most repeats: {d.retry_top_peer.name} ({d.retry_top_peer.count})</small>}</>:<><span className="health-muted">N/A</span><small className="subline">No eligible frames</small></>}<small className="subline">{fmt(d.observed_unicast_tx)} observed unicast TX</small></td>
          <td data-sort-value={d.mean_sniffer_tx_lqi}>{d.mean_sniffer_tx_lqi!=null?<><strong>{d.mean_sniffer_tx_lqi}</strong><small className="subline">{fmt(d.sniffer_tx_samples)} samples</small></>:<span className="health-muted">N/A</span>}</td>
          <td data-sort-value={d.last_seen}><button className="graph-button" aria-label={`Open history for ${d.name}`} onClick={()=>open(d,d.worst_link?.peer_address??d.retry_top_peer?.address)}>History</button><button className="graph-button health-trend-open" aria-label={`Open health trend for ${d.name}`} onClick={()=>{setPrimary(d.device_key);setSecondary("");document.getElementById("health-trends")?.scrollIntoView({behavior:"smooth",block:"start"});}}>Trend</button><small className="subline">{d.last_seen==null?"No observation":date(d.last_seen)}</small></td>
        </tr>)}
        {!rows.length&&<tr><td className="empty" colSpan={7}>No devices match these filters.</td></tr>}
      </tbody></SortableTable></div>
      <div className="footnote">Poor links are attributed to both participating devices; * indicates a single reported direction. A route transition is a change between consecutive observations of the same logical flow, not proof of an internal routing-table update. MAC repeats are estimated only from matching valid-FCS, sequence, frame type, length and directed unicast receiver within one second, without a different valid scoped transmission observed from that radio. They are attributed to the actual MAC sender; duplicate captures and checksum collisions can look like repeats. Rates use eligible captured frames only, not all attempts. Missing/low-sample evidence is not healthy or zero. Sniffer LQI measures reception at the sniffer and never raises a reported-link alert. No active probes are sent.</div>
    </>}
  </section>;
}
export default memo(NetworkHealth);
