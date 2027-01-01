import {useEffect,useState} from "react";
import {useViewActive} from "./DashboardTabs";
import {HistoryRange,HistorySearch,ResultPages,duration,fmt,stamp} from "./HistoricalControls";
import SortableTable from "./SortableTable";

type ForeignRow={
  device_key:string;session_id:number;channel:number;pan_id:number;address:number|null;
  ieee:string|null;identity_status:"conflicting"|"observed_ieee"|"short_only";ieee_evidence:string[];
  manufacturer:string|null;model:string|null;manufacturer_conflict:boolean;model_conflict:boolean;
  oui_vendor:{name:string;prefix:string}|null;advertised_extpanid:string|null;extpanid_conflict:boolean;
  source_frames:number;nwk_frames:number;first_seen:number;last_seen:number;
  mean_direct_lqi:number|null;direct_lqi_samples:number;
};
type ForeignNetwork={session_id:number;channel:number;pan_id:number;advertised_extpanid:string|null;extpanid_conflict:boolean;device_count:number;source_frames:number};
type Response={
  channel:number|null;channels:number[];window_start:number;window_end:number;coverage_seconds:number;overlapping_sessions:boolean;
  vendor_lookup:string;ieee_metadata_available:boolean;networks:ForeignNetwork[];devices:ForeignRow[];
  total_devices:number;source_frames:number;identified_ieee:number;reported_manufacturer:number;
};
const PAGE=1000;
const hex=(n:number|null)=>n==null?"—":"0x"+n.toString(16).padStart(4,"0");
const ieeeLabel=(s:string|null)=>s?s.match(/../g)?.join(":")||s:"—";
const evidenceLabels:Record<string,string>={nwk_extended:"NWK extended source",nwk_resolved:"Dissector-resolved NWK source",mac_extended:"MAC extended source",direct_security_nonce:"Direct-frame security nonce"};
const labels={conflicting:"Conflicting identity",observed_ieee:"IEEE evidence",short_only:"Short address only"};
const lookupLabels:Record<string,string>={loaded:"Offline manufacturer database loaded",not_configured:"IEEE vendor database not configured",unreadable:"IEEE vendor database unreadable",invalid:"IEEE vendor database invalid"};

export default function ForeignDevices({api}:{api:string}){
  const active=useViewActive();
  const [seconds,setSeconds]=useState(3600),[channel,setChannel]=useState(""),[pan,setPan]=useState(""),[search,setSearch]=useState(""),[offset,setOffset]=useState(0),[revision,setRevision]=useState(0);
  const [last,setLast]=useState<{key:string;data:Response}|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
  const params=new URLSearchParams({window_seconds:String(seconds),search,limit:String(PAGE),offset:String(offset)});
  if(channel)params.set("channel",channel);
  if(pan)params.set("pan_id",pan);
  const query=params.toString(),data=last?.key===query?last.data:null;
  useEffect(()=>{
    if(!active)return;
    const controller=new AbortController();let alive=true,timer=0;
    async function load(){
      setBusy(true);setError("");
      try {
        const response=await fetch(api+"/api/foreign-devices?"+query,{signal:controller.signal,cache:"no-store"});
        if(!response.ok)throw Error(response.status===404?"Foreign device API unavailable. Rebuild the updated backend.":"Foreign devices: HTTP "+response.status);
        const result:Response=await response.json();
        if(alive)setLast({key:query,data:result});
      }catch(e){if(alive)setError(e instanceof Error?e.message:"Foreign devices unavailable")}
      finally{if(alive){setBusy(false);if(seconds<=3600)timer=window.setTimeout(load,60000)}}
    }
    void load();
    return()=>{alive=false;controller.abort();window.clearTimeout(timer)};
  },[active,api,query,revision,seconds]);
  const options=last?.data.channels||[],networks=data?.networks||last?.data.networks||[];
  const pans=[...new Set(networks.map(n=>n.pan_id))].sort((a,b)=>a-b);
  const reset=()=>setOffset(0);
  return <section className="panel" id="foreign-devices">
    <div className="panel-head"><div><h2>Foreign devices</h2><p>Passive source observations on PANs not identified by the capture's device map</p></div></div>
    <div className="communication-controls">
      <HistoryRange label="Foreign devices time range" seconds={seconds} onChange={v=>{setSeconds(v);reset()}}/>
      <label>Channel<select aria-label="Foreign devices channel" value={channel} onChange={e=>{setChannel(e.target.value);setPan("");reset()}}><option value="">Latest capture channel</option>{options.map(c=><option key={c} value={c}>Channel {c}</option>)}</select></label>
      <label>PAN ID<select aria-label="Foreign PAN" value={pan} onChange={e=>{setPan(e.target.value);reset()}}><option value="">All foreign PANs</option>{pan&&!pans.includes(Number(pan))&&<option value={pan}>{hex(Number(pan))}</option>}{pans.map(p=><option key={p} value={p}>{hex(p)}</option>)}</select></label>
      <button className="graph-button" disabled={busy} onClick={()=>setRevision(v=>v+1)}>{busy?"Loading…":"Refresh history"}</button>
    </div>
    <HistorySearch value={search} onApply={v=>{setSearch(v);reset()}} placeholder="PAN, address, IEEE, vendor, model…"/>
    {error&&<div className="alert" role="alert">{error}</div>}
    {!data&&!error&&<div className="empty" role="status">Loading retained foreign observations…</div>}
    {data&&<>
      <div className="monitor-storage-grid monitor-activity-grid foreign-summary">
        <div className="monitor-card"><span>Observed address groups</span><strong>{fmt(data.total_devices)}</strong><small>Session-scoped; not verified unique devices</small></div>
        <div className="monitor-card"><span>Source frames</span><strong>{fmt(data.source_frames)}</strong><small>Includes observed repeat transmissions</small></div>
        <div className="monitor-card"><span>With IEEE evidence</span><strong>{fmt(data.identified_ieee)}</strong><small>Explicit or dissector-derived address</small></div>
        <div className="monitor-card"><span>Reported manufacturer</span><strong>{fmt(data.reported_manufacturer)}</strong><small>Decoded Basic cluster information</small></div>
      </div>
      <div className="graph-limit-note">{lookupLabels[data.vendor_lookup]||data.vendor_lookup}. {data.vendor_lookup!=="loaded"&&<>Generate <code>config/ieee_manufacturers.txt</code> with <code>tshark -G manuf</code> on the capture host to enable offline OUI lookup. </>}Coverage: {duration(data.coverage_seconds)} of {duration(data.window_end-data.window_start)} on channel {data.channel??"—"}.{data.overlapping_sessions?" Overlapping capture sessions can repeat frames.":""}</div>
      {!data.ieee_metadata_available&&<p className="health-warn">Older capture schema: short addresses are available; restart the updated capture writer to record new IEEE and Basic cluster evidence.</p>}
      <p className="footnote">An IEEE vendor is the address-prefix assignee (possibly a radio/module supplier), not proof of the retail brand. Foreign means not resolved by the capture's map, not an unauthorized device. A PAN may be reused and addresses may change; conflicting evidence is withheld. No device discovery or pairing is performed.</p>
      <ResultPages offset={offset} total={data.total_devices} pageSize={PAGE} onChange={setOffset}/>
      <div className="table-wrap foreign-device-table"><SortableTable pageSize={25} resetKey={query}><thead><tr>
        <th>PAN ID</th><th>Session</th><th>Source address</th><th>IEEE evidence</th><th>Reported manufacturer</th><th>Reported model</th><th>IEEE vendor (inferred)</th><th>Advertised ExtPANID</th><th>Source frames</th><th>NWK frames</th><th>Direct LQI</th><th>First observed</th><th>Last observed</th>
      </tr></thead><tbody>
        {data.devices.map(r=><tr key={r.device_key}>
          <td data-sort-value={r.pan_id} className="mono">{hex(r.pan_id)}</td>
          <td data-sort-value={r.session_id}>{r.session_id}<small className="subline">Ch {r.channel}</small></td>
          <td data-sort-value={r.address??r.ieee} className="mono">{r.address==null?"IEEE-only":hex(r.address)}</td>
          <td data-sort-value={r.ieee??r.identity_status}><span className={r.identity_status==="conflicting"?"health-warn":"mono"}>{r.ieee?ieeeLabel(r.ieee):labels[r.identity_status]}</span>{r.ieee&&<small className="subline">{r.ieee_evidence.map(x=>evidenceLabels[x]||x).join(" · ")}</small>}</td>
          <td data-sort-value={r.manufacturer}>{r.manufacturer??(r.manufacturer_conflict?"Conflicting":"—")}</td>
          <td data-sort-value={r.model}>{r.model??(r.model_conflict?"Conflicting":"—")}</td>
          <td data-sort-value={r.oui_vendor?.name}>{r.oui_vendor?.name??"—"}{r.oui_vendor&&<small className="subline mono">{r.oui_vendor.prefix}</small>}</td>
          <td data-sort-value={r.advertised_extpanid} className="mono">{r.extpanid_conflict?"Multiple IDs":r.advertised_extpanid??"—"}</td>
          <td data-sort-value={r.source_frames}>{fmt(r.source_frames)}</td>
          <td data-sort-value={r.nwk_frames}>{fmt(r.nwk_frames)}</td>
          <td data-sort-value={r.mean_direct_lqi}>{fmt(r.mean_direct_lqi,1)}{r.direct_lqi_samples>0&&<small className="subline">{fmt(r.direct_lqi_samples)} samples</small>}</td>
          <td data-sort-value={r.first_seen}>{stamp(r.first_seen)}</td>
          <td data-sort-value={r.last_seen}>{stamp(r.last_seen)}</td>
        </tr>)}
        {!data.devices.length&&<tr><td className="empty" colSpan={13}>No matching retained foreign source observations. This does not prove that no foreign devices are present.</td></tr>}
      </tbody></SortableTable></div>
      <p className="footnote">Direct LQI is the sniffer's measurement for matching MAC/NWK senders or MAC-only frames, not a reported neighbor link quality. ExtPANID comes from observed beacons on the same session and PAN; it is not assigned as a stable device identity.</p>
    </>}
  </section>;
}
