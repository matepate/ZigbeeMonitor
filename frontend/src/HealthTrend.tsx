import { memo, useEffect, useMemo, useRef, useState } from "react";
import ReactECharts from "echarts-for-react";

import HealthCorrelation from "./HealthCorrelation";
import { type HealthPoint as Point, type HealthSeries as Series, type ChannelPoint } from "./healthCorrelation";

export type Timeline={bucket_seconds:number;requested_bucket_seconds:number;buckets:number[];window_start:number;window_end:number;
  series:Series[];missing_device_keys:string[];airtime?:{bit_rate:number;phy_overhead_bytes:number;device_attribution:string;points:ChannelPoint[]}};
type Choice={device_key:string;name:string;network_id:string;address:number};
type Network={id:string;name:string;pan_id:number};
const colors=["#54c6a5","#81b3ff","#e1b45c","#c5a5f2","#ef9695","#77d6e0","#bed17c","#d99cc6"];
const fmt=(n:number)=>n.toLocaleString();
const hex=(n:number)=>"0x"+n.toString(16).padStart(4,"0").toUpperCase();
const date=(t:number)=>new Date(t*1000).toLocaleString();
const duration=(s:number)=>s%3600===0?s/3600+" h":s%60===0?s/60+" min":s+" s";
const axisStyle={color:"#a6bbc9",fontSize:11,hideOverlap:true};
const dash={lineStyle:{color:"#293d49",type:"dashed"}};

function Plot({option,height}:{option:any;height:number}){
  const host=useRef<HTMLDivElement>(null),chart=useRef<ReactECharts>(null);
  useEffect(()=>{
    if(!host.current)return;
    let frame=0;
    const resize=()=>{window.cancelAnimationFrame(frame);frame=window.requestAnimationFrame(()=>{
      if(host.current?.clientWidth)chart.current?.getEchartsInstance().resize({width:host.current.clientWidth,height});
    });};
    const observer=new ResizeObserver(resize);observer.observe(host.current);resize();
    return()=>{observer.disconnect();window.cancelAnimationFrame(frame);};
  },[height]);
  return <div ref={host} className="history-chart-host"><ReactECharts ref={chart} option={option} style={{width:"100%",height}} replaceMerge={["series"]} lazyUpdate/></div>;
}

function HealthTrend({timeline,networks,devices,network,primary,secondary,bin,onPrimary,onSecondary,onBin,threshold,sampleMinimum,error}:
  {timeline?:Timeline;networks:Network[];devices:Choice[];network:string;primary:string;secondary:string;bin:number;
  onPrimary:(key:string)=>void;onSecondary:(key:string)=>void;onBin:(n:number)=>void;threshold:number;sampleMinimum:number;error:string}){
  const [revision,setRevision]=useState(0);
  const names=useMemo(()=>new Map(networks.map(n=>[n.id,
    n.name+" · PAN "+hex(n.pan_id)+(networks.some(o=>o.id!==n.id&&o.name===n.name&&o.pan_id===n.pan_id)?" · "+n.id.split(":")[0]:"")
  ])),[networks]);
  const choices=useMemo(()=>devices.filter(d=>!network||d.network_id===network).slice().sort((a,b)=>a.name.localeCompare(b.name)||a.device_key.localeCompare(b.device_key)),[devices,network]);
  const scopes=useMemo(()=>(timeline?.series||[]).filter(s=>primary?s.scope==="device"&&(s.id===primary||s.id===secondary):s.scope==="network"&&(!network||network===s.id)),[timeline,primary,secondary,network]);
  const selected=useMemo(()=>scopes.map(s=>{
    const colorIndex=s.scope==="network"?networks.findIndex(n=>n.id===s.network_id):(s.id===primary?0:1);
    const label=s.scope==="network"?(names.get(s.network_id)||s.name):
      s.name+" · "+(names.get(s.network_id)||s.network_id)+" · 0x"+s.id.slice(-4).toUpperCase();
    return {...s,label,color:colors[Math.max(0,colorIndex)%colors.length]};
  }),[scopes,networks,names,primary]);
  const labels=(d:Choice)=>d.name+" · "+(names.get(d.network_id)||d.network_id)+" · "+hex(d.address);
  const option=useMemo(()=>{
    if(!timeline)return {};
    const times=timeline.buckets.map(t=>t*1000);
    const hasAir=!!timeline.airtime;
    const offset=hasAir?1:0;
    const descriptions=[...(hasAir?["Captured channel airtime"]:[]),"Suspected MAC retransmission rate","Routing changes per bucket","Poor reported links"];
    const grids=descriptions.map((_,i)=>({top:46+i*204,height:i===descriptions.length-1?132:142,left:64,right:24,containLabel:false}));
    const titles=descriptions.map((text,i)=>({text,left:9,top:8+i*204,textStyle:{fontSize:13,fontWeight:600,color:"#e8eef3"}}));
    const series=selected.flatMap(s=>{
      const line=(field:string,idx:number,values:(p:Point)=>number|null,style:"solid"|"dashed"="solid")=>({
        id:s.id+":"+field,name:s.label+" · "+field,type:"line",xAxisIndex:idx+offset,yAxisIndex:idx+offset,
        itemStyle:{color:s.color},lineStyle:{color:s.color,width:2,type:style},symbol:"circle",symbolSize:5,
        connectNulls:false,showSymbol:true,emphasis:{focus:"series"},
        data:s.points.map(p=>({value:[p.timestamp*1000,values(p)],...(idx===0?{symbol:p.retry_sample_sufficient?"circle":"emptyCircle",symbolSize:p.retry_sample_sufficient?5:7}:{})}))
      });
      return [line("MAC repeats",0,p=>p.retry_pct),line("Hop changes",1,p=>p.hop_comparisons?p.hop_changes:null),
        line("Advertised changes",1,p=>p.advertised_comparisons?p.advertised_changes:null,"dashed"),
        line("Poor links",2,p=>p.poor_link_pct)];
    });
    if(series.length){
      Object.assign(series[0],{markLine:{silent:true,symbol:"none",lineStyle:{color:"#c8a05b",type:"dashed",opacity:.75},label:{show:true,position:"insideEndTop",color:"#e1b45c",fontSize:10,formatter:threshold+"% reference"},data:[{yAxis:threshold}]}});
    }
    const channelPoints=timeline.airtime?.points||[];
    const airLines=(id:string,name:string,color:string,values:(c:ChannelPoint,i:number)=>number|null,style:"solid"|"dashed"="solid",width=2)=>({
      id,name,type:"line",xAxisIndex:0,yAxisIndex:0,itemStyle:{color},lineStyle:{color,width,type:style},symbol:"circle",symbolSize:4,
      connectNulls:false,showSymbol:true,emphasis:{focus:"series"},
      data:channelPoints.map((c,i)=>({value:[c.timestamp*1000,values(c,i)],symbol:c.length_coverage_complete?"circle":"emptyCircle"}))
    });
    const combined=hasAir?[airLines("air:total","Total captured channel","#e8eef3",c=>c.utilization_pct,"solid",3),
      airLines("air:unattributed","Unattributed network airtime","#9aa8b8",c=>c.unattributed.utilization_pct,"dashed"),
      ...selected.map(s=>airLines("air:"+s.id,s.label+" · attributed",s.color,(_,i)=>s.points[i]?.airtime?.utilization_pct??null)),
      ...series]:series;
    const lookup=new Map(timeline.buckets.map((t,i)=>[t*1000,i]));
    return {animation:false,backgroundColor:"transparent",title:titles,grid:grids,
      axisPointer:{link:[{xAxisIndex:"all"}],label:{show:false}},
      xAxis:grids.map((_,i)=>({type:"time",gridIndex:i,min:times[0],max:times[times.length-1]+timeline.bucket_seconds*1000,
        splitNumber:5,axisLabel:{...axisStyle,show:i===grids.length-1},axisTick:{show:i===grids.length-1},axisLine:{lineStyle:{color:"#38505d"}},splitLine:{show:false}})),
      yAxis:grids.map((_,i)=>({type:"value",gridIndex:i,min:0,max:i===offset+1||hasAir&&i===0?undefined:100,minInterval:i===offset+1?1:undefined,
        axisLabel:{...axisStyle,formatter:i===offset+1?"{value}":(v:number)=>v.toLocaleString(undefined,{maximumSignificantDigits:4})+"%"},splitLine:dash})),
      tooltip:{trigger:"axis",renderMode:"richText",confine:true,backgroundColor:"#17242e",borderColor:"#38505d",textStyle:{color:"#e8eef3",fontSize:11},
        axisPointer:{type:"line",lineStyle:{color:"#778b99"}},
        formatter:(params:any[])=>{
          const time=Number(params[0]?.axisValue);
          const index=lookup.get(time)??lookup.get(Number(params[0]?.value?.[0]));
          if(index===undefined)return "";
          const t=timeline.buckets[index];
          return [date(Math.max(t,timeline.window_start))+" – "+date(Math.min(t+timeline.bucket_seconds,timeline.window_end)),
            ...(channelPoints[index]?[(()=>{const c=channelPoints[index];return "Channel airtime: "+(c.utilization_pct==null?"N/A":c.utilization_pct+"%")+" · "+fmt(c.length_packets)+"/"+fmt(c.packets)+" lengths · "+c.duration_seconds.toFixed(2)+" s"+(c.length_coverage_complete?"":" · incomplete lengths")+"\n  Unattributed network: "+(c.unattributed.utilization_pct==null?"N/A":c.unattributed.utilization_pct+"%");})()]:[]),
            ...selected.map(s=>{const p=s.points[index];
              return s.label+(p.airtime?"\n  Attributed airtime: "+(p.airtime.utilization_pct==null?"N/A":p.airtime.utilization_pct+"%")+" · "+fmt(p.airtime.length_packets)+"/"+fmt(p.airtime.packets)+" lengths":"")+"\n  MAC repeats: "+(p.retry_pct==null?"N/A":p.retry_pct+"% ("+fmt(p.suspected_retries)+"/"+fmt(p.retry_eligible)+")"+(p.retry_sample_sufficient?"":" · low sample"))+
                "\n  Hop changes: "+(p.hop_comparisons?fmt(p.hop_changes)+" / "+fmt(p.hop_comparisons)+" comparisons":"N/A")+
                "  ·  Advertised: "+(p.advertised_comparisons?fmt(p.advertised_changes)+" / "+fmt(p.advertised_comparisons):"N/A")+
                "\n  Poor links: "+(p.poor_link_pct==null?"N/A":p.poor_link_pct+"% ("+fmt(p.poor_links)+"/"+fmt(p.quality_links)+" measured)");
            })].join("\n");
        }},
      dataZoom:[{type:"inside",xAxisIndex:grids.map((_,i)=>i),filterMode:"none"},{type:"slider",xAxisIndex:grids.map((_,i)=>i),filterMode:"none",
        height:20,bottom:9,brushSelect:false,showDetail:false,borderColor:"#304653",backgroundColor:"#101a22",fillerColor:"#54c6a52a",textStyle:{color:"#91a4b7"}}],
      series:combined};
  },[timeline,selected,threshold]);
  const has=(field:"retry_pct"|"poor_link_pct")=>selected.some(s=>s.points.some(p=>p[field]!=null));
  const hasRoutes=selected.some(s=>s.points.some(p=>p.hop_comparisons||p.advertised_comparisons));
  return <div className="health-trend" id="health-trends">
    <div className="graph-list-head"><h3>Network health over time</h3><span>Aligned time charts · hover for counts · drag the zoom slider</span></div>
    <div className="communication-controls">
      <label className="communication-grow">Trend scope<select aria-label="Health trend scope" value={primary} onChange={e=>onPrimary(e.target.value)}>
        <option value="">Compare coordinators</option>{primary&&!choices.some(d=>d.device_key===primary)&&<option value={primary}>{primary}</option>}
        {choices.map(d=><option key={d.device_key} value={d.device_key}>{labels(d)}</option>)}</select></label>
      {primary&&<label className="communication-grow">Compare with<select aria-label="Compare health device" value={secondary} onChange={e=>onSecondary(e.target.value)}>
        <option value="">No second device</option>{secondary&&!choices.some(d=>d.device_key===secondary)&&<option value={secondary}>{secondary}</option>}
        {choices.filter(d=>d.device_key!==primary).map(d=><option key={d.device_key} value={d.device_key}>{labels(d)}</option>)}</select></label>}
      <label>Time bucket<select aria-label="Health trend bucket" value={bin} onChange={e=>onBin(Number(e.target.value))}>
        <option value={0}>Automatic</option>{[30,60,300,900,3600].map(v=><option value={v} key={v}>{duration(v)}</option>)}</select></label>
      <button className="graph-button" onClick={()=>setRevision(v=>v+1)}>Reset zoom</button>
    </div>
    {!timeline?<div className="empty">{error?"Health trends unavailable.": "Loading health trends…"}</div>:<>
      <div className="health-trend-meta"><span>{duration(timeline.bucket_seconds)} buckets · {timeline.buckets.length} intervals{bin>0&&timeline.bucket_seconds>bin?" · coarsened for this time range":""}</span><span>First / last bucket may be partial</span></div>
      {timeline.missing_device_keys.length>0&&<div className="graph-limit-note">Selected device not present in this session or window.</div>}
      {selected.length>0||timeline.airtime?<div className="history-chart-card">
        <div className="health-trend-legend">{timeline.airtime&&<><span><i style={{background:"#e8eef3"}}/>Total channel airtime</span><span><i style={{background:"#9aa8b8"}}/>Unattributed network (dashed)</span></>}{selected.map(s=><span key={s.id}><i style={{background:s.color}}/>{s.label}</span>)}</div>
        <div className="health-trend-meta health-trend-key"><span>○ Low retry sample (&lt;{sampleMinimum} frames)</span><span>Solid: observed hop changes · dashed: advertised path changes</span><span>Gaps = no comparable evidence</span></div>
        {(!has("retry_pct")||!hasRoutes||!has("poor_link_pct"))&&<div className="health-trend-missing">{[!has("retry_pct")?"No eligible MAC repeat samples":"",!hasRoutes?"No repeated route observations":"",!has("poor_link_pct")?"No usable link reports":""].filter(Boolean).join(" · ")}</div>}
        <Plot key={revision+":"+primary+":"+secondary+":"+network+":"+bin} option={option} height={timeline.airtime?854:650}/>
        {timeline.airtime&&<p className="footnote health-airtime-note">Air load is estimated from captured frame lengths at 250 kbit/s plus six PHY bytes. White is the full channel; colored lines are attributed contributions, gray is unassigned network traffic. Hollow airtime markers indicate incomplete frame lengths. The estimate does not include unseen RF traffic and can exceed 100% due to duplicate or overlapping capture observations.</p>}
      </div>:<div className="empty">No resolved network or selected device to chart.</div>}
      {timeline.airtime?<HealthCorrelation channels={timeline.airtime.points} selected={selected} sampleMinimum={sampleMinimum}/>:<div className="graph-limit-note">Historical airtime unavailable. Restart the updated API to enable correlation.</div>}
      <p className="footnote">Rates are weighted by eligible captured transmissions. Hollow markers are low-sample estimates; the dashed rate reference is the selected alert percentage, not a bucket-level alert. Routing counts are per-device flow transitions (coordinator totals sum device transitions, not unique route repairs). Reported quality counts each measured peer pair once per network or once per selected incident device, using only reports inside that bucket. No data are carried forward.</p>
    </>}
  </div>;
}
export default memo(HealthTrend);
