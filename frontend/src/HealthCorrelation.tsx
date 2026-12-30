import SortableTable from "./SortableTable";
import { memo, useMemo, useState } from "react";
import ReactECharts from "echarts-for-react";
import { type ChannelPoint, type LabeledHealthSeries, type Exposure, type Metric, type Pair,
  pairsFor, summarize, usableChannel, METRICS, METRIC_LABELS, EXPOSURE_LABELS, MIN_BUCKETS } from "./healthCorrelation";

const pct=(n:number|null,digits=2)=>n==null?"—":n.toLocaleString(undefined,{maximumFractionDigits:digits})+"%";
const airPct=(n:number)=>n.toLocaleString(undefined,{maximumSignificantDigits:4})+"%";
const date=(t:number)=>new Date(t*1000).toLocaleString();
const fmt=(n:number)=>n.toLocaleString();

function HealthCorrelation({channels,selected,sampleMinimum}:{channels:ChannelPoint[];selected:LabeledHealthSeries[];sampleMinimum:number}){
  const [exposure,setExposure]=useState<Exposure>("channel");
  const [metric,setMetric]=useState<Metric>("retry");
  const [threshold,setThreshold]=useState(5);
  const [minRoutes,setMinRoutes]=useState(5);
  const rows=useMemo(()=>selected.flatMap(s=>METRICS.map(m=>{
    const pairs=pairsFor(channels,s.points,m,exposure,sampleMinimum,minRoutes);
    return {s,metric:m,pairs,stats:summarize(pairs,threshold)};
  })),[channels,selected,exposure,sampleMinimum,minRoutes,threshold]);
  const plotted=rows.filter(r=>r.metric===metric);
  const plotCount=plotted.reduce((a,r)=>a+r.pairs.length,0);
  const complete=channels.filter(usableChannel).length;
  const xMax=plotted.reduce((max,r)=>r.pairs.reduce((m,p)=>Math.max(m,p.x),max),0.000001)*1.12;
  const showSplit=threshold<=xMax;
  const option=useMemo(()=>({
    animation:false,backgroundColor:"transparent",
    grid:{left:60,right:20,top:25,bottom:63},
    xAxis:{type:"value",min:0,max:xMax,name:"Captured airtime (%)",nameLocation:"middle",nameGap:35,nameTextStyle:{color:"#a6bbc9"},axisLabel:{color:"#a6bbc9",formatter:airPct},splitLine:{lineStyle:{color:"#293d49",type:"dashed"}}},
    yAxis:{type:"value",min:0,max:100,name:"Health rate (%)",nameLocation:"middle",nameGap:48,nameTextStyle:{color:"#a6bbc9"},axisLabel:{color:"#a6bbc9",formatter:"{value}%"},splitLine:{lineStyle:{color:"#293d49",type:"dashed"}}},
    tooltip:{trigger:"item",renderMode:"richText",confine:true,backgroundColor:"#17242e",borderColor:"#38505d",textStyle:{color:"#e8eef3",fontSize:11},
      formatter:(p:any)=>{const a:Pair=p.data.pair;return p.seriesName+"\n"+date(a.timestamp)+" – "+date(a.timestamp+a.duration)+
        "\n"+EXPOSURE_LABELS[exposure]+": "+airPct(a.x)+"\nChannel: "+airPct(a.total)+" · scope: "+airPct(a.own)+
        "\n"+METRIC_LABELS[metric]+": "+pct(a.y)+" ("+fmt(a.numerator)+"/"+fmt(a.denominator)+")";}},
    series:plotted.map((r,i)=>({id:r.s.id+":"+metric,name:r.s.label,type:"scatter",symbolSize:8,
      itemStyle:{color:r.s.color,opacity:.8},data:r.pairs.map(p=>({value:[p.x,p.y],pair:p})),
      ...(i===0&&showSplit?{markLine:{silent:true,symbol:"none",lineStyle:{color:"#e1b45c",type:"dashed"},label:{show:true,position:"insideEndTop",color:"#e1b45c",formatter:threshold+"% split"},data:[{xAxis:threshold}]}}:{})}))
  }),[plotted,exposure,metric,threshold,xMax,showSplit]);
  const group=(g:{n:number;numerator:number;denominator:number;rate:number|null})=><><strong>{pct(g.rate)}</strong><small className="subline">{g.n} buckets · {fmt(g.numerator)}/{fmt(g.denominator)}</small></>;
  return <section className="health-correlation" aria-label="Airtime and health correlation">
    <div className="graph-list-head"><h3>Airtime and health correlation</h3><span>Same full buckets · complete captured frame lengths · {complete}/{channels.length} candidate intervals</span></div>
    <div className="communication-controls">
      <label className="communication-grow">Compare air load<select aria-label="Correlation airtime source" value={exposure} onChange={e=>setExposure(e.target.value as Exposure)}>
        <option value="channel">Total captured channel</option><option value="other">Other traffic (exclude attributed scope)</option><option value="own">Attributed scope only</option></select></label>
      <label>Scatter plot<select aria-label="Correlation metric" value={metric} onChange={e=>setMetric(e.target.value as Metric)}>{METRICS.map(m=><option key={m} value={m}>{METRIC_LABELS[m]}</option>)}</select></label>
      <label>High airtime threshold<select aria-label="High airtime threshold" value={threshold} onChange={e=>setThreshold(Number(e.target.value))}>{[0.01,0.05,0.1,0.25,0.5,1,2,5,10,20,40,60,80,100].map(v=><option key={v} value={v}>{v}%</option>)}</select></label>
      <label>Minimum route comparisons<select aria-label="Minimum route comparisons" value={minRoutes} onChange={e=>setMinRoutes(Number(e.target.value))}>{[1,2,5,10,20,50].map(v=><option key={v} value={v}>{v}</option>)}</select></label>
    </div>
    {selected.length>0?<div className="history-chart-card">
      <div className="health-trend-legend">{selected.map(s=><span key={s.id}><i style={{background:s.color}}/>{s.label}</span>)}</div>
      {plotCount>0?<div className="history-chart-host"><ReactECharts option={option} style={{width:"100%",height:310}} replaceMerge={["series"]} lazyUpdate/></div>:
        <div className="empty">No eligible paired buckets for this metric. Try a longer window or a coarser bucket size.</div>}
      <div className="table-wrap health-correlation-table"><SortableTable><thead><tr><th>Coordinator / device</th><th>Health measure</th><th>Pearson r</th><th>Paired buckets</th><th>Below {threshold}%</th><th>At or above {threshold}%</th></tr></thead><tbody>
        {rows.map(({s,metric:m,stats})=><tr key={s.id+":"+m}><td data-sort-value={s.label}><span className="health-correlation-scope"><i style={{background:s.color}}/>{s.label}</span></td><td data-sort-value={METRIC_LABELS[m]}>{METRIC_LABELS[m]}</td>
          <td data-sort-value={stats.r}>{stats.r==null?<><span className="health-muted">N/A</span><small className="subline">{stats.reason}</small></>:<strong>{stats.r>0?"+":""}{stats.r.toFixed(2)}</strong>}</td><td data-sort-value={stats.n}>{stats.n}</td><td data-sort-value={stats.low.rate}>{group(stats.low)}</td><td data-sort-value={stats.high.rate}>{group(stats.high)}</td></tr>)}
      </tbody></SortableTable></div>
    </div>:<div className="empty">Select a resolved network or device to compare health against channel airtime.</div>}
    <p className="footnote">Pearson r describes same-bucket linear association over the full selected time window (not the zoomed chart): +1 positive, −1 negative, 0 no linear association; requires at least {MIN_BUCKETS} paired buckets and variation in both axes. Repeats use ≥{sampleMinimum} eligible frames; route rates use ≥{minRoutes} comparable observations, not raw change counts. Below/above rates are weighted by their underlying denominators across included buckets. Partial intervals, missing lengths, empty capture buckets and estimated channel airtime above 100% are excluded from correlation. The threshold is your comparison split, not a standardized congestion limit. Repeats themselves occupy airtime, so correlation does not establish cause. Other traffic excludes only airtime reliably attributed to the selected scope; unresolved traffic may still belong to it.</p>
  </section>;
}
export default memo(HealthCorrelation);
