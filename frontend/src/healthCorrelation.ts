// Pure, testable comparison logic; no dependency on the chart library.
export type AirtimeMeasure={packets:number;length_packets:number;airtime_ms:number;utilization_pct:number|null};
export type ChannelPoint=AirtimeMeasure&{timestamp:number;duration_seconds:number;full_bucket:boolean;length_coverage_complete:boolean;unattributed:AirtimeMeasure};
export type HealthPoint={timestamp:number;observed_unicast_tx:number;mac_header_frames:number;retry_eligible:number;suspected_retries:number;
  retry_pct:number|null;retry_sample_sufficient:boolean;hop_changes:number;advertised_changes:number;
  hop_comparisons:number;advertised_comparisons:number;quality_links:number;poor_links:number;poor_link_pct:number|null;airtime?:AirtimeMeasure};
export type HealthSeries={id:string;name:string;network_id:string;scope:"network"|"device";points:HealthPoint[]};
export type LabeledHealthSeries=HealthSeries&{label:string;color:string};
export type Metric="retry"|"hop"|"advertised";
export type Exposure="channel"|"other"|"own";
export type Pair={timestamp:number;x:number;y:number;numerator:number;denominator:number;duration:number;total:number;own:number};
export const METRICS:Metric[]=["retry","hop","advertised"];
export const METRIC_LABELS:Record<Metric,string>={retry:"MAC repeat rate",hop:"Observed hop change rate",advertised:"Advertised path change rate"};
export const EXPOSURE_LABELS:Record<Exposure,string>={channel:"Total captured channel airtime",other:"Other captured airtime (excluding attributed scope)",own:"Attributed scope airtime"};
export const MIN_BUCKETS=5;

export function usableChannel(c:ChannelPoint):boolean {
  return c.full_bucket&&c.length_coverage_complete&&c.packets>0&&c.duration_seconds>0&&
    c.utilization_pct!=null&&c.utilization_pct>=0&&c.utilization_pct<=100;
}
export function pairsFor(channels:ChannelPoint[],health:HealthPoint[],metric:Metric,exposure:Exposure,minRetry:number,minRoutes:number):Pair[]{
  const byTime=new Map(channels.map(c=>[c.timestamp,c]));
  return health.flatMap(p=>{
    const c=byTime.get(p.timestamp);
    // Compare full-length intervals only; don't treat missing/unmeasured
    // health evidence as zero. Require a recorded length for every captured
    // row in the bucket and a known estimate of the selected scope.
    if(!c||!usableChannel(c)||p.airtime?.utilization_pct==null)return [];
    const total=c.airtime_ms/(c.duration_seconds*10), own=p.airtime.airtime_ms/(c.duration_seconds*10);
    if(!Number.isFinite(total)||!Number.isFinite(own)||own<0||own>total+1e-8)return [];
    const x=exposure==="channel"?total:exposure==="own"?own:Math.max(0,total-own);
    const [numerator,denominator,minimum]=metric==="retry"?[p.suspected_retries,p.retry_eligible,minRetry]:
      metric==="hop"?[p.hop_changes,p.hop_comparisons,minRoutes]:[p.advertised_changes,p.advertised_comparisons,minRoutes];
    if(!Number.isFinite(numerator)||!Number.isFinite(denominator)||denominator<=0||denominator<minimum||numerator<0||numerator>denominator)return [];
    return [{timestamp:p.timestamp,x,y:100*numerator/denominator,numerator,denominator,duration:c.duration_seconds,total,own}];
  });
}

export function summarize(pairs:Pair[],threshold:number){
  const n=pairs.length;
  const avgX=n?pairs.reduce((a,p)=>a+p.x,0)/n:0, avgY=n?pairs.reduce((a,p)=>a+p.y,0)/n:0;
  let xx=0,yy=0,xy=0;
  for(const p of pairs){const dx=p.x-avgX,dy=p.y-avgY;xx+=dx*dx;yy+=dy*dy;xy+=dx*dy;}
  const constant=n>0&&(pairs.every(p=>p.x===pairs[0].x)||pairs.every(p=>p.y===pairs[0].y));
  const reason=n<MIN_BUCKETS?"Too few paired buckets":constant||xx<=0||yy<=0?"No variation":"";
  const r=reason?null:Math.max(-1,Math.min(1,xy/Math.sqrt(xx*yy)));
  const group=(high:boolean)=>{
    const rows=pairs.filter(p=>(p.x>=threshold)===high);
    const numerator=rows.reduce((a,p)=>a+p.numerator,0),denominator=rows.reduce((a,p)=>a+p.denominator,0);
    return {n:rows.length,numerator,denominator,rate:denominator?100*numerator/denominator:null};
  };
  return {n,r,reason,low:group(false),high:group(true)};
}
