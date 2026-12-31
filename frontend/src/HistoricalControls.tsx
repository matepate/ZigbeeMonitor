import {useState} from "react";
import {SESSION_RANGES} from "./historyRanges";

export const stamp=(t:number|null|undefined)=>t==null?"—":new Date(t*1000).toLocaleString();
export const fmt=(n:number|null|undefined,digits=0)=>n==null?"—":n.toLocaleString(undefined,{maximumFractionDigits:digits});
export function duration(seconds:number|null|undefined){
  if(seconds==null)return "—";
  if(seconds>=86400)return fmt(seconds/86400,1)+" d";
  if(seconds>=3600)return fmt(seconds/3600,1)+" h";
  if(seconds>=60)return fmt(seconds/60,1)+" min";
  return fmt(seconds,1)+" s";
}
export function HistoryRange({seconds,onChange,maxDays=30,label}:{seconds:number;onChange:(n:number)=>void;maxDays?:number;label:string}){
  const ranges=[...SESSION_RANGES.filter(([n])=>n>0),...(maxDays>30?[[7776000,"Last 90 days"],[31536000,"Last year"]] as const:[])];
  const preset=ranges.some(([n])=>n===seconds)?String(seconds):"custom";
  const [custom,setCustom]=useState(false),[amount,setAmount]=useState("12"),[unit,setUnit]=useState("3600");
  const draft=Math.round(Number(amount)*Number(unit)),valid=Number.isFinite(draft)&&draft>=60&&draft<=maxDays*86400;
  return <>
    <label>Time range<select aria-label={label} value={custom?"custom":preset} onChange={e=>{
      if(e.target.value==="custom"){setCustom(true);return}
      setCustom(false);onChange(Number(e.target.value));
    }}>{ranges.map(([n,s])=><option key={n} value={n}>{s}</option>)}<option value="custom">Custom duration</option></select></label>
    {(custom||preset==="custom")&&<>
      <label>Duration<input aria-label={label+" quantity"} className="history-range-number" type="number" step="any" min="0.01" value={amount} onChange={e=>setAmount(e.target.value)}/></label>
      <label>Unit<select value={unit} aria-label={label+" unit"} onChange={e=>setUnit(e.target.value)}><option value="60">Minutes</option><option value="3600">Hours</option><option value="86400">Days</option></select></label>
      <button className="graph-button" disabled={!valid} onClick={()=>{setCustom(true);onChange(draft)}}>Apply range</button>
      {!valid&&<span className="health-warn">Choose 1 minute–{maxDays} days.</span>}
    </>}
  </>;
}
export function HistorySearch({value,onApply,placeholder}:{value:string;onApply:(s:string)=>void;placeholder:string}){
  const [draft,setDraft]=useState(value);
  return <form className="historical-search" onSubmit={e=>{e.preventDefault();onApply(draft.trim())}}>
    <label>Find<input aria-label={placeholder} placeholder={placeholder} value={draft} maxLength={128} onChange={e=>setDraft(e.target.value)}/></label>
    <button className="graph-button" type="submit">Search</button>
    {(value||draft)&&<button type="button" className="graph-button" onClick={()=>{setDraft("");onApply("")}}>Clear</button>}
  </form>;
}
export function ResultPages({offset,total,pageSize,onChange}:{offset:number;total:number;pageSize:number;onChange:(v:number)=>void}){
  if(total<=pageSize&&!offset)return null;
  return <div className="health-pagination"><span>Loaded {total?offset+1:0}–{Math.min(total,offset+pageSize)} of {fmt(total)} matching records · sort within loaded results</span>
    <button className="graph-button" disabled={!offset} onClick={()=>onChange(Math.max(0,offset-pageSize))}>Previous results</button>
    <button className="graph-button" disabled={offset+pageSize>=total} onClick={()=>onChange(offset+pageSize)}>Next results</button></div>;
}
