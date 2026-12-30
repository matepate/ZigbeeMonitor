/** Sort raw, typed cell values: dates are epoch numbers, not localized labels. */
export type SortValue=string|number|boolean|null|undefined;
export type SortDirection="asc"|"desc";
const collator=new Intl.Collator(undefined,{numeric:true,sensitivity:"base"});
const missing=(v:SortValue)=>v==null||(typeof v==="number"&&!Number.isFinite(v))||v==="";
export function compareValues(a:SortValue,b:SortValue,direction:SortDirection){
  if(missing(a))return missing(b)?0:1;
  if(missing(b))return -1;
  let c:number;
  if(typeof a==="number"&&typeof b==="number")c=a-b;
  else if(typeof a==="boolean"&&typeof b==="boolean")c=Number(a)-Number(b);
  else if(typeof a!==typeof b)c=typeof a==="number"?-1:typeof b==="number"?1:collator.compare(String(a),String(b));
  else c=collator.compare(String(a),String(b));
  return direction==="asc"?c:-c;
}
export function sortedRows<T>(rows:readonly T[],value:(row:T)=>SortValue,direction:SortDirection,secondary?:(row:T)=>SortValue):T[]{
  return rows.map((row,index)=>({row,index,primary:value(row),secondary:secondary?.(row)})).sort((a,b)=>
    compareValues(a.primary,b.primary,direction)||compareValues(a.secondary,b.secondary,direction)||a.index-b.index).map(x=>x.row);
}
