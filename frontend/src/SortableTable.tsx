import {Children,cloneElement,isValidElement,useState,Fragment,type ReactElement,type ReactNode,type TableHTMLAttributes} from "react";
import {sortedRows,type SortDirection,type SortValue} from "./tableSort";

type CellProps={children?:ReactNode;colSpan?:number;"data-sort-value"?:SortValue;"data-sort-secondary"?:SortValue;[k:string]:any};
type Element=ReactElement<CellProps>;
const elements=(node:ReactNode):Element[]=>Children.toArray(node).filter(isValidElement).flatMap(n=>{
  const e=n as Element;return e.type===Fragment?elements(e.props.children):[e];
});
const cells=(row:Element)=>elements(row.props.children).filter(e=>e.type==="td"||e.type==="th");
const plain=(node:ReactNode):string=>Children.toArray(node).map(n=>typeof n==="string"||typeof n==="number"?String(n):isValidElement(n)?plain((n.props as CellProps).children):"").join(" ");
type Props=TableHTMLAttributes<HTMLTableElement>&{pageSize?:number;resetKey?:string};
export default function SortableTable({children,pageSize,resetKey="",...props}:Props){
  const [sort,setSort]=useState<{column:number;direction:SortDirection;key:string}|null>(null);
  const [page,setPage]=useState<{index:number;key:string}>({index:0,key:resetKey});
  const active=sort?.key===resetKey?sort:null;
  const nodes=elements(children);
  const head=nodes.find(x=>x.type==="thead"),body=nodes.find(x=>x.type==="tbody");
  const headings=head?elements(head.props.children):[];
  const row=body?elements(body.props.children):[];
  // Keep the existing empty-state rows (including custom <Empty/>) outside sorting.
  const real=row.filter(r=>r.type==="tr"&&cells(r).length>0&&!cells(r).some(c=>c.props.colSpan&&c.props.colSpan>1));
  const placeholder=row.filter(r=>!real.includes(r));
  const sortKey=(r:Element,i:number,secondary=false):SortValue=>{
    const col=cells(r)[i];if(!col)return null;
    const k=secondary?"data-sort-secondary":"data-sort-value";
    return Object.prototype.hasOwnProperty.call(col.props,k)?col.props[k]:secondary?null:plain(col.props.children);
  };
  const ordered=active?sortedRows(real,r=>sortKey(r,active.column),active.direction,r=>sortKey(r,active.column,true)):real;
  const pages=pageSize?Math.max(1,Math.ceil(ordered.length/pageSize)):1;
  const current=page.key===resetKey?Math.min(page.index,pages-1):0;
  const visible=pageSize?ordered.slice(current*pageSize,(current+1)*pageSize):ordered;
  const toggle=(column:number)=>{
    setSort({column,direction:active?.column===column&&active.direction==="asc"?"desc":"asc",key:resetKey});
    setPage({index:0,key:resetKey});
  };
  const decorated=head&&cloneElement(head,{},headings.map((tr,ri)=>cloneElement(tr,{key:ri},
    cells(tr).map((th,i)=>{
      const selected=active?.column===i,dir=selected?active.direction:undefined;
      const label=plain(th.props.children).trim();
      return cloneElement(th,{key:i,scope:"col","aria-sort":dir==="asc"?"ascending":dir==="desc"?"descending":"none"},
        <button type="button" className="table-sort-button" onClick={()=>toggle(i)} title={`Sort by ${label}`} aria-label={`Sort by ${label} ${dir==="asc"?"descending":"ascending"}`}>
          <span>{th.props.children}</span><span className={`table-sort-indicator${selected?" selected":""}`} aria-hidden="true">{dir==="asc"?"▲":dir==="desc"?"▼":"↕"}</span>
        </button>);
    }))));
  return <>
    <table {...props}>{nodes.map(n=>n===head?decorated:n===body?cloneElement(body,{},[...visible,...(!real.length?placeholder:[])]):n)}</table>
    {pageSize&&ordered.length>pageSize&&<div className="health-pagination sortable-pagination">
      <span>{current*pageSize+1}–{Math.min(ordered.length,(current+1)*pageSize)} of {ordered.length}</span>
      <button className="graph-button" disabled={current===0} onClick={()=>setPage({index:current-1,key:resetKey})}>Previous</button>
      <button className="graph-button" disabled={current>=pages-1} onClick={()=>setPage({index:current+1,key:resetKey})}>Next</button>
    </div>}
  </>;
}
