import {createContext,useCallback,useContext,useEffect,useLayoutEffect,useRef,useState,type KeyboardEvent,type ReactNode} from "react";
import {getInstanceByDom} from "echarts";
import {DASHBOARD_GROUPS,createDashboardState,transitionDashboard,dashboardHash,groupDomId,groupFor,groupTabId,parseDashboardHash,viewDomId,viewTabId,type Destination,type GroupId,type ViewId} from "./dashboardViews";

/** A visited view stays mounted to preserve controls, expanded details, table
 * sorting and chart selections. Only the visible view may query its history. */
const ViewActiveContext=createContext(true);
export const useViewActive=()=>useContext(ViewActiveContext);

export function useDashboardTabs(){
  const [state,setState]=useState(()=>createDashboardState(window.location.hash));
  const stateRef=useRef(state);
  const apply=useCallback((target:Destination)=>{
    const next=transitionDashboard(stateRef.current,target);
    stateRef.current=next;
    setState(next);
  },[]);
  const navigate=useCallback((view:ViewId,anchor?:string)=>{
    const hash=dashboardHash(view,anchor);
    const target=parseDashboardHash(hash);
    if(window.location.hash!==hash)window.history.pushState(null,"",hash);
    // Explicit drill-downs to the same pane may still need to scroll.
    if(stateRef.current.location.view!==target.view||stateRef.current.location.anchor!==target.anchor||anchor)apply(target);
  },[apply]);
  useEffect(()=>{
    const sync=()=>{
      const next=parseDashboardHash(window.location.hash),current=stateRef.current.location;
      if(next.view!==current.view||next.anchor!==current.anchor)apply(next);
    };
    window.addEventListener("popstate",sync);window.addEventListener("hashchange",sync);
    return()=>{window.removeEventListener("popstate",sync);window.removeEventListener("hashchange",sync);};
  },[apply]);
  return {...state,navigate};
}
type TabsState=ReturnType<typeof useDashboardTabs>;

function tabKeys(e:KeyboardEvent<HTMLDivElement>){
  if(!["ArrowLeft","ArrowRight","Home","End"].includes(e.key))return;
  const tabs=Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const index=tabs.indexOf(e.target as HTMLButtonElement);
  if(index<0||!tabs.length)return;
  e.preventDefault();
  const next=e.key==="Home"?0:e.key==="End"?tabs.length-1:(index+(e.key==="ArrowRight"?1:-1)+tabs.length)%tabs.length;
  tabs[next].focus();tabs[next].click();
}
export function DashboardNavigation({tabs,activeAlerts}:{tabs:TabsState;activeAlerts:number|null}){
  const current=tabs.location.view,group=groupFor(current);
  const definition=DASHBOARD_GROUPS.find(g=>g.id===group)!;
  return <nav className="dashboard-navigation" aria-label="Dashboard navigation">
    <div className="dashboard-primary-tabs" role="tablist" aria-label="Dashboard sections" onKeyDown={tabKeys}>
      {DASHBOARD_GROUPS.map(g=><button type="button" className="dashboard-tab" role="tab" id={groupTabId(g.id)} key={g.id}
        aria-controls={groupDomId(g.id)} aria-selected={g.id===group} tabIndex={g.id===group?0:-1}
        onClick={()=>tabs.navigate(tabs.lastViews[g.id])}>
        {g.label}{g.id==="alerts"&&activeAlerts!==null&&activeAlerts>0&&<span className="dashboard-alert-count" aria-label={activeAlerts+" active incidents"}>{activeAlerts}</span>}
      </button>)}
    </div>
    {definition.views.length>1&&<div className="dashboard-secondary-tabs" role="tablist" aria-label={definition.label+" views"} onKeyDown={tabKeys}>
      {definition.views.map(v=><button type="button" key={v.id} role="tab" className="dashboard-subtab" id={viewTabId(v.id)} aria-controls={viewDomId(v.id)}
        aria-selected={v.id===current} tabIndex={v.id===current?0:-1} onClick={()=>tabs.navigate(v.id)}>{v.label}</button>)}
    </div>}
  </nav>;
}

export function DashboardPanes({tabs,views}:{tabs:TabsState;views:Record<ViewId,ReactNode>}){
  const {view,anchor,revision}=tabs.location,group=groupFor(view);
  useLayoutEffect(()=>{
    // ECharts measures hidden containers at zero width; reflow the actual
    // visible chart instances after layout without destroying zoom/selection.
    const frame=window.requestAnimationFrame(()=>{
      const pane=document.getElementById(viewDomId(view));
      if(!pane)return;
      pane.querySelectorAll<HTMLElement>("[_echarts_instance_]").forEach(node=>{
        if(node.clientWidth>0)try{getInstanceByDom(node)?.resize()}catch{/* chart disposed during update */}
      });
      window.dispatchEvent(new Event("resize"));
      const target=anchor?document.getElementById(anchor):null;
      if(target&&pane.contains(target))target.scrollIntoView({block:"start"});
      else if(revision>0)window.scrollTo({top:0,behavior:"auto"});
    });
    return()=>window.cancelAnimationFrame(frame);
  },[view,anchor,revision]);
  return <div className="dashboard-panes">
    {DASHBOARD_GROUPS.map(g=><section className="dashboard-group" key={g.id} id={groupDomId(g.id)} role="tabpanel"
      aria-labelledby={groupTabId(g.id)} hidden={g.id!==group}>
      {g.views.map(v=><div key={v.id} id={viewDomId(v.id)} data-view={v.id} className="dashboard-view"
        role={g.views.length>1?"tabpanel":undefined} aria-labelledby={g.views.length>1?viewTabId(v.id):undefined} hidden={v.id!==view}>
        {tabs.visited.has(v.id)&&<ViewActiveContext.Provider value={v.id===view}>{views[v.id]}</ViewActiveContext.Provider>}
      </div>)}
    </section>)}
  </div>;
}
