/** Stable dashboard destinations. Original panel anchors remain valid deep links. */
export const DASHBOARD_GROUPS = [
  {id:"overview",label:"Overview",views:[{id:"overview",label:"Overview"}]},
  {id:"traffic",label:"Traffic",views:[
    {id:"traffic/live",label:"Live traffic"},
    {id:"traffic/history",label:"History"},
    {id:"traffic/patterns",label:"Top talkers & heatmaps"},
    {id:"traffic/packets",label:"Recent packets"},
  ]},
  {id:"networks",label:"Networks",views:[
    {id:"networks/health",label:"Health"},
    {id:"networks/routing",label:"Routing topology"},
    {id:"networks/communication",label:"Communication graph"},
  ]},
  {id:"devices",label:"Devices",views:[
    {id:"devices/battery",label:"Battery & activity"},
    {id:"devices/history",label:"Device history"},
    {id:"devices/messages",label:"Device messages"},
    {id:"devices/foreign",label:"Foreign devices"},
  ]},
  {id:"alerts",label:"Alerts",views:[
    {id:"alerts/active",label:"Active alerts"},
    {id:"alerts/history",label:"Incident history"},
  ]},
  {id:"system",label:"System",views:[
    {id:"system/capture",label:"Capture & diagnostics"},
    {id:"system/storage",label:"Storage & retention"},
  ]},
] as const;
export type GroupId=typeof DASHBOARD_GROUPS[number]["id"];
export type ViewId=typeof DASHBOARD_GROUPS[number]["views"][number]["id"];
export type Destination={view:ViewId;anchor?:string};
export const VIEW_IDS:ViewId[]=DASHBOARD_GROUPS.flatMap(g=>g.views.map(v=>v.id));
export const DEFAULT_VIEWS=Object.fromEntries(DASHBOARD_GROUPS.map(g=>[g.id,g.views[0].id])) as Record<GroupId,ViewId>;
export const ANCHOR_VIEWS:Readonly<Record<string,ViewId>>={
  "traffic-history":"traffic/history","historical-activity":"traffic/history","historical-traffic-patterns":"traffic/patterns",
  "channel-airtime":"traffic/live","most-active-devices":"traffic/live","recent-packets":"traffic/packets",
  "known-networks":"networks/health","network-health":"networks/health","health-trends":"networks/health",
  "routing-topology":"networks/routing","communication-graph":"networks/communication",
  "device-monitoring":"devices/battery","device-history":"devices/history","device-messages":"devices/messages","foreign-devices":"devices/foreign",
  "network-alerts":"alerts/active","alert-history":"alerts/history","capture-diagnostics":"system/capture","storage-usage":"system/storage",
};
export const groupFor=(view:ViewId):GroupId=>view.split("/")[0] as GroupId;
export const viewDomId=(view:ViewId)=>"dashboard-view-"+view.replace("/","-");
export const groupDomId=(group:GroupId)=>"dashboard-group-"+group;
export const viewTabId=(view:ViewId)=>"dashboard-tab-"+view.replace("/","-");
export const groupTabId=(group:GroupId)=>"dashboard-tab-group-"+group;
export function parseDashboardHash(hash:string):Destination{
  let key=hash.replace(/^#/,"");
  try{key=decodeURIComponent(key)}catch{return {view:"overview"}}
  if(VIEW_IDS.includes(key as ViewId))return {view:key as ViewId};
  if(Object.prototype.hasOwnProperty.call(ANCHOR_VIEWS,key))return {view:ANCHOR_VIEWS[key],anchor:key};
  if(Object.prototype.hasOwnProperty.call(DEFAULT_VIEWS,key))return {view:DEFAULT_VIEWS[key as GroupId]};
  return {view:"overview"};
}
export function dashboardHash(view:ViewId,anchor?:string){
  return "#"+(anchor&&ANCHOR_VIEWS[anchor]===view?anchor:view);
}

export type DashboardState={
  location:Destination&{revision:number};
  visited:ReadonlySet<ViewId>;
  lastViews:Record<GroupId,ViewId>;
};
export function createDashboardState(hash:string):DashboardState{
  const location={...parseDashboardHash(hash),revision:0};
  return {location,visited:new Set([location.view]),lastViews:{...DEFAULT_VIEWS,[groupFor(location.view)]:location.view}};
}
export function transitionDashboard(state:DashboardState,target:Destination):DashboardState{
  const group=groupFor(target.view);
  return {location:{...target,revision:state.location.revision+1},
    visited:state.visited.has(target.view)?state.visited:new Set([...state.visited,target.view]),
    lastViews:state.lastViews[group]===target.view?state.lastViews:{...state.lastViews,[group]:target.view}};
}
