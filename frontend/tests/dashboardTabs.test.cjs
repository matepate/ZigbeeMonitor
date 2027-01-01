const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const ts=require("typescript");
const React=require("react");
const {renderToStaticMarkup}=require("react-dom/server");
const source=path.join(__dirname,"../src");
function load(file,resolve=require){
  const mod={exports:{}};
  const js=ts.transpileModule(fs.readFileSync(path.join(source,file),"utf8"),{
    compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020,jsx:ts.JsxEmit.ReactJSX}
  }).outputText;
  new Function("module","exports","require",js)(mod,mod.exports,resolve);
  return mod.exports;
}
const nav=load("dashboardViews.ts");
const {DASHBOARD_GROUPS,VIEW_IDS,ANCHOR_VIEWS,parseDashboardHash,dashboardHash,createDashboardState,transitionDashboard,viewDomId,groupFor}=nav;
const tabs=load("DashboardTabs.tsx",n=>n==="./dashboardViews"?nav:n==="echarts"?{getInstanceByDom:()=>undefined}:n==="react"?{...React,useLayoutEffect:()=>{}}:require(n));

test("six sections and sixteen distinct views with all original anchors",()=>{
  assert.equal(DASHBOARD_GROUPS.length,6);
  assert.equal(VIEW_IDS.length,16);
  assert.equal(new Set(VIEW_IDS).size,16);
  for(const view of VIEW_IDS){
    assert.deepEqual(parseDashboardHash(dashboardHash(view)),{view});
    assert.ok(DASHBOARD_GROUPS.some(g=>g.id===groupFor(view)));
  }
  for(const [anchor,view] of Object.entries(ANCHOR_VIEWS)){
    assert.deepEqual(parseDashboardHash("#"+anchor),{view,anchor});
    assert.equal(dashboardHash(view,anchor),"#"+anchor);
  }
  assert.deepEqual(parseDashboardHash("#device-history"),{view:"devices/history",anchor:"device-history"});
  assert.deepEqual(parseDashboardHash("#health-trends"),{view:"networks/health",anchor:"health-trends"});
  for(const invalid of ["","#no-such-tab","#__proto__","#%XX"]){
    assert.deepEqual(parseDashboardHash(invalid),{view:"overview"});
  }
});

test("navigation remembers last subtab and only visits destinations that were opened",()=>{
  let state=createDashboardState("");
  assert.deepEqual([...state.visited],["overview"]);
  state=transitionDashboard(state,{view:"traffic/patterns"});
  state=transitionDashboard(state,{view:"networks/routing"});
  state=transitionDashboard(state,{view:"devices/history",anchor:"device-history"});
  state=transitionDashboard(state,{view:"traffic/patterns"});
  assert.equal(state.location.view,"traffic/patterns");
  assert.equal(state.lastViews.traffic,"traffic/patterns");
  assert.equal(state.lastViews.networks,"networks/routing");
  assert.equal(state.lastViews.devices,"devices/history");
  assert.deepEqual([...state.visited],["overview","traffic/patterns","networks/routing","devices/history"]);
  assert.equal(state.location.revision,4);
  const old=state;
  state=transitionDashboard(state,{view:"alerts/active"});
  assert.ok(!old.visited.has("alerts/active"));
  assert.ok(state.visited.has("alerts/active"));
  assert.equal(createDashboardState("#storage-usage").location.view,"system/storage");
});

test("pane rendering is lazy, hides previously visited views without unmounting and supplies activity correctly",()=>{
  const h=React.createElement;
  function Probe({view}){
    return h("span",{"data-probe":view,"data-active":String(tabs.useViewActive())},view);
  }
  const views=Object.fromEntries(VIEW_IDS.map(view=>[view,h(Probe,{view})]));
  let state=createDashboardState("#traffic/history");
  const render=()=>renderToStaticMarkup(h(tabs.DashboardPanes,{tabs:{...state,navigate:()=>{}},views}));
  let markup=render();
  assert.equal((markup.match(/data-probe=/g)||[]).length,1);
  assert.ok(markup.includes('data-probe="traffic/history" data-active="true"'));
  state=transitionDashboard(state,{view:"networks/routing"});
  markup=render();
  assert.equal((markup.match(/data-probe=/g)||[]).length,2);
  assert.ok(markup.includes('data-probe="traffic/history" data-active="false"'));
  assert.ok(markup.includes('data-probe="networks/routing" data-active="true"'));
  assert.ok(!markup.includes('data-probe="devices/history"'));
  for(const view of VIEW_IDS)assert.ok(markup.includes('id="'+viewDomId(view)+'"'));
  assert.equal((markup.match(/data-active="true"/g)||[]).length,1);
});

test("tab navigation exposes selected role, keyboard focus, active incident badge and controls",()=>{
  const state=createDashboardState("#traffic/patterns");
  const html=renderToStaticMarkup(React.createElement(tabs.DashboardNavigation,{tabs:{...state,navigate:()=>{}},activeAlerts:3}));
  assert.equal((html.match(/role="tab"/g)||[]).length,10); // Six groups, four traffic subviews.
  assert.equal((html.match(/aria-selected="true"/g)||[]).length,2);
  assert.ok(html.includes('aria-controls="dashboard-group-traffic" aria-selected="true" tabindex="0"'));
  assert.ok(html.includes('aria-controls="dashboard-view-traffic-patterns" aria-selected="true" tabindex="0"'));
  assert.ok(html.includes('aria-label="3 active incidents"'));
  assert.ok(html.includes('aria-controls="dashboard-view-traffic-history"'));
});

test("App maps each original panel exactly once to the agreed destination",()=>{
  const code=fs.readFileSync(path.join(source,"App.tsx"),"utf8");
  const ast=ts.createSourceFile("App.tsx",code,ts.ScriptTarget.Latest,true,ts.ScriptKind.TSX);
  let map;
  function walk(node){
    if(ts.isVariableDeclaration(node)&&node.name.getText(ast)==="views"&&ts.isObjectLiteralExpression(node.initializer))map=node.initializer;
    ts.forEachChild(node,walk);
  }
  walk(ast);assert.ok(map);
  const entries=Object.fromEntries(map.properties.map(p=>[p.name.text,p.initializer.getText(ast)]));
  assert.deepEqual(Object.keys(entries).sort(),[...VIEW_IDS].sort());
  const expected={
    "traffic/live":["channel-airtime","most-active-devices"],
    "traffic/history":["TrafficHistory","ActivityHistory"],
    "traffic/patterns":["TrafficPatterns"],
    "traffic/packets":["recent-packets"],
    "networks/health":["known-networks","NetworkHealth"],
    "networks/routing":["RoutingTopology"],
    "networks/communication":["CommunicationGraph"],
    "devices/battery":["DeviceMonitor"],
    "devices/history":["DeviceHistory"],
    "devices/messages":["DeviceMessages"],
    "devices/foreign":["ForeignDevices"],
    "alerts/active":["NetworkAlerts"],
    "alerts/history":["AlertHistory"],
    "system/capture":["capture-diagnostics"],
    "system/storage":["StoragePanel"],
  };
  for(const [view,components] of Object.entries(expected))for(const component of components){
    const tag=component.includes("-")?'id="'+component+'"':"<"+component+" ";
    assert.ok(entries[view].includes(tag),view+" missing "+component);
    assert.equal(Object.values(entries).filter(v=>v.includes(tag)).length,1,component+" duplicated");
  }
  assert.match(code,/navigate\("devices\/history","device-history"\)/);
  assert.match(code,/navigate\("devices\/messages","device-messages"\)/);
  assert.match(code,/useAlertMonitor\(API\)/);
});

test("expensive component fetch effects have visibility guards and clean up",()=>{
  const files=["TrafficHistory.tsx","ActivityHistory.tsx","TrafficPatterns.tsx","AlertHistory.tsx","NetworkHealth.tsx","DeviceHistory.tsx","RoutingTopology.tsx","CommunicationGraph.tsx","DeviceMessages.tsx","MonitoringPanels.tsx","ForeignDevices.tsx"];
  for(const file of files){
    const code=fs.readFileSync(path.join(source,file),"utf8");
    const ast=ts.createSourceFile(file,code,ts.ScriptTarget.Latest,true,ts.ScriptKind.TSX);
    let count=0;
    function walk(node){
      if(ts.isCallExpression(node)&&node.expression.getText(ast)==="fetch"){
        count++;
        let effect=node.parent;
        while(effect&&!(ts.isCallExpression(effect)&&effect.expression.getText(ast)==="useEffect"))effect=effect.parent;
        assert.ok(effect,file+" fetch outside effect");
        const body=effect.arguments[0].getText(ast),deps=effect.arguments[1].getText(ast);
        const guard=/if\(!(active|enabled)\)return;/.exec(body);
        assert.ok(guard,file+" missing activity guard");
        assert.ok(new RegExp("\\b"+guard[1]+"\\b").test(deps),file+" missing visibility dependency");
        assert.match(body,/AbortController/);
        assert.match(body,/\.abort\(\)/);
      }
      ts.forEachChild(node,walk);
    }
    walk(ast);assert.ok(count>0,file+" no fetch checked");
  }
});
