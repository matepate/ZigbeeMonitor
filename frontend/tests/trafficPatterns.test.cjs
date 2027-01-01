const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const ts=require("typescript");
const React=require("react");
const {renderToStaticMarkup}=require("react-dom/server");
const moduleUnderTest={exports:{}};
const src=fs.readFileSync(path.join(__dirname,"../src/TrafficPatterns.tsx"),"utf8");
const out=ts.transpileModule(src,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020,jsx:ts.JsxEmit.ReactJSX}}).outputText;
new Function("module","exports","require",out)(moduleUnderTest,moduleUnderTest.exports,n=>{
    if(n==="./SortableTable")return ()=>null;
    if(n==="./DashboardTabs")return {useViewActive:()=>true};
    if(n==="./HistoricalControls")return {fmt:(n)=>n==null?"—":String(n),duration:(n)=>String(n)+" s"};
    return require(n);
});
const {Heatmap}=moduleUnderTest.exports;
test("calendar renders all cells and distinguishes zero, missing, overlapping",()=>{
    const cells=Array.from({length:168},(_,i)=>({weekday:Math.floor(i/24),hour:i%24,
        requested_seconds:3600,coverage_seconds:0,packets:null,packets_per_hour:null,overlapping_sessions:false}));
    Object.assign(cells[0],{coverage_seconds:3600,packets:0,packets_per_hour:0});
    Object.assign(cells[1],{coverage_seconds:3600,packets:50,overlapping_sessions:true});
    Object.assign(cells[2],{coverage_seconds:1800,packets:2000,packets_per_hour:4000});
    const render=metric=>renderToStaticMarkup(React.createElement(Heatmap,{cells,metric,kind:"matrix"}));
    const rate=render("rate");
    assert.equal((rate.match(/role="img"/g)||[]).length,168);
    assert.ok(rate.includes('pattern-cell pattern-zero'));
    assert.ok(rate.includes('pattern-cell pattern-missing'));
    assert.ok(rate.includes('pattern-cell pattern-overlap'));
    assert.ok(rate.includes('Mon 02:00 · 2000 frames · 4000 frames/covered h'));
    assert.ok(!render("count").includes('pattern-cell pattern-overlap'));
    assert.ok(!render("coverage").includes('pattern-cell pattern-missing'));
    assert.ok(rate.includes('pattern-matrix'));
});
