const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const ts=require("typescript");
// Test the production pure TypeScript functions without adding a test runner.
const mod={exports:{}};
new Function("module","exports",ts.transpileModule(fs.readFileSync(path.join(__dirname,"../src/healthCorrelation.ts"),"utf8"),{
  compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020}
}).outputText)(mod,mod.exports);
const {pairsFor,summarize}=mod.exports;
const measure=(pct)=>({packets:10,length_packets:10,airtime_ms:pct*300,utilization_pct:pct});
const channel=(i,pct,extra={})=>({...measure(pct),timestamp:i*30,duration_seconds:30,full_bucket:true,length_coverage_complete:true,unattributed:measure(0),...extra});
const health=(i,repeat,eligible=20,own=.2,extra={})=>({timestamp:i*30,suspected_retries:repeat,retry_eligible:eligible,
  hop_changes:repeat,hop_comparisons:eligible,advertised_changes:repeat,advertised_comparisons:eligible,
  airtime:measure(own),...extra});
test("timestamp-matched channel, other and own contributions",()=>{
  const c=[channel(2,3),channel(1,1),channel(3,5)];
  const p=[health(1,1),health(2,5),health(3,8)];
  for(const [kind,x] of [["channel",[1,3,5]],["other",[.8,2.8,4.8]],["own",[.2,.2,.2]]]){
    assert.deepEqual(pairsFor(c,p,"retry",kind,20,5).map(p=>p.x),x);
  }
  assert.deepEqual(pairsFor(c,p,"retry","channel",20,5).map(p=>p.y),[5,25,40]);
});
test("exclude partial intervals, missing lengths, missing or insufficient health evidence",()=>{
  const c=[channel(0,1,{full_bucket:false}),channel(1,1,{length_coverage_complete:false}),
    channel(2,1),channel(3,1),channel(4,1),channel(5,1,{packets:0}),channel(6,1,{utilization_pct:null}),channel(7,1)];
  const p=[health(0,5),health(1,5),health(2,1,1),health(3,0,0),health(4,0,20),
    health(5,5),health(6,5),health(7,5,20,.2,{airtime:undefined}),health(8,5)];
  assert.deepEqual(pairsFor(c,p,"retry","channel",20,5).map(p=>p.timestamp),[120]);
  assert.equal(pairsFor(c,p,"retry","channel",20,5)[0].y,0);
});
test("independent route rates and sample minimum",()=>{
  const c=[channel(1,1)];
  const p=[health(1,10,20,.2,{hop_changes:1,hop_comparisons:4,advertised_changes:2,advertised_comparisons:8})];
  assert.equal(pairsFor(c,p,"hop","channel",20,5).length,0);
  assert.equal(pairsFor(c,p,"hop","channel",20,1)[0].y,25);
  assert.equal(pairsFor(c,p,"advertised","channel",20,5)[0].y,25);
});
test("Pearson uses rates, not counts; handles positive and negative variation",()=>{
  const c=[1,2,3,4,5].map(i=>channel(i,i));
  const p=[1,2,3,4,5].map(i=>health(i,i,20));
  const pos=summarize(pairsFor(c,p,"retry","channel",20,5),3);
  assert.ok(Math.abs(pos.r-1)<1e-12);
  assert.equal(pos.n,5);
  const neg=summarize(pairsFor(c,p.map((_,i)=>health(i+1,5-i,20)),"retry","channel",20,5),3);
  assert.ok(Math.abs(neg.r+1)<1e-12);
});
test("high / low rates weight each bucket by its denominator; threshold inclusive",()=>{
  const pairs=[{x:1,y:50,numerator:1,denominator:2},{x:1.9,y:0,numerator:0,denominator:98},
    {x:2,y:100,numerator:5,denominator:5},{x:3,y:0,numerator:0,denominator:5}];
  const s=summarize(pairs,2);
  assert.deepEqual(s.low,{n:2,numerator:1,denominator:100,rate:1});
  assert.deepEqual(s.high,{n:2,numerator:5,denominator:10,rate:50});
  assert.equal(s.r,null);
  assert.equal(summarize(pairs,100).high.rate,null);
});
test("constant exposure or outcome is N/A (including fractional floating point)",()=>{
  const rows=Array.from({length:7},(_,i)=>({x:.1,y:i,numerator:i,denominator:20}));
  assert.equal(summarize(rows,5).reason,"No variation");
  assert.equal(summarize(rows.map((p,i)=>({...p,x:i,y:.1})),5).r,null);
});

test("impossible channel occupancy is shown in raw history but not correlated",()=>{
  const c=[channel(1,110),channel(2,100)];
  const p=[health(1,2),health(2,2)];
  assert.deepEqual(pairsFor(c,p,"retry","channel",20,5).map(p=>p.timestamp),[60]);
});
