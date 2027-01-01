const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const ts=require("typescript");
const source=path.join(__dirname,"../src");
const mod={exports:{}};
new Function("module","exports",ts.transpileModule(fs.readFileSync(path.join(source,"tableSort.ts"),"utf8"),{
  compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020}
}).outputText)(mod,mod.exports);
const {sortedRows}=mod.exports;
test("sort numbers, dates and percentages numerically, unknown last in both directions",()=>{
  const vals=[10,null,2,0,undefined,NaN,1];
  assert.deepEqual(sortedRows(vals,x=>x,"asc"),[0,1,2,10,null,undefined,NaN]);
  assert.deepEqual(sortedRows(vals,x=>x,"desc"),[10,2,1,0,null,undefined,NaN]);
  const dates=[Date.parse("2026-01-02"),Date.parse("2025-12-31")];
  assert.deepEqual(sortedRows(dates,x=>x,"asc"),dates.slice().reverse());
});
test("natural string sorting, stable ties, boolean and secondary raw values",()=>{
  assert.deepEqual(sortedRows(["zigbee.12","zigbee.2","zigbee.1"],x=>x,"asc"),["zigbee.1","zigbee.2","zigbee.12"]);
  const rows=[{a:1,b:30,id:"x"},{a:1,b:5,id:"y"},{a:1,b:5,id:"z"}];
  assert.deepEqual(sortedRows(rows,x=>x.a,"asc",x=>x.b).map(x=>x.id),["y","z","x"]);
  assert.deepEqual(sortedRows([true,null,false],x=>x,"asc"),[false,true,null]);
});
test("all dashboard tables use shared sorting and annotate data cells",()=>{
  let count=0;
  for(const name of fs.readdirSync(source).filter(n=>n.endsWith(".tsx")&&n!=="SortableTable.tsx")){
    const code=fs.readFileSync(path.join(source,name),"utf8");
    const ast=ts.createSourceFile(name,code,ts.ScriptTarget.Latest,true,ts.ScriptKind.TSX);
    function walk(node){
      if(ts.isJsxOpeningElement(node)||ts.isJsxSelfClosingElement(node)){
        const tag=node.tagName.getText(ast),attrs=node.attributes.properties.filter(ts.isJsxAttribute).map(a=>a.name.getText(ast));
        assert.notEqual(tag,"table",name+" contains unsortable table");
        if(tag==="SortableTable")count++;
        if(tag==="td"&&!attrs.includes("colSpan"))assert.ok(attrs.includes("data-sort-value"),name+" cell needs a raw sort value");
      }
      ts.forEachChild(node,walk);
    }
    walk(ast);
  }
  assert.equal(count,25);
});
test("fragment columns render every sortable header and matching cells",()=>{
  const React=require("react");
  const {renderToStaticMarkup}=require("react-dom/server");
  const tableMod={exports:{}};
  const sourceCode=ts.transpileModule(fs.readFileSync(path.join(source,"SortableTable.tsx"),"utf8"),{
    compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020,jsx:ts.JsxEmit.ReactJSX}
  }).outputText;
  new Function("module","exports","require",sourceCode)(tableMod,tableMod.exports,n=>n==="./tableSort"?mod.exports:require(n));
  const h=React.createElement,Table=tableMod.exports.default;
  const html=renderToStaticMarkup(h(Table,null,
    h("thead",null,h("tr",null,h("th",null,"Device"),h(React.Fragment,null,h("th",null,"Source"),h("th",null,"Destination")),h("th",null,"Last seen"))),
    h("tbody",null,h("tr",null,h("td",{"data-sort-value":"A"},"A"),h(React.Fragment,null,h("td",{"data-sort-value":10},"10"),h("td",{"data-sort-value":2},"2")),h("td",{"data-sort-value":100},"00:01")))));
  assert.equal((html.match(/<th /g)||[]).length,4);
  assert.equal((html.match(/class="table-sort-button"/g)||[]).length,4);
  assert.equal((html.match(/<td /g)||[]).length,4);
  for(const name of ["Device","Source","Destination","Last seen"])assert.ok(html.includes('aria-label="Sort by '+name+' ascending"'));
});
