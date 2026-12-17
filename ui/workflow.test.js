"use strict";
// Test-only fixture: VM exposes closure internals; production has no mock API or fallback.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const UI = __dirname;
const source = fs.readFileSync(path.join(UI, "app.js"), "utf8");
const html = fs.readFileSync(path.join(UI, "index.html"), "utf8");
const ORIGINAL_IDS = ["nav","page-scan","page-verify","page-host","page-logs","page-report","page-repair","page-ops","targets","workers","timeout","service","swVerify","btnScan","scanBody","scanStats","pocTarget","pocService","pocCmd","pocConns","pocDelay","pocCallback","rceAutoRead","btnPoc","pocTrace","reqText","respText","consoleOut","cmdInput","btnRun","btnHost","assessVer","btnAssess","binPath","btnBinary","logDir1","logDir2","btnLogs","btnLogsAuto","btnSampleLogs","logBody","outDir","btnReport","btnOpenDir","btnRepairDetect","btnCopyNet","btnCopyPatch","btnGoScan","opsMode","opsHost","opsPort","opsService","opsUser","opsPass","opsRole","opsSSL","opsSSLVerify","btnOpsConnect","opsWorkspace","opsNav","opsSqlInput","opsAllowWrite","btnOpsRunSql","opsFilePath","btnOpsFileList","btnOpsFileRead","btnOpsFileDownload","consentModal","btnConsent"];

function fixture({ confirm = true, replies = [], fail = false } = {}) {
  const elements = new Map();
  const lists = new Map();
  function element(key = "") {
    return {
      id: key.replace(/^#/, ""), value: "", textContent: "", innerHTML: "", hidden: false,
      disabled: false, checked: false, dataset: {}, style: {}, children: [], attributes: {}, events: {},
      classList: { toggle() {}, add() {}, remove() {} },
      querySelector(sel) { return get(key + " " + sel); }, querySelectorAll() { return []; },
      appendChild(child) { this.children.push(child); }, insertAdjacentHTML(_, s) { this.innerHTML += s; },
      addEventListener(type, fn) { this.events[type] = fn; }, remove() {}, focus() {}, scrollIntoView() {}, select() {}, checkValidity() { return true; },
      setAttribute(k,v) { this.attributes[k] = v; }, getAttribute(k) { return this.attributes[k] || "false"; },
    };
  }
  function get(key) { if (!elements.has(key)) elements.set(key, element(key)); return elements.get(key); }
  const document = { querySelector: get, querySelectorAll: sel => lists.get(sel) || [], getElementById: id => get("#" + id), createElement: () => element(), addEventListener() {}, body: element("body"), documentElement: element("html") };
  const calls = [], confirmations = [];
  const context = vm.createContext({ document, URL, TextDecoder, TextEncoder, Blob,
    navigator: { clipboard: { writeText: async () => {} } }, performance: { now: () => 0 },
    requestAnimationFrame: fn => fn(500), setTimeout: () => 0, clearTimeout() {},
    window: { confirm(message) { confirmations.push(message); return confirm; }, matchMedia: () => ({matches:true}) },
    fetch: async (url, options = {}) => {
      calls.push({url, body: options.body ? JSON.parse(options.body) : null});
      if (fail) throw Error("fixture offline");
      const data = replies.shift() || {ok:true, result:{}, stats:{}, hits:[], sessions:[]};
      return {ok:true, status:200, json:async () => data};
    },
  });
  const exports = "state, VERDICT, ASSESS, switchPage, doScan, doVerify, runCmd, autoFillHostFromContext, autoFillLogsFromContext, doRepairDetect, opsOnEnter, opsConnect, opsSwitchTab, opsLoadTab, opsRunSql, opsFileAction, opsSetSessions, updateScanStats, renderBinaryResult, renderVerify, refreshReportStats, doLogs, doReport, stream, init, bindEvents";
  const instrumented = source.replace('document.addEventListener("DOMContentLoaded", init);', "globalThis.app = {" + exports + "};");
  vm.runInContext(instrumented, context);
  const app = context.app;
  app.state.consent = {signed:true};
  get("#pocTarget").value = "db.example.test:1521";
  get("#pocService").value = "FREEXDB";
  get("#pocCmd").value = "id";
  get("#opsMode").value = "rce";
  get("#opsHost").value = "db.example.test";
  get("#opsService").value = "FREEXDB";
  return {app, get, calls, confirmations, context, lists};
}

// Browser integration: load index.html with a test runner and replace window.fetch BEFORE app.js.
// Every unknown endpoint must throw; never use a production fallback or contact a real target.
if (!process.argv.includes("--serve")) {
test("backend sample counts block relative demo logs from real reports", async () => {
  const f = fixture({replies:[{ok:true,hits:[{file:"sample-demo.log",level:"high"}],stats:{files:1,hits:1,sample_files:1,sample_hits:1}}]});
  f.get("#logDir1").value = "sample-demo.log";
  await f.app.doLogs();
  assert.equal(f.app.state.logSource,"sample");
  f.app.refreshReportStats();
  assert.equal(f.get('#reportStats [data-k="logs"]').textContent,"0");
  await f.app.doReport();
  assert.equal(f.calls.filter(c=>c.url==="/api/report").length,0);
});
test("clearing frontend results blocks reports until a complete rescan", async () => {
  const f = fixture(); f.app.bindEvents();
  f.app.state.scan = [{target:"old.invalid:1521",verdict:"FIXED"}];
  f.get("#btnClearTargets").events.click();
  await f.app.doReport();
  assert.equal(f.calls.length,0);
  assert.equal(f.app.state.scanOutOfSync,true);
  f.get("#targets").value = "new.invalid:1521";
  let first = true;
  f.context.fetch = async () => ({ok:true,body:{getReader:()=>({read:async()=>first ? (first=false,{value:new TextEncoder().encode('{"event":"done","stats":{"total":0}}\n'),done:false}) : {done:true},releaseLock(){}})}});
  await f.app.doScan();
  assert.equal(f.app.state.scanOutOfSync,false);
});
test("new verification clears previous target command evidence", async () => {
  const f = fixture({replies:[{ok:true,result:{target:"db.example.test:1521",mode:"rce",console_ready:false,trace:[]}}]});
  f.app.state.cmdlog = [{command:"old command",output:"old target evidence"}];
  f.get("#consoleOut").innerHTML = "old target evidence";
  await f.app.doVerify();
  assert.equal(f.app.state.cmdlog.length,0);
  assert.doesNotMatch(f.get("#consoleOut").innerHTML,/old target evidence/);
});
test("delayed SQL success or failure cannot replace another instance result", async () => {
  for (const failure of [false,true]) {
    const f = fixture();
    f.app.state.ops.sessionId = "old";
    f.app.state.ops.sessions = [{id:"old",mode:"native",host:"old.invalid"}];
    f.get("#opsSqlInput").value = "SELECT 1 FROM dual";
    let resolve, reject;
    f.context.fetch = () => new Promise((yes,no)=>{resolve=yes;reject=no;});
    const pending = f.app.opsRunSql();
    f.app.state.ops.sessionId = "new";
    f.get("#opsSqlResult").innerHTML = "new instance result";
    if (failure) reject(Error("old instance error"));
    else resolve({ok:true,json:async()=>({ok:true,kind:"query",columns:["N"],rows:[[1]],elapsed_ms:0})});
    await pending;
    assert.equal(f.get("#opsSqlResult").innerHTML,"new instance result");
  }
});
test("all original pages and control IDs remain unique and reachable", () => {
  for (const id of ORIGINAL_IDS) assert.equal((html.match(new RegExp('id="' + id + '"', "g")) || []).length, 1, id);
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
  assert.equal(ids.length, new Set(ids).size);
});
test("navigation across all seven pages makes zero requests", async () => {
  const f = fixture();
  f.app.state.verify = {target:"db.example.test:1521",console_ready:true};
  for (const page of ["verify","host","logs","report","repair","ops","scan"]) f.app.switchPage(page);
  await Promise.resolve();
  assert.equal(f.calls.length, 0);
});
test("context host fill is local only", async () => {
  const f = fixture();
  f.app.state.verify = {target:"127.0.0.1:1521",db_version:"23.26.3",console_ready:true};
  await f.app.autoFillHostFromContext();
  assert.equal(f.calls.length, 0);
  assert.equal(f.get("#assessVer").value, "23.26.3");
});
test("cancelled RCE sends nothing even with saved notice", async () => {
  const f = fixture({confirm:false});
  await f.app.doVerify();
  assert.equal(f.calls.length, 0);
  assert.match(f.confirmations[0], /db\.example\.test:1521/);
  assert.match(f.confirmations[0], /中断|退出/);
});
test("every RCE run confirms target and sends authorization without background calls", async () => {
  const result = {mode:"rce",target:"db.example.test:1521",console_ready:true,level:"bad",output:"fixture only",trace:[]};
  const f = fixture({replies:[{ok:true,result},{ok:true,result}]});
  await f.app.doVerify(); await f.app.doVerify();
  assert.equal(f.confirmations.length, 2);
  assert.deepEqual(f.calls.map(c=>c.url), ["/api/verify/rce","/api/verify/rce"]);
  assert.ok(f.calls.every(c=>c.body.authorized === true));
});
test("command execution confirms each run and includes authorized true", async () => {
  const f = fixture(); f.app.state.verify = {target:"db.example.test:1521",console_ready:true};
  f.get("#cmdInput").value = "id";
  await f.app.runCmd();
  assert.equal(f.confirmations.length, 1);
  assert.equal(f.calls[0].body.authorized, true);
});
test("automatic logs helper cannot fetch without explicit action", async () => {
  const f = fixture(); f.app.state.verify = {target:"db.example.test:1521",console_ready:true};
  await f.app.autoFillLogsFromContext(false);
  assert.equal(f.calls.length, 0);
});
test("remote log collection is cancelled safely or explicitly authorized", async () => {
  for (const confirm of [false,true]) {
    const f = fixture({confirm}); f.app.state.verify = {target:"db.example.test:1521",console_ready:true};
    await f.app.autoFillLogsFromContext(true);
    assert.equal(f.calls.length, confirm ? 1 : 0);
    if (confirm) assert.equal(f.calls[0].body.authorized, true);
  }
});
test("ops entry and tab navigation never auto-connect or auto-execute", async () => {
  const f = fixture(); f.app.state.verify = {target:"db.example.test:1521",console_ready:true};
  await f.app.opsOnEnter();
  f.app.state.ops.sessionId = "fixture";
  for (const tab of ["overview","sessions","performance","parameters","alertlog","files"]) f.app.opsSwitchTab(tab);
  assert.equal(f.calls.length, 0);
});
test("RCE ops connect confirms but does not chain overview query", async () => {
  const f = fixture({replies:[{ok:true,session:{id:"fixture",mode:"rce",target:"db.example.test:1521"}}]});
  f.app.state.verify = {target:"db.example.test:1521",console_ready:true};
  await f.app.opsConnect();
  assert.equal(f.confirmations.length, 1);
  assert.deepEqual(f.calls.map(c=>c.url), ["/api/ops/connect"]);
  assert.equal(f.calls[0].body.authorized,true);
});
test("version labels cannot claim confirmed vulnerability or completed repair", () => {
  const f = fixture();
  for (const map of [f.app.VERDICT,f.app.ASSESS]) {
    assert.equal(map.VULNERABLE[1], "版本受影响（待核验）");
    assert.equal(map.FIXED[1], "版本达到修复基线（待核验）");
  }
});
test("binary inconclusive has readable normal result and ignores misleading backend label", () => {
  const f = fixture();
  f.app.renderBinaryResult({verdict:"INCONCLUSIVE",verdict_text:"",elf:true,notes:[]});
  assert.match(f.get("#binResult").innerHTML, /无法判定/);
  f.app.renderBinaryResult({verdict:"FIXED",verdict_text:"已修复",elf:true,notes:[]});
  assert.match(f.get("#binResult").innerHTML, /版本达到修复基线（待核验）/);
});
test("entered items and distinct hosts are not database asset counts", () => {
  const f = fixture();
  f.get("#targets").value = "http://db.example.test:8080/a\nhttp://db.example.test:8080/b\ndb.example.test:1521\ndb2.example.test\ndb2.example.test";
  f.app.updateScanStats();
  assert.equal(f.get('#scanStats [data-k="entered"]').textContent,"5");
  assert.equal(f.get('#scanStats [data-k="hosts"]').textContent,"2");
  assert.match(html, /非资产数/);
});
test("sample log evidence is visible but excluded from report statistics and export", async () => {
  const f = fixture({replies:[{ok:true,hits:[{file:"C:/samples/demo.log",snippet:"fixture",level:"high"}],stats:{hits:1}}]});
  f.app.state.info.samples = "C:/samples";
  f.get("#logDir1").value = "C:/samples/demo.log";
  await f.app.doLogs(); f.app.refreshReportStats();
  assert.equal(f.get('#reportStats [data-k="logs"]').textContent,"0");
  await f.app.doReport();
  assert.equal(f.calls.filter(c=>c.url==="/api/report").length, 0);
});
test("UI error paths restore enabled actions without claiming success", async () => {
  const f = fixture({fail:true});
  await f.app.doVerify();
  assert.equal(f.get("#btnPoc").disabled,false);
  assert.equal(f.app.state.busy,false);
  assert.match(f.get("#pocBanner .banner-t").textContent,/失败/);
});
test("static preview is isolated, no network or production fixture fallback", () => {
  const preview = fs.readFileSync(path.join(UI,"preview.html"),"utf8");
  assert.match(preview, /浅色专业/); assert.match(preview,/深色安全/); assert.match(preview,/简洁引导/);
  assert.match(preview,/演示.*不计统计/); assert.match(preview,/待选择/);
  assert.doesNotMatch(preview, /fetch\s*\(|https?:\/\/|src="app.js"/);
  assert.doesNotMatch(source,/mockApi|fixture|demoResult/);
});

test("theme and workflow controls bind actual navigation without requests", () => {
  const f = fixture();
  const theme = f.get("#testTheme"); theme.dataset.design = "dark";
  const flow = f.get("#testFlow"); flow.dataset.flow = "logs";
  f.lists.set('[data-design]', [theme]);
  f.lists.set('[data-flow]', [flow]);
  f.app.bindEvents();
  assert.equal(typeof theme.events.click, "function");
  theme.events.click();
  assert.equal(f.context.document.documentElement.dataset.theme, "dark");
  flow.events.click();
  assert.equal(f.app.state.page,"logs");
  assert.equal(f.calls.length,0);
  assert.equal(typeof f.get("#btnNextStep").events.click,"function");
  assert.equal(typeof f.get("#btnConsentClose").events.click,"function");
});
test("repair local evaluation uses conservative labels with no requests", () => {
  const f = fixture();
  f.app.state.scan = [{target:"a",verdict:"VULNERABLE"},{target:"b",verdict:"FIXED"},{target:"c",verdict:"INCONCLUSIVE"}];
  f.app.doRepairDetect(true);
  assert.equal(f.calls.length,0);
  assert.match(f.get("#repairDetectBody").innerHTML,/版本受影响（待核验）/);
  assert.match(f.get("#repairDetectBody").innerHTML,/版本达到修复基线（待核验）/);
  assert.doesNotMatch(f.get("#repairBanner .banner-t").textContent,/无需紧急修复/);
});
test("stream handles final record without newline and rejects malformed data", async () => {
  const f = fixture();
  let chunks = ['{"event":"done"}'];
  f.context.fetch = async () => ({ok:true,body:{getReader:()=>({read:async()=>chunks.length ? {value:new TextEncoder().encode(chunks.shift()),done:false} : {done:true},releaseLock(){}})}});
  const seen = []; await f.app.stream("/api/scan",{},ev=>seen.push(ev));
  assert.equal(seen.length,1);
  chunks = ['not json\n'];
  await assert.rejects(f.app.stream("/api/scan",{},()=>{}),/解析|格式/);
});
test("info config does not claim OOB listener running", async () => {
  const f = fixture({replies:[{ok:true,consent:{signed:true}},{ok:true,oob_callback:"http://callback.example.test",oob:{running:false}},{ok:true}]});
  await f.app.init();
  assert.match(f.get("#oobHint").textContent,/按需启动/);
  assert.doesNotMatch(f.get("#oobHint").textContent,/自动监听/);
  assert.deepEqual(f.calls.map(c=>c.url),["/api/consent","/api/info","/api/state"]);
});

test("scan incomplete stream fails visibly and complete empty stream is honest", async () => {
  for (const text of ["", '{"event":"done","stats":{"total":0}}\n']) {
    const f = fixture(); f.get("#targets").value = "db.example.test";
    let first = true;
    f.context.fetch = async () => ({ok:true,body:{getReader:()=>({read:async()=>first ? (first=false,{value:new TextEncoder().encode(text),done:false}) : {done:true},releaseLock(){}})}});
    await f.app.doScan();
    assert.equal(f.app.state.scanCompleted,!!text);
    assert.match(f.get("#scanBody").innerHTML,text ? /无返回记录|未返回记录/ : /失败/);
  }
});
test("sample log paths resolve parent segments before provenance check", async () => {
  const f = fixture({replies:[{ok:true,hits:[],stats:{}}]});
  f.app.state.info.samples = "C:/samples";
  f.get("#logDir1").value = "C:/logs/../samples/demo.log";
  await f.app.doLogs();
  assert.equal(f.app.state.logSource,"sample");
});
test("restored empty logs retain errors and unknown provenance", async () => {
  const f = fixture({replies:[{ok:true,consent:{signed:true}},{ok:true},{ok:true,logs:[],log_stats:{lines:400},log_errors:["fixture permission denied"]}]});
  await f.app.init();
  assert.equal(f.app.state.logCompleted,true);
  assert.equal(f.app.state.logSource,"unknown");
  assert.match(f.get("#logBody").innerHTML,/fixture permission denied/);
});

test("RCE ops reads SQL and files require fresh confirmation and authorization", async () => {
  for (const confirm of [false,true]) {
    const f = fixture({confirm});
    f.app.state.ops.sessionId = "s"; f.app.state.ops.sessions = [{id:"s",mode:"rce",target:"db.example.test:1521"}];
    f.get("#opsSqlInput").value = "SELECT 1 FROM dual";
    f.get("#opsFilePath").value = "/authorized-demo";
    await f.app.opsLoadTab("overview"); await f.app.opsRunSql(); await f.app.opsFileAction("list");
    assert.equal(f.confirmations.length,3);
    assert.equal(f.calls.length,confirm ? 3 : 0);
    assert.ok(f.calls.every(c=>c.body.authorized === true));
  }
});
test("switching ops session clears results from previous target without a request", () => {
  const f = fixture();
  f.app.state.ops.sessionId="old";
  f.app.state.ops.sessions=[{id:"old",mode:"normal",host:"old.example.test"}];
  f.get("#opsOverview").innerHTML="old target evidence";
  f.app.opsSetSessions([{id:"new",mode:"normal",host:"new.example.test"}],"new");
  assert.doesNotMatch(f.get("#opsOverview").innerHTML,/old target evidence/);
  assert.equal(f.calls.length,0);
});
test("binary inconclusive with diagnostic text remains a normal readable result", () => {
  const f = fixture();
  f.app.renderBinaryResult({verdict:"INCONCLUSIVE",error:"unknown profile",notes:[]});
  assert.match(f.get("#binResult").innerHTML,/无法判定/);
  assert.doesNotMatch(f.get("#binResult").innerHTML,/核验失败/);
});
test("normal ops session exposes a reason for unavailable RCE file controls", () => {
  const f = fixture();
  f.app.state.ops.sessionId="s";f.app.state.ops.sessions=[{id:"s",mode:"normal",host:"db.example.test"}];
  f.app.opsSwitchTab("files");
  assert.equal(f.get("#btnOpsFileList").disabled,true);
  assert.equal(f.get("#btnOpsFileRead").disabled,true);
  assert.match(f.get("#opsFilesReason").textContent,/不可用.*RCE/);
  assert.equal(f.calls.length,0);
});
test("browser fixture injection never forwards requests and rejects dangerous endpoints", async () => {
  const rendered = fixtureDocument();
  assert.match(rendered,/所有结果和统计均为模拟/);
  assert.match(rendered,/connect-src 'none'/);
  const script = [...rendered.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].map(m=>m[1]).find(s=>s.includes("__fixtureRequests"));
  const ctx = vm.createContext({window:{},Response,document:{getElementById:()=>({value:"success"}),addEventListener(){}}});
  vm.runInContext(script,ctx);
  await assert.rejects(ctx.window.fetch("/api/verify/rce",{}),/不执行/);
  await assert.rejects(ctx.window.fetch("/api/ops/connect",{}),/不执行/);
  const response = await ctx.window.fetch("/api/scan",{body:JSON.stringify({targets:["db.example.test"]})});
  assert.match(await response.text(),/模拟入口/);
});
test("offline preview scripts compile and HTML layout containers are balanced", () => {
  for (const name of ["index.html","preview.html"]) {
    const text = fs.readFileSync(path.join(UI,name),"utf8");
    for (const match of text.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)) new vm.Script(match[1]);
    const cleaned = text.replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, "").replace(/<!--[\s\S]*?-->/g, "");
    const stack = [];
    for (const match of cleaned.matchAll(/<(\/?)(div|main|aside|section|nav|header|footer)\b[^>]*>/g)) {
      if (!match[1]) stack.push(match[2]); else assert.equal(stack.pop(),match[2],name);
    }
    assert.deepEqual(stack,[]);
  }
});
}

// Optional browser fixture host. Test-only HTML injection, never a production fallback.
// From project root: node ui/workflow.test.js --serve
// Visit the printed loopback URL; stop with Ctrl+C. No API is forwarded to Go or any target.
function browserFixture() {
  let signed = false;
  window.__fixtureRequests = [];
  const mode = () => document.getElementById("fixtureCase").value;
  window.fetch = async (url, options = {}) => {
    const endpoint = String(url);
    const body = options.body ? JSON.parse(options.body) : {};
    window.__fixtureRequests.push({endpoint,body});
    if (mode() === "error" && !["/api/info","/api/state","/api/consent"].includes(endpoint)) throw new Error("模拟接口失败 · 未发送网络请求");
    let data;
    if (endpoint === "/api/consent") {
      if (options.method === "POST") signed = !!body.agree;
      data = {ok:true,consent:{signed,notice_version:"fixture-only"}};
    } else if (endpoint === "/api/info") {
      data = {ok:true,host:"模拟 API · 未真实连接",lab:{},reports:"fixture-only",oob:{running:false}};
    } else if (endpoint === "/api/state") data = {ok:true};
    else if (endpoint === "/api/scan") {
      const rows = mode() === "empty" ? [] : (body.targets || []).map((target,index) => ({event:"row",idx:index+1,total:body.targets.length,row:{target,verdict:index%2 ? "FIXED" : "VULNERABLE",verdict_label:"故意设置的旧标签",db_version:index%2 ? "19.33" : "23.26.3",entry:"模拟入口 · 非真实指纹",fingerprint:"演示不计真实统计",elapsed_ms:0,tns_open:true}}));
      rows.push({event:"done",stats:{total:rows.length}});
      return new Response(rows.map(row => JSON.stringify(row)).join("\n") + "\n",{headers:{"Content-Type":"application/x-ndjson"}});
    } else if (endpoint === "/api/assess") data = {ok:true,result:{version:body.version,status:"FIXED",label:"已修复",notes:["模拟版本结论，未查询真实数据库"]}};
    else if (endpoint === "/api/host") data = {ok:true,result:{rows:[{item:"模拟环境",result:"测试占位值",detail:"未读取本机真实环境"}]}};
    else if (endpoint === "/api/binary") data = {ok:true,result:{elf:true,verdict:"INCONCLUSIVE",version:"",path:body.path,notes:["模拟二进制结果，未读取任何文件"]}};
    else if (endpoint === "/api/logs") data = mode() === "empty" ? {ok:true,hits:[],stats:{files:0,lines:0,hits:0,high:0}} : {ok:true,hits:[{file:"fixture-only/demo.log",line_no:1,rule:"模拟规则",level:"high",snippet:"演示文本，不是采集日志",source:"虚构",time:"模拟时间"}],stats:{files:1,lines:1,hits:1,high:1},errors:[]};
    else if (endpoint === "/api/report") data = {ok:true,path:"模拟占位路径（未创建真实报告文件）"};
    else throw new Error("测试 fixture 不执行此操作：" + endpoint + "；未连接、未验证、未访问目标或文件");
    return new Response(JSON.stringify(data),{headers:{"Content-Type":"application/json"}});
  };
  document.addEventListener("click",event => {
    const link = event.target.closest("a[href]");
    if (link && /^https?:/i.test(link.getAttribute("href"))) {event.preventDefault();document.getElementById("fixtureNotice").textContent="测试fixture：已阻止外部链接，不访问网络；全部数据为模拟，不计真实统计。";}
  });
}
function fixtureDocument() {
  const banner = '<div id="fixtureNotice" class="source-note" role="note">测试 fixture · 所有结果和统计均为模拟，不计真实资产；未连接、未实测，绝不转发请求。</div><label class="source-note" for="fixtureCase">模拟响应场景 <select id="fixtureCase"><option value="empty">空态</option><option value="success">成功样例（全部模拟）</option><option value="error">接口失败</option></select> · 高风险和运维操作始终拒绝，不伪造已连接</label>';
  return html.replace('<main class="main">','<main class="main">' + banner)
    .replace('<meta name="token" content="__TOKEN__">','<meta name="token" content="fixture-only"><meta http-equiv="Content-Security-Policy" content="default-src \'self\'; connect-src \'none\'; img-src \'none\'; font-src \'none\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'">')
    .replace('<script src="/static/app.js"></script>','<script>(' + browserFixture.toString() + ')();</script><script src="/static/app.js"></script>');
}
if (process.argv.includes("--serve")) {
  const http = require("node:http");
  const routes = new Map([["/static/app.js",["app.js","text/javascript"]],["/static/app.css",["app.css","text/css"]],["/app.css",["app.css","text/css"]],["/preview.html",["preview.html","text/html"]]]);
  const server = http.createServer((req,res) => {
    const pathname = new URL(req.url,"http://127.0.0.1").pathname;
    if (req.method !== "GET") {res.writeHead(405);res.end("Fixture host never forwards API requests");return;}
    if (pathname === "/") {res.writeHead(200,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store"});res.end(fixtureDocument());return;}
    const route = routes.get(pathname);
    if (!route) {res.writeHead(404);res.end("No fixture route; no forwarding");return;}
    res.writeHead(200,{"Content-Type":route[1] + "; charset=utf-8","Cache-Control":"no-store"});
    res.end(fs.readFileSync(path.join(UI,route[0])));
  });
  server.listen(0,"127.0.0.1",() => console.log("Pure UI fixture: http://127.0.0.1:" + server.address().port + "/ ; offline directions: /preview.html ; Ctrl+C to stop"));
}
module.exports = {fixture, fixtureDocument};
