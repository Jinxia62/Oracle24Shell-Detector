(() => {
  "use strict";

  const TOKEN = (document.querySelector('meta[name="token"]') || {}).content || "";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

  const state = {
    page: "scan",
    scan: [],
    verify: null,
    host: { env: null, assess: null, binary: null },
    logs: [],
    logStats: {},
    logErrors: [],
    cmdlog: [],
    cmdHistory: [],
    cmdCursor: -1,
    info: {},
    lab: {},
    consent: { signed: false },
    ops: { sessionId: "", sessions: [], tab: "overview", params: [], paramQuery: "", fileContent: "" },
    mode: "rce",
    busy: false,
    lastReport: "",
    selectedTarget: "",
    logSource: "unknown",
    logScope: "",
    logCompleted: false,
    scanCompleted: false,
    scanOutOfSync: false,
    repairAssessed: false,
    reportStale: false,
    design: "light",
  };

  const PAGES = {
    scan: ["目标排查", "批量识别 Oracle 数据库 XDB 暴露面：默认安全探测 TCP/1521 TNS 与 XDB HTTP，不发送触发型 Authorization"],
    verify: ["高风险验证 · 独立入口", "安全核验优先。RCE 会执行目标命令并可能中断数据库；每次请求都需核对目标与风险，不属于自动工作流。"],
    host: ["主机与补丁核验", "版本区间判定、Oracle 二进制补丁特征与本地靶场环境核查"],
    logs: ["日志狩猎", "扫描日志中的 aws 空引号触发头、qmhParseAuth 记录与后利用行为特征"],
    report: ["取证报告", "汇总排查、验证、主机与日志结果，生成可归档的 HTML 报告"],
    repair: ["修复与加固", "网络收敛 + 官方补丁 + 修复后复测指引"],
    ops: ["运维管理 · 独立入口", "默认数据库账号连接；RCE 通道需已有回显与逐次确认。导航不发起连接或查询，请显式点击读取、刷新或执行。"],
  };

  const VERDICT = {
    VULNERABLE: ["hot", "版本受影响（待核验）"],
    FIXED: ["safe", "版本达到修复基线（待核验）"],
    "NEEDS-INVENTORY": ["warn", "需核对补丁清单"],
    INCONCLUSIVE: ["warn", "无法判定"],
    UNREACHABLE: ["down", "不可达 / 非端点"],
    UNKNOWN: ["down", "未知"],
  };

  const ASSESS = {
    VULNERABLE: ["hot", "版本受影响（待核验）"],
    FIXED: ["safe", "版本达到修复基线（待核验）"],
    "NEEDS-INVENTORY": ["warn", "需核对补丁清单"],
    UNKNOWN: ["down", "不在已知区间"],
  };

  function verdictLabel(code) {
    return (VERDICT[code] || VERDICT.UNKNOWN)[1];
  }

  function confirmRisk(target, action, detail = "") {
    if (!(state.consent && state.consent.signed)) {
      toast("请先阅读用户须知；阅读记录不代替逐次授权", "warn");
      showConsentModal();
      return false;
    }
    if (!target) { toast("缺少明确目标，操作不可用", "warn"); return false; }
    return window.confirm(`高风险操作：${action}\n目标：${target}\n${detail}\n可能执行系统命令、导致数据库进程退出或服务中断，并按需启动 OOB 回调。\n请确认该目标在你的合法授权范围，且接受本次操作风险。取消不会发送请求。`);
  }

  function inputTargets() {
    return ($("#targets").value || "").split(/[\n\r,，;；\s]+/).map(s => s.trim()).filter(Boolean);
  }

  function targetHost(target) {
    try {
      const url = new URL(target.includes("://") ? target : "tcp://" + target);
      return url.hostname.toLowerCase().replace(/\.$/, "");
    } catch (_) { return target.toLowerCase(); }
  }

  function normalizedPath(path) {
    const parts = String(path || "").replace(/\\/g, "/").toLowerCase().split("/");
    const normalized = [];
    for (const part of parts) {
      if (part === ".") continue;
      if (part === ".." && normalized.length && normalized[normalized.length - 1] !== "..") normalized.pop();
      else normalized.push(part);
    }
    return normalized.join("/").replace(/\/+$/, "");
  }

  function samplePath(path) {
    const root = normalizedPath(state.info.samples);
    const p = normalizedPath(path);
    return !!root && (p === root || p.startsWith(root + "/"));
  }

  function refreshWorkflow() {
    const stages = {
      scan: state.scanCompleted ? "已返回记录" : state.scan.length ? "部分记录" : "待排查",
      host: state.host.assess || state.host.binary || state.host.env ? "已有证据" : "待核验",
      logs: state.logCompleted ? (state.logSource === "sample" ? "演示记录" : state.logSource === "unknown" ? "来源待核实" : state.logErrors.length ? "部分结果" : "分析完成") : "待分析",
      report: state.lastReport ? (state.reportStale ? "需重新生成" : "已生成") : "待生成",
      repair: state.repairAssessed ? "指引已评估 · 待复测" : "待评估 / 复测",
    };
    $$('[data-flow]').forEach(el => {
      const key = el.dataset.flow;
      el.classList.toggle("active", key === state.page);
      el.setAttribute("aria-current", key === state.page ? "step" : "false");
      const text = el.querySelector(".flow-state");
      if (text) text.textContent = stages[key];
    });
    const target = state.selectedTarget || "未选择目标";
    const row = state.scan.find(r => r.target === state.selectedTarget);
    const label = row ? verdictLabel(row.verdict) : "尚无当前目标排查证据";
    if ($("#currentTarget")) $("#currentTarget").textContent = target;
    if ($("#evidenceState")) $("#evidenceState").textContent = label;
    if ($("#evidenceSummary")) $("#evidenceSummary").textContent = `${label}。版本区间与连通性不等于 RCE 成立，达到版本基线也不代表修复已验收。`;
    if ($("#evidenceScope")) $("#evidenceScope").textContent = `排查：${state.scan.length} 条返回记录；高风险验证目标：${state.verify ? state.verify.target : "未执行"}；日志来源：${state.logScope || "未分析"}。主机环境为本机，不自动归属于目标。`;
    const next = !state.scan.length ? "scan" : !(state.host.assess || state.host.binary) ? "host" : !state.logCompleted || state.logSource === "sample" || state.logSource === "unknown" ? "logs" : !state.lastReport || state.reportStale ? "report" : "repair";
    const names = {scan:"输入已授权目标并安全排查",host:"核对版本或二进制证据",logs:"选择真实日志并显式分析",report:"生成当前证据报告",repair:"评估指引，再安全排查复测"};
    const button = $("#btnNextStep");
    if (button) { button.dataset.page = next; button.textContent = names[next]; }
    const logsAuto = $("#btnLogsAuto");
    if (logsAuto) {
      logsAuto.disabled = state.busy || !consoleReady();
      logsAuto.title = consoleReady() ? "每次确认后采集；可能重新执行目标命令" : "不可用：须先阅读须知并取得已验证目标回显";
    }
  }

  function evidenceChanged() {
    if (state.lastReport) state.reportStale = true;
    state.repairAssessed = false;
    refreshWorkflow();
  }

  function applyDesign(design) {
    state.design = ["light", "dark", "guided"].includes(design) ? design : "light";
    document.documentElement.dataset.theme = state.design === "dark" ? "dark" : "light";
    document.documentElement.dataset.design = state.design;
    $$('[data-design]').forEach(el => el.setAttribute("aria-pressed", String(el.dataset.design === state.design)));
  }

  function updateOobInfo(info) {
    const config = info.oob || info.oob_config || {};
    const callback = info.oob_callback || config.callback_url || "";
    if (callback && !$("#pocCallback").value) $("#pocCallback").value = callback;
    const active = config.running === true || config.started === true;
    $("#oobHint").textContent = `OOB 配置：${callback || "服务端未提供推荐地址"}；${active ? "服务端报告已启动" : "未确认启动，仅在授权验证时按需启动"}。远程目标需能够访问回调地址，请核实网络许可。`;
  }

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function toast(text, kind = "ok") {
    const wrap = $("#toasts");
    if (!wrap) return;
    const el = document.createElement("div");
    el.className = "toast";
    const color = kind === "err" ? "var(--danger)" : kind === "warn" ? "var(--warn)" : "var(--safe)";
    el.innerHTML = `<span class="dot" style="background:${color};box-shadow:0 0 8px ${color}"></span><span>${esc(text)}</span>`;
    wrap.appendChild(el);
    setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 240); }, 3400);
  }

  function status(text) {
    const el = $("#statusText");
    if (el) el.textContent = text || "就绪";
  }

  async function api(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-OracleShell-Token": TOKEN },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({ ok: false, error: "响应解析失败" }));
    if (!res.ok || data.ok === false) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  async function getInfo() {
    const res = await fetch("/api/info", { headers: { "X-OracleShell-Token": TOKEN } });
    const data = await res.json();
    if (data.ok) return data;
    throw new Error(data.error || "info failed");
  }

  async function getState() {
    const res = await fetch("/api/state", { headers: { "X-OracleShell-Token": TOKEN } });
    return await res.json();
  }

  async function stream(path, body, handler) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-OracleShell-Token": TOKEN },
      body: JSON.stringify(body || {}),
    });
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      throw new Error(j.error || ("HTTP " + res.status));
    }
    if (!res.body) throw new Error("响应缺少数据流");
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    const consume = line => {
      if (!line.trim()) return;
      let ev;
      try { ev = JSON.parse(line); } catch (_) { throw new Error("流响应格式解析失败"); }
      if (!ev || typeof ev !== "object") throw new Error("流响应格式无效");
      handler(ev);
    };
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) { buf += dec.decode(); consume(buf); break; }
        buf += dec.decode(value, { stream: true });
        if (buf.length > 1024 * 1024) throw new Error("单条流响应过大");
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          consume(line);
        }
      }
    } finally { reader.releaseLock(); }
  }

  function countUp(el, to) {
    el.textContent = String(to);
    el.dataset.v = String(to);
  }

  function stat(name, key, val) {
    const el = document.querySelector(`${name} [data-k="${key}"]`);
    if (!el) return;
    if (typeof val === "number") countUp(el, val);
    else el.textContent = val == null ? "-" : String(val);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(label + "已复制");
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label + "已复制");
    }
  }

  function setBanner(sel, kind, title, sub, meta) {
    const el = $(sel);
    if (!el) return;
    el.className = "banner" + (kind ? " " + kind : "");
    const t = el.querySelector(".banner-t");
    const s = el.querySelector(".banner-s");
    const m = el.querySelector(".banner-meta");
    if (t) t.textContent = title || "";
    if (s) s.textContent = sub || "";
    if (m) m.textContent = meta || "";
  }

  function goto(page) {
    if (state.page === page) return;
    switchPage(page);
  }

  function switchPage(page) {
    if (!PAGES[page]) page = "scan";
    state.page = page;
    $$("#nav .step").forEach((el) => el.classList.toggle("active", el.dataset.page === page));
    $$(".page").forEach((el) => el.classList.toggle("active", el.id === "page-" + page));
    const meta = PAGES[page];
    $("#pageTitle").textContent = meta[0];
    $("#pageSub").textContent = meta[1];
    if (page === "report") refreshReportStats();
    if (page === "repair") doRepairDetect(false);
    if (page === "verify") syncConsole();
    if (page === "host") autoFillHostFromContext();
    if (page === "ops") opsOnEnter();
    $$("#nav .step").forEach(el => el.setAttribute("aria-current", el.dataset.page === page ? "page" : "false"));
    refreshWorkflow();
    $("#pageTitle").focus();
    status("当前：" + meta[0]);
  }

  function bindSwitch(el) {
    if (!el) return;
    el.addEventListener("click", () => {
      const on = el.getAttribute("aria-checked") === "true";
      el.setAttribute("aria-checked", on ? "false" : "true");
    });
  }

  function renderLabChips(lab) {
    const box = $("#labChips");
    if (!box) return;
    const p1521 = !!(lab && (lab.port_1521 || lab.online));
    const p8080 = !!(lab && lab.port_8080);
    const chips = [
      { on: p1521, label: "1521", mode: "靶场", target: "127.0.0.1:1521" },
      { on: p8080, label: "8080", mode: "XDB", target: "http://127.0.0.1:8080/" },
    ];
    box.innerHTML = chips.map((c) => `
      <button class="lab-chip ${c.on ? "on" : ""}" data-target="${esc(c.target)}" title="点击填入排查目标">
        <span class="dot"></span>${c.label}<span class="lab-mode">${c.mode}</span>
      </button>`).join("");
    $$(".lab-chip", box).forEach((btn) => {
      btn.addEventListener("click", () => {
        const t = btn.dataset.target;
        if (!t) return;
        const ta = $("#targets");
        const lines = ta.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        if (!lines.includes(t)) lines.push(t);
        ta.value = lines.join("\n");
        updateScanStats();
        goto("scan");
        toast("已填入本地靶场目标：" + t);
      });
    });
  }

  // ---------------- 01 排查 ----------------

  function resetScanStats() {
    $$("#scanStats .stat-v").forEach((el) => { el.dataset.v = "0"; el.textContent = "0"; });
  }

  function updateScanStats() {
    const entries = inputTargets();
    stat("#scanStats", "entered", entries.length);
    stat("#scanStats", "hosts", new Set(entries.map(targetHost)).size);
    const total = state.scan.length;
    const vuln = state.scan.filter((r) => r.verdict === "VULNERABLE").length;
    const fixed = state.scan.filter((r) => r.verdict === "FIXED").length;
    stat("#scanStats", "total", total);
    stat("#scanStats", "vuln", vuln);
    stat("#scanStats", "fixed", fixed);
    stat("#scanStats", "inc", total - vuln - fixed);
  }

  function scanRow(row) {
    const [cls, label] = VERDICT[row.verdict] || VERDICT.UNKNOWN;
    const tr = document.createElement("tr");
    const ver = row.db_version && row.db_version !== "-" ? row.db_version : "—";
    const entry = row.entry || "—";
    const fp = row.fingerprint && row.fingerprint !== "-" ? row.fingerprint : "";
    const showVerify = row.tns_path_reachable || row.xdb_endpoint || row.tns_open;
    tr.innerHTML = `
      <td class="cell-target mono">${esc(row.target)}</td>
      <td><span class="pill ${cls}">${esc(label)}</span></td>
      <td class="mono">${esc(ver)}</td>
      <td><div class="mono" style="font-size:11px">${esc(entry)}</div><div class="muted" style="font-size:10.5px;word-break:break-all">${esc(fp)}</div></td>
      <td class="num">${row.elapsed_ms == null ? "-" : Number(row.elapsed_ms) + "ms"}</td>
      <td class="nw">
        <button class="btn btn-ghost sm row-detail">详情</button>
        ${showVerify ? '<button class="btn btn-ghost sm row-verify">去验证 ›</button>' : ""}
      </td>`;
    tr.title = (row.verdict_notes || []).join("；");
    tr.querySelector(".row-detail").addEventListener("click", () => showScanDetail(row));
    const vb = tr.querySelector(".row-verify");
    if (vb) vb.addEventListener("click", () => verifyTarget(row.target));
    $("#scanBody").appendChild(tr);
  }

  function kvItem(k, v, d, cls) {
    return `<div class="kv" title="${esc(k)}：${esc(v)}${d ? '\n' + esc(d) : ""}">
      <div class="kv-k">${esc(k)}</div><div class="kv-v ${cls || ""}">${esc(v)}</div>
      ${d ? `<div class="kv-d">${esc(d)}</div>` : ""}</div>`;
  }

  function showScanDetail(row) {
    const card = $("#scanDetailCard");
    const body = $("#scanDetailBody");
    state.selectedTarget = row.target;
    refreshWorkflow();
    $("#scanDetailTitle").textContent = row.target;
    const notes = (row.verdict_notes || []).join("；");
    body.innerHTML = [
      kvItem("判定", verdictLabel(row.verdict) + " · " + row.verdict, "版本依据，不代表 RCE 已成立或修复验收完成", row.verdict === "VULNERABLE" ? "bad" : ""),
      kvItem("数据库版本", row.db_version || "未取得", row.patch_status || ""),
      kvItem("入口", row.entry || "-", row.fingerprint || ""),
      kvItem("TNS/1521", row.tns_path_reachable ? "XDB 路径可达" : (row.tns_open ? "TCP 可达 / 握手未通" : "未连通"), "端口 " + (row.tns_port || 1521)),
      kvItem("TNS 安全 GET", row.tns_http_status ? ("HTTP " + row.tns_http_status + " · " + row.tns_http_bytes + "B") : "-", row.tns_http_status_line || ""),
      kvItem("XDB HTTP", row.xdb_endpoint ? ("端点在 " + (row.http_port || "-") + " · HTTP " + row.http_status) : "未发现", row.http_fingerprint || ""),
      kvItem("安全 aws 探测", row.httpsafe_status ? ("HTTP " + row.httpsafe_status + " · " + row.httpsafe_bytes + "B") : "-", "仅正常形态 aws \"A\":probe"),
      kvItem("耗时 / 时间", (row.elapsed_ms || 0) + " ms", row.scanned_at || ""),
      kvItem("判定说明", notes || "-", "", ""),
    ].join("");
    card.hidden = false;
    card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function verifyTarget(target) {
    state.selectedTarget = target || "";
    $("#pocTarget").value = target || "";
    goto("verify");
    toast("已带入目标；未发送请求。优先在证据核验页核对版本与补丁", "warn");
  }

  async function doScan() {
    if (state.busy) return;
    const targets = inputTargets();
    if (!targets.length) return toast("请先填写目标清单", "warn");
    if (targets.length > 100) return toast("单次最多 100 个目标", "warn");

    if (!$("#workers").checkValidity() || !$("#timeout").checkValidity()) return toast("并发需为 1–32，超时需为 2–60 秒", "warn");
    if (!window.confirm(`安全排查将连接 ${targets.length} 条输入对应的目标（仅授权资产）。确认开始？`)) return;
    state.scan = [];
    state.scanCompleted = false;
    state.scanOutOfSync = true;
    state.selectedTarget = "";
    evidenceChanged();
    $("#scanBody").innerHTML = '<tr class="empty-row"><td colspan="6">排查中，等待返回记录…</td></tr>';
    resetScanStats();
    $("#scanBar").style.width = "0%";
    $("#scanDetailCard").hidden = true;
    const btn = $("#btnScan");
    btn.disabled = true;
    const old = btn.innerHTML;
    btn.innerHTML = "排查中…";
    state.busy = true;
    status(`正在排查 ${targets.length} 个目标`);

    try {
      await stream("/api/scan", {
        targets,
        workers: Number($("#workers").value) || 8,
        timeout: Number($("#timeout").value) || 8,
        service: $("#service").value.trim() || "FREEXDB",
        verify: $("#swVerify").getAttribute("aria-checked") === "true",
      }, (ev) => {
        if (ev.event === "row") {
          if (!ev.row || !ev.row.target) throw new Error("排查响应缺少目标记录");
          if (!state.scan.length) $("#scanBody").innerHTML = "";
          state.scan.push(ev.row);
          if (!state.selectedTarget) state.selectedTarget = ev.row.target;
          scanRow(ev.row);
          refreshWorkflow();
          updateScanStats();
          $("#scanBar").style.width = Math.min(100, (ev.idx / ev.total) * 100) + "%";
        } else if (ev.event === "done") {
          const s = ev.stats || {};
          state.scanCompleted = true;
          state.scanOutOfSync = false;
          if (!state.scan.length) $("#scanBody").innerHTML = '<tr class="empty-row"><td colspan="6">未返回记录。请核对输入与服务响应，不代表资产安全。</td></tr>';
          updateScanStats();
          refreshWorkflow();
          $("#scanBar").style.width = "100%";
          const hit = state.scan.find((r) => r.verdict === "VULNERABLE" || r.verdict === "NEEDS-INVENTORY") || state.scan.find((r) => r.tns_path_reachable || r.xdb_endpoint);
          if (hit && !$("#pocTarget").value.trim()) {
            $("#pocTarget").value = hit.target.includes("://") ? hit.target : hit.target;
          }
          if (hit && hit.service) $("#pocService").value = hit.service;
          const affected = state.scan.filter(r => r.verdict === "VULNERABLE").length;
          status(`排查完成：${state.scan.length} 条返回记录，${affected} 条版本受影响（待核验）`);
          toast(`排查返回 ${state.scan.length} 条记录；版本结论须核对补丁与证据`, affected ? "warn" : "ok");
        } else if (ev.event === "error") {
          throw new Error(ev.error || ev.message || "服务端排查失败");
        }
      });
      if (!state.scanCompleted) throw new Error("流中断或缺少完成记录");
    } catch (e) {
      toast("排查失败：" + e.message, "err");
      if (!state.scan.length) $("#scanBody").innerHTML = `<tr class="empty-row"><td colspan="6">排查失败：${esc(e.message)}。请核对目标与服务状态后手动重试。</td></tr>`;
      status("排查失败，已返回记录仅为部分结果");
    } finally {
      btn.disabled = false;
      btn.innerHTML = old;
      state.busy = false;
      refreshReportStats();
    }
  }

  // ---------------- 02 验证 ----------------

  function setMode(mode) {
    state.mode = "rce";
    const btn = $("#btnPoc");
    if (btn) btn.className = "btn btn-danger block";
    const foot = $("#traceFootRight");
    if (foot) foot.textContent = "高风险 · 逐次确认";
  }

  function resetTrace() {
    const box = $("#pocTrace");
    box.innerHTML = '<div class="trace-empty">验证进行中，等待探测结果…</div>';
    $("#pocCounter").textContent = "验证中…";
  }

  function addTrace(step) {
    const box = $("#pocTrace");
    const empty = box.querySelector(".trace-empty");
    if (empty) empty.remove();
    const row = document.createElement("div");
    row.className = "trace-row";
    const hot = step.class === "hot";
    row.innerHTML = `<span class="trace-idx">${esc(step.idx || "")}</span>
      <span class="trace-name">${esc(step.name || "")}</span>
      <span class="trace-code ${hot ? "hot" : ""}">${esc(step.code || "-")}</span>`;
    box.appendChild(row);
    if (step.note) {
      const n = document.createElement("div");
      n.className = "trace-note";
      n.textContent = "· " + step.note;
      box.appendChild(n);
    }
    box.scrollTop = box.scrollHeight;
  }

  function renderVerify(v) {
    if (!v || !v.target) throw new Error("验证响应缺少目标，不能作为有效证据");
    state.verify = v;
    evidenceChanged();
    const kind = v.level === "bad" ? "hit" : v.level === "ok" ? "ok" : "warn-b";
    setBanner("#pocBanner", kind, v.evidence || "验证完成", v.summary || "",
      "RCE 探测 · " + v.target + " · " + (Number(v.elapsed || 0).toFixed(1)) + "s");
    const box = $("#pocTrace");
    box.innerHTML = "";
    (v.trace || []).forEach(addTrace);
    if (!v.trace || !v.trace.length) {
      box.innerHTML = '<div class="trace-empty">无轨迹数据</div>';
    }
    $("#pocCounter").textContent = v.verdict || "完成";
    $("#reqText").textContent = v.request || "（无请求摘要）";
    $("#respText").textContent = v.response || "（无响应）";
    $("#pocTarget").value = v.target || $("#pocTarget").value;
    if (v.service) $("#pocService").value = v.service;
    if (v.mode === "rce" && v.console_ready && v.output) {
      // 让命令台首次提示回显存在
      $("#consoleState").dataset.initialOutput = "1";
    }
    syncConsole();
    refreshReportStats();
  }

  async function doVerify() {
    if (state.busy) return;
    const target = $("#pocTarget").value.trim();
    if (!target) return toast("请填写 TNS 目标（如 127.0.0.1:1521）", "warn");
    const service = $("#pocService").value.trim() || "FREEXDB";
    if (!$("#pocConns").checkValidity() || !$("#pocDelay").checkValidity()) return toast("连接数或间隔超出允许范围", "warn");
    if (!confirmRisk(target, "RCE 验证", "命令：" + ($("#pocCmd").value.trim() || "id"))) return;
    state.selectedTarget = target;
    state.verify = null;
    state.cmdlog = [];
    $("#consoleOut").innerHTML = '<div class="console-empty">本次目标尚未取得回显</div>';
    evidenceChanged();
    syncConsole();
    const btn = $("#btnPoc");
    const old = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = "RCE 探测中…";
    state.busy = true;
    resetTrace();
    setBanner("#pocBanner", "warn-b", "正在执行 RCE 探测验证",
      "自动探测多个 XDB 服务名，预建连接并逐条发送 TNS/XDB 请求；本地靶场直接读文件，远程目标通过 OOB 回调取回输出（约 40–120 秒）…", "");
    status("RCE 探测执行中（多服务名 + 触发链）…");

    try {
      const data = await api("/api/verify/rce", {
        target, service, timeout: 6,
        services: ($("#pocService").value || ""),
        callback_url: ($("#pocCallback").value || "").trim(),
        cmd: ($("#pocCmd").value.trim() || "id"),
        connections: Number($("#pocConns").value) || 64,
        delay: Number($("#pocDelay").value) || 0.12,
        authorized: true,
        auto_read: $("#rceAutoRead").checked,
      });
      renderVerify(data.result);
      status("验证完成：" + (data.result.evidence || ""));
      toast(data.result.evidence || "验证完成", data.result.level === "bad" ? "warn" : "ok");
      // 仅显示本次响应；主机、日志、命令和运维必须由用户另行操作。
    } catch (e) {
      setBanner("#pocBanner", "warn-b", "验证失败", e.message, "");
      toast("验证失败：" + e.message, "err");
      status("验证失败");
    } finally {
      btn.disabled = false;
      btn.innerHTML = old;
      state.busy = false;
      syncConsole();
      refreshReportStats();
    }
  }

  function consoleReady() {
    const signed = !!(state.consent && state.consent.signed);
    if (!signed) return false;
    return !!(state.verify && state.verify.console_ready);
  }

  function syncConsole() {
    const signed = !!(state.consent && state.consent.signed);
    const ok = consoleReady();
    const input = $("#cmdInput");
    const run = $("#btnRun");
    if (input) input.disabled = !ok || state.busy;
    if (run) run.disabled = !ok || state.busy;
    const badge = $("#consoleBadge");
    if (badge) {
      badge.className = "pill " + (ok ? "safe" : "down");
      badge.textContent = ok ? "已就绪" : (signed ? "待验证" : "未确认");
    }
    const card = $("#consoleCard");
    if (card) card.classList.toggle("ready", ok);
    const tgt = (state.verify && state.verify.target) || $("#pocTarget").value.trim() || "127.0.0.1:1521";
    const st = $("#consoleState");
    if (st) {
      if (!signed) st.textContent = "不可用：须先阅读用户须知；每条命令仍需单独确认";
      else if (ok) st.textContent = "已取得回显 · 目标 " + tgt + "；每条命令均重新确认风险";
      else st.textContent = "命令台仅在执行 RCE 探测并成功回显后启用；请先在上方完成验证";
    }
    const empty = $("#consoleOut .console-empty");
    if (empty && state.cmdlog.length) empty.remove();
  }

  let consentReturnFocus = null;
  function showConsentModal() {
    const modal = $("#consentModal");
    if (!modal) return;
    consentReturnFocus = document.activeElement;
    modal.hidden = false;
    $(".app").inert = true;
    $("#btnConsentClose").focus();
  }

  function closeConsentModal() {
    $("#consentModal").hidden = true;
    $(".app").inert = false;
    if (consentReturnFocus && consentReturnFocus.focus) consentReturnFocus.focus();
  }

  function setConsentUI() {
    const signed = !!(state.consent && state.consent.signed);
    const pill = $("#consentPill");
    if (pill) {
      pill.className = "pill " + (signed ? "safe" : "down");
      pill.textContent = signed ? "已确认" : "未确认";
    }
    const status = $("#consentStatus");
    if (status) {
      const rec = state.consent && state.consent.record;
      status.textContent = signed
        ? "已阅读须知" + ((rec && rec.acknowledged_at) ? "（" + rec.acknowledged_at + "）" : "") + "；不等于目标授权，每次高风险操作仍需确认"
        : "尚未阅读用户须知；高风险功能不可用。阅读后每次仍需确认目标与风险";
    }
    if (signed) {
      if (!$("#consentModal").hidden) closeConsentModal();
    }
    syncConsole();
  }

  async function loadConsent() {
    try {
      const res = await fetch("/api/consent", { headers: { "X-OracleShell-Token": TOKEN } });
      const data = await res.json();
      if (data.ok && data.consent) {
        state.consent = data.consent;
      }
    } catch (e) { /* ignore */ }
    setConsentUI();
    if (!(state.consent && state.consent.signed)) showConsentModal();
  }

  async function signConsent() {
    const btn = $("#btnConsent");
    const old = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "确认中…"; }
    try {
      const data = await api("/api/consent", {
        agree: true,
        notice_version: (state.consent && state.consent.notice_version) || "",
      });
      state.consent = data.consent || { signed: true, record: data.record };
      setConsentUI();
      toast("已阅读用户须知；逐次目标授权仍然必需");
      status("已确认阅读用户须知");
      refreshInfo();
    } catch (e) {
      toast("确认失败：" + e.message, "err");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = old || "我已阅读完毕，知晓全部行为"; }
    }
  }

  async function refreshInfo() {
    try {
      const info = await getInfo();
      state.info = info;
      state.lab = info.lab || {};
      if (info.consent) state.consent = info.consent;
      renderLabChips(state.lab);
      updateOobInfo(info);
      const hn = $("#hostName");
      if (hn && info.host) hn.textContent = info.host;
    } catch (e) { /* ignore */ }
    setConsentUI();
  }

  async function refreshLab() {
    try {
      const res = await fetch("/api/lab", { headers: { "X-OracleShell-Token": TOKEN } });
      const data = await res.json();
      if (data.ok && data.lab) {
        state.lab = data.lab;
        renderLabChips(state.lab);
        syncConsole();
      }
    } catch (e) { /* ignore */ }
  }

  function consoleLine(cmd) {
    $("#consoleOut").insertAdjacentHTML("beforeend",
      `<div class="cmd-line"><span class="ps">O24&gt;</span>${esc(cmd)}</div>`);
  }

  function consoleOut(text, isErr) {
    const box = $("#consoleOut");
    const pre = document.createElement("pre");
    pre.className = "cmd-out" + (isErr ? " cmd-err" : "");
    pre.textContent = text;
    box.appendChild(pre);
    box.scrollTop = box.scrollHeight;
  }

  function restoreConsole() {
    const box = $("#consoleOut");
    if (!state.cmdlog.length) return;
    box.innerHTML = "";
    state.cmdlog.forEach((it) => {
      consoleLine(it.cmd);
      consoleOut(it.output || "（无输出）", !it.output);
    });
  }

  async function runCmd() {
    const input = $("#cmdInput");
    if (!input || input.disabled) return toast("命令台未就绪：需已确认用户须知且本地 o24-lab 可回显", "warn");
    const cmd = input.value.trim();
    if (!cmd) { toast("先输入要执行的命令，再点执行", "warn"); input.focus(); return; }
    if (!consoleReady()) return toast("命令台未就绪：需已确认用户须知且本地 o24-lab 可回显", "warn");
    if (state.busy) return toast("其他请求执行中，请等待完成", "warn");
    const target = state.verify.target;
    const service = state.verify.service || $("#pocService").value.trim() || "FREEXDB";
    if (!confirmRisk(target, "命令执行", "命令：" + cmd)) return;
    state.busy = true;
    evidenceChanged();
    state.cmdHistory.push(cmd);
    state.cmdCursor = state.cmdHistory.length;
    input.value = "";
    const btn = $("#btnRun");
    btn.disabled = true;
    btn.textContent = "…";
    consoleLine(cmd);
    const box = $("#consoleOut");
    const pending = document.createElement("pre");
    pending.className = "cmd-out cmd-pending";
    pending.textContent = "执行中（每条命令都会重新触发一次 TNS 利用链，约 40–60 秒）…";
    box.appendChild(pending);
    box.scrollTop = box.scrollHeight;
    status("执行：" + cmd);
    try {
      const data = await api("/api/exec", {
        target,
        service,
        cmd,
        authorized: true,
        connections: Number($("#pocConns").value) || 64,
        delay: Number($("#pocDelay").value) || 0.12,
        callback_url: (state.verify && state.verify.callback_url) || ($("#pocCallback").value || "").trim(),
      });
      pending.remove();
      consoleOut(data.output || "（无输出）");
      state.cmdlog.push({ cmd, output: data.output, code: data.code, ts: "" });
      status("执行完成" + (data.code ? "，退出码 " + data.code : ""));
    } catch (e) {
      pending.remove();
      consoleOut("执行失败：" + e.message, true);
      state.cmdlog.push({ cmd, output: "执行失败：" + e.message, code: "", ts: "" });
      status("执行失败");
    } finally {
      state.busy = false;
      syncConsole();
      refreshWorkflow();
      btn.textContent = "执行";
      input.focus();
      box.scrollTop = box.scrollHeight;
    }
  }

  // ---------------- 03 主机 ----------------

  function renderHostBanner(kind, title, sub, meta) {
    setBanner("#hostBanner", kind, title, sub, meta);
  }

  function parseTargetHostInfo(info) {
    const out = { uid: "", host: "", home: "", base: "", sha: "", banner: "", ver: "" };
    const text = String(info || "");
    const lines = text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    for (const ln of lines) {
      if (!out.uid && /^uid=/.test(ln)) out.uid = ln;
      else if (!out.home && /^ORACLE_HOME=/.test(ln)) out.home = ln.slice("ORACLE_HOME=".length).trim();
      else if (!out.base && /^ORACLE_BASE=/.test(ln)) out.base = ln.slice("ORACLE_BASE=".length).trim();
      // 新版主机信息命令输出「<ORACLE_HOME> <ORACLE_BASE>」两段绝对路径
      if (/^\/[^\s]+(\s+\/[^\s]+)?$/.test(ln)) {
        const parts = ln.split(/\s+/).filter(Boolean);
        if (!out.home && parts[0]) out.home = parts[0];
        if (!out.base && parts[1]) out.base = parts[1];
      }
      if (!out.sha) { const m = ln.match(/\b[0-9a-f]{64}\b/); if (m) out.sha = m[0]; }
      if (!out.banner && (/Release\s+\d/i.test(ln) || /Oracle.*Database/i.test(ln))) out.banner = ln;
    }
    if (lines.length >= 2 && lines[1] && !/^(ORACLE_|uid=|Release|Oracle|\/)/i.test(lines[1]) && !/^[0-9a-f]{64}$/.test(lines[1])) {
      out.host = lines[1];
    }
    const rel = (out.banner || text).match(/Release\s+(\d+(?:\.\d+){2,})/i);
    if (rel) out.ver = rel[1];
    if (!out.ver) { const v = text.match(/Version\s+(\d+(?:\.\d+){2,})/i); if (v) out.ver = v[1]; }
    return out;
  }

  function renderHost() {
    const env = state.host.env;
    const assess = state.host.assess;
    const bin = state.host.binary;
    const hi = parseTargetHostInfo(state.verify && state.verify.host_info);
    if (!hi.ver && state.verify && state.verify.db_version) hi.ver = state.verify.db_version;
    const rows = [];
    if (env && env.rows) rows.push(...env.rows);
    if (assess) {
      const m = ASSESS[assess.status] || ASSESS.UNKNOWN;
      rows.push({
        item: "版本判定（" + assess.version + "）",
        result: verdictLabel(assess.status),
        level: assess.status === "VULNERABLE" ? "bad" : assess.status === "FIXED" ? "" : "warn",
        detail: (assess.notes || []).join("；"),
      });
    }
    if (bin) {
      if (bin.error && bin.verdict !== "INCONCLUSIVE") {
        rows.push({ item: "二进制核验", result: "失败", level: "warn", detail: bin.error });
      } else {
        rows.push({
          item: "二进制核验", result: verdictLabel(bin.verdict),
          level: bin.verdict === "VULNERABLE" ? "bad" : bin.verdict === "FIXED" ? "" : "warn",
          detail: "路径 " + bin.path + " · 版本 " + (bin.version || "未知") + " · patched=" + bin.patched,
        });
        rows.push({ item: "gadget 匹配", result: bin.match_count + "/" + bin.match_total, level: bin.gadget_match ? "" : "warn", detail: "qmhParseAuth=" + (bin.symbols && bin.symbols.qmhParseAuth ? "0x" + Number(bin.symbols.qmhParseAuth).toString(16) : "-") + " · BSS=" + (bin.bss ? "0x" + Number(bin.bss).toString(16) : "-") });
        rows.push({ item: "ELF SHA-256", result: (bin.sha256 || "-").slice(0, 24) + "…", detail: bin.sha256 || "" });
      }
    }
    if (hi.uid || hi.host || hi.home || hi.base || hi.sha || hi.banner) {
      if (hi.uid) rows.push({ item: "目标进程身份（RCE）", result: hi.uid, detail: "来自 RCE 回显" });
      if (hi.host) rows.push({ item: "目标主机名（RCE）", result: hi.host, detail: "" });
      if (hi.home || hi.base) rows.push({ item: "目标 Oracle 环境（RCE）", result: hi.home || hi.base, detail: "ORACLE_HOME=" + (hi.home || "-") + "\nORACLE_BASE=" + (hi.base || "-") });
      if (hi.ver) rows.push({ item: "目标数据库版本（RCE）", result: hi.ver, detail: hi.banner || "" });
      if (hi.sha) rows.push({ item: "目标 oracle 二进制 SHA-256", result: hi.sha.slice(0, 24) + "…", detail: hi.sha });
    }
    const kv = $("#hostKv");
    if (kv) {
      let want = ["操作系统", "本地 Docker 靶场", "默认 XDB 服务名", "版本判定", "二进制核验", "受影响版本区间"];
      if (hi.ver || hi.sha || hi.home) want = want.concat(["目标 Oracle 环境", "目标数据库版本", "目标 oracle 二进制 SHA-256", "目标主机名"]);
      let pick = rows.filter((r) => want.some((w) => (r.item || "").indexOf(w) >= 0));
      if (!pick.length) pick = rows.slice(0, 5);
      kv.innerHTML = pick.slice(0, 5).map((r) => {
        const cls = r.level === "bad" ? "bad" : r.level === "warn" ? "warnv" : "";
        const detail = (r.detail || "").split("\n")[0];
        return `<div class="kv" title="${esc(r.item + "：" + r.result + (r.detail ? "\n" + r.detail : ""))}">
          <div class="kv-k">${esc(r.item)}</div>
          <div class="kv-v ${cls}">${esc(r.result)}</div>
          ${detail ? `<div class="kv-d">${esc(detail)}</div>` : ""}</div>`;
      }).join("");
    }
    const tbody = $("#hostBody");
    if (tbody) {
      if (!rows.length) {
        tbody.innerHTML = '<tr class="empty-row"><td colspan="3">点击「核查本机环境」读取本机状态</td></tr>';
      } else {
        tbody.innerHTML = rows.map((r) => `<tr>
          <td>${esc(r.item)}</td>
          <td><span class="pill ${r.level === "bad" ? "hot" : r.level === "warn" ? "warn" : "safe"}">${esc(r.result)}</span></td>
          <td style="white-space:pre-wrap;word-break:break-word">${esc(r.detail || "")}</td>
        </tr>`).join("");
      }
    }
    const hint = $("#hostHint");
    if (hint) {
      let extra = "";
      if (hi.ver || hi.home || hi.sha) {
        const bits = [];
        if (hi.ver) bits.push("版本 " + hi.ver);
        if (hi.home) bits.push("ORACLE_HOME=" + hi.home);
        if (hi.sha) bits.push("SHA-256=" + hi.sha.slice(0, 16) + "…");
        extra = " 已从 RCE 探测自动采集：" + bits.join(" · ");
      }
      hint.textContent = (rows.length ? `共 ${rows.length} 项` : "点击「核查本机环境」读取本机状态") + extra;
    }
  }

  async function doHostEnv(silent) {
    const auto = silent === true;
    const btn = $("#btnHost");
    btn.disabled = true;
    btn.textContent = "核查中…";
    if (!auto) status("正在核查本机环境");
    try {
      const data = await api("/api/host", {});
      state.host.env = data.result;
      evidenceChanged();
      renderHostBanner("ok", data.verdict_text || "主机环境信息已读取", "已读取本机环境、本地靶场状态与版本基线", "Go 版");
      renderHost();
      if (!auto) { toast("主机环境核查完成"); status("主机环境核查完成"); }
    } catch (e) {
      if (!auto) { toast("核查失败：" + e.message, "err"); status("主机核查失败"); }
    } finally {
      btn.disabled = false;
      btn.textContent = "重新核查";
      refreshReportStats();
    }
  }

  async function doAssess(silent) {
    const auto = silent === true;
    const ver = $("#assessVer").value.trim();
    if (!ver) { if (!auto) toast("请输入数据库版本号，例如 23.26.3.0.0", "warn"); return; }
    const btn = $("#btnAssess");
    btn.disabled = true;
    try {
      const data = await api("/api/assess", { version: ver });
      state.host.assess = data.result;
      evidenceChanged();
      const r = data.result;
      const m = ASSESS[r.status] || ASSESS.UNKNOWN;
      const cls = r.status === "VULNERABLE" ? "hot" : r.status === "FIXED" ? "ok" : "warn";
      $("#assessResult").innerHTML = `<div class="result-box ${cls}">
        <div class="rb-head"><span class="rb-title">${esc(r.version || ver)}</span><span class="pill ${m[0]}">${esc(verdictLabel(r.status))}</span></div>
        ${(r.notes || []).map((n) => `<div class="rb-line">· ${esc(n)}</div>`).join("")}
      </div>`;
      renderHost();
      refreshReportStats();
      if (!auto) toast("版本判定：" + verdictLabel(r.status));
    } catch (e) {
      if (!auto) toast("版本判定失败：" + e.message, "err");
    } finally {
      btn.disabled = false;
    }
  }

  function autoFillHostFromContext() {
    const v = state.verify || {};
    const selected = state.selectedTarget || v.target;
    const row = state.scan.find(r => r.target === selected) || {};
    const hi = parseTargetHostInfo(selected === v.target ? v.host_info : "");
    const ver = row.db_version || (selected === v.target ? v.db_version || hi.ver : "");
    if (ver && !$("#assessVer").value.trim()) $("#assessVer").value = ver;
    renderHost();
    $("#hostHint").textContent = "仅带入已有证据，不发请求。版本判定、本机核查与二进制读取须分别点击；请核对证据归属。";
  }

  function renderBinaryResult(bin) {
    const box = $("#binResult");
    if (!box) return;
    if (bin.error && !bin.elf && bin.verdict !== "INCONCLUSIVE") {
      box.innerHTML = `<div class="result-box warn"><div class="rb-head"><span class="rb-title">二进制核验失败</span></div>
        <div class="rb-line">${esc(bin.error)}</div></div>`;
      return;
    }
    const cls = bin.verdict === "VULNERABLE" ? "hot" : bin.verdict === "FIXED" ? "ok" : "warn";
    const syms = bin.symbols || {};
    const symLine = Object.keys(syms).map((k) => k + " = 0x" + Number(syms[k]).toString(16)).join(" · ");
    box.innerHTML = `<div class="result-box ${cls}">
      <div class="rb-head"><span class="rb-title">${esc(verdictLabel(bin.verdict))}</span>
        <span class="pill ${bin.verdict === "VULNERABLE" ? "hot" : bin.verdict === "FIXED" ? "safe" : "warn"}">${esc(bin.verdict)}</span></div>
      <div class="rb-line">构建版本：<b>${esc(bin.version || "未知")}</b> · 大小 ${esc(String(bin.size || 0))} 字节 · patched=${esc(bin.patched == null ? "未知" : String(bin.patched))}</div>
      <div class="rb-line">gadget 匹配：<b>${esc(bin.match_count ?? "未知")}/${esc(bin.match_total ?? "未知")}</b>${bin.gadget_match ? "（与 23.26.3 已知链一致）" : ""}</div>
      ${symLine ? `<div class="rb-line rb-mono">${esc(symLine)}</div>` : ""}
      ${bin.bss ? `<div class="rb-line rb-mono">.bss scratch = 0x${Number(bin.bss).toString(16)}</div>` : ""}
      <div class="rb-line rb-mono">${esc(bin.sha256 || "")}</div>
      ${bin.error ? `<div class="rb-line">诊断：${esc(bin.error)}</div>` : ""}
      ${(bin.notes || []).map((n) => `<div class="rb-line">· ${esc(n)}</div>`).join("")}
    </div>`;
  }

  async function doBinary(silent) {
    const auto = silent === true;
    const path = $("#binPath").value.trim();
    if (!path) { if (!auto) toast("请输入 Oracle 二进制路径", "warn"); return; }
    const btn = $("#btnBinary");
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = "核验中…";
    if (!auto) status("正在读取并解析 Oracle 二进制…");
    try {
      const data = await api("/api/binary", { path });
      const r = data.result;
      state.host.binary = r;
      evidenceChanged();
      renderBinaryResult(r);
      renderHost();
      if (r.error && !r.elf && r.verdict !== "INCONCLUSIVE") {
        if (!auto) { renderHostBanner("warn-b", "二进制核验失败", r.error, ""); toast("二进制核验失败：" + r.error, "err"); }
      } else {
        renderHostBanner(r.verdict === "VULNERABLE" ? "hit" : r.verdict === "FIXED" ? "ok" : "warn-b",
          verdictLabel(r.verdict), `${r.version || "未知版本"} · patched=${r.patched}`, r.source || "");
        if (!auto) toast("二进制核验完成：" + (verdictLabel(r.verdict)), r.verdict === "VULNERABLE" ? "warn" : "ok");
      }
      if (!auto) status("二进制核验完成");
    } catch (e) {
      if (!auto) { toast("二进制核验失败：" + e.message, "err"); status("二进制核验失败"); }
    } finally {
      btn.disabled = false;
      btn.textContent = old;
      refreshReportStats();
    }
  }

  // ---------------- 04 日志 ----------------

  async function autoFillLogsFromContext(force) {
    if (force !== true) return;
    if (state.busy) return toast("其他请求执行中，请等待完成", "warn");
    if (!consoleReady()) return toast("不可用：需先取得已验证目标回显", "warn");
    const target = state.verify.target;
    if (!confirmRisk(target, "从目标采集日志", "可能重新执行目标命令读取告警与监听器日志")) return;
    state.busy = true;
    const btn = $("#btnLogsAuto");
    if (btn) { btn.disabled = true; btn.textContent = "自动获取中…"; }
    status("正在从已验证目标自动获取日志…");
    try {
      const data = await api("/api/logs/auto", { target, authorized: true });
      state.logSource = "target";
      state.logScope = target;
      state.logCompleted = true;
      evidenceChanged();
      state.logs = data.hits || [];
      state.logStats = data.stats || {};
      state.logErrors = [];
      renderLogs(data);
      $("#logBar").style.width = "100%";
      toast(`已从目标自动获取日志：命中 ${state.logs.length} 条，高危 ${(state.logStats.high || 0)} 条`, state.logs.length ? "warn" : "ok");
      status("已自动获取目标日志");
    } catch (e) {
      toast("自动获取日志失败：" + e.message, "err");
    } finally {
      state.busy = false;
      if (btn) { btn.textContent = "确认后从已验证目标采集"; }
      refreshReportStats();
      refreshWorkflow();
    }
  }

  function renderLogs(data) {
    const stats = (data && data.stats) || state.logStats || {};
    stat("#logStats", "files", stats.files || 0);
    stat("#logStats", "lines", stats.lines || 0);
    stat("#logStats", "hits", stats.hits || 0);
    stat("#logStats", "high", stats.high || 0);
    const tbody = $("#logBody");
    if (!tbody) return;
    const hits = state.logs || [];
    const errs = state.logErrors || [];
    const note = $("#logSourceNote");
    if (note) note.textContent = (state.logScope || "尚无分析记录") + (state.logSource === "unknown" && hits.length ? " · 恢复记录来源未核实，不计取证统计" : "") + (errs.length ? " · 部分文件读取失败：" + errs.join("；") : "");
    if (!hits.length) {
      let msg = "没有命中记录";
      if (errs.length) msg += "：" + errs.join("；");
      tbody.innerHTML = `<tr class="empty-row"><td colspan="6">${esc(msg)}</td></tr>`;
      return;
    }
    tbody.innerHTML = hits.map((h) => {
      const lv = h.level === "high" ? ["hot", "高危"] : h.level === "med" ? ["med", "中危"] : ["low", "低危"];
      return `<tr>
        <td class="num nw">${esc(h.time)}</td>
        <td class="mono nw">${esc(h.source)}</td>
        <td><span class="pill ${lv[0]}">${lv[1]}</span></td>
        <td class="mono" style="font-size:10.5px;word-break:break-all" title="${esc(h.file)}">${esc(h.file)}:${esc(h.line_no)}</td>
        <td>${esc(h.rule)}<div class="muted" style="font-size:10px;white-space:normal">${esc(h.description || "")}</div></td>
        <td class="mono" style="font-size:10.5px;white-space:pre-wrap;word-break:break-all">${esc(h.snippet)}</td>
      </tr>`;
    }).join("");
  }

  async function doLogs() {
    if (state.busy) return toast("其他请求执行中，请等待完成", "warn");
    const dirs = [$("#logDir1").value.trim(), $("#logDir2").value.trim()].filter(Boolean);
    if (!dirs.length) return toast("请填写日志目录或文件路径", "warn");
    const btn = $("#btnLogs");
    btn.disabled = true;
    const old = btn.textContent;
    btn.textContent = "扫描中…";
    $("#logBar").style.width = "30%";
    status("正在扫描日志…");
    try {
      const data = await api("/api/logs", { dirs });
      state.logSource = Number((data.stats || {}).sample_files) > 0 || Number((data.stats || {}).sample_hits) > 0 || dirs.some(samplePath) || (data.hits || []).some(h => samplePath(h.file)) ? "sample" : "local";
      state.logScope = state.logSource === "sample" ? `包含演示日志（不计取证统计）；样例文件 ${(data.stats || {}).sample_files || 0} 个，样例命中 ${(data.stats || {}).sample_hits || 0} 条` : "用户指定本机路径：" + dirs.join("；");
      state.logCompleted = true;
      state.logs = data.hits || [];
      evidenceChanged();
      state.logStats = data.stats || {};
      state.logErrors = data.errors || [];
      renderLogs(data);
      $("#logBar").style.width = "100%";
      toast(`日志扫描完成：命中 ${state.logs.length} 条，高危 ${(state.logStats.high || 0)} 条`, state.logs.length ? "warn" : "ok");
      status(`日志扫描完成：${state.logs.length} 条命中`);
    } catch (e) {
      toast("日志扫描失败：" + e.message, "err");
      status("日志扫描失败");
      $("#logBar").style.width = "0%";
    } finally {
      btn.disabled = false;
      btn.textContent = old;
      refreshReportStats();
    }
  }

  // ---------------- 05 报告 ----------------

  function refreshReportStats() {
    stat("#reportStats", "scan", state.scan.length);
    let poc = "未验证";
    if (state.verify) {
      if (state.verify.mode === "rce") {
        poc = state.verify.verdict === "RCE_CONFIRMED" ? "RCE 已确认" : state.verify.verdict === "RCE_SENT_UNVERIFIED" ? "已触发/待确认" : "RCE 失败";
      } else {
        poc = state.verify.level === "bad" ? "路径可达 / 待核验" : state.verify.level === "ok" ? "版本基线 / 待核验" : "未确认";
      }
    }
    stat("#reportStats", "poc", poc);
    let host = "未执行";
    if (state.host.assess) host = state.host.assess.status;
    else if (state.host.binary) host = state.host.binary.verdict;
    else if (state.host.env) host = "本机环境已读取";
    stat("#reportStats", "host", VERDICT[host] ? verdictLabel(host) : host);
    stat("#reportStats", "logs", ["local", "target"].includes(state.logSource) ? state.logs.length : 0);
    refreshWorkflow();
    const done = $("#reportDone");
    if (done && state.lastReport) {
      done.hidden = false;
      $("#reportPath").textContent = (state.reportStale ? "旧报告（证据已变化或归属待核实，请重新生成）：" : "") + state.lastReport;
    }
  }

  async function doReport() {
    if (state.busy) return toast("其他请求执行中，请等待完成", "warn");
    if (state.scanOutOfSync) return toast("界面清空或排查未完成，服务端记录尚未同步。请完成一次安全排查后再生成，避免导出旧记录", "warn");
    if (state.logSource === "sample" || (state.logCompleted && state.logSource === "unknown")) return toast("不可生成真实取证报告：当前含演示或来源未核实日志。请先分析真实日志再生成，防止服务端混入样例", "warn");
    const btn = $("#btnReport");
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = "生成中…";
    try {
      const outdir = $("#outDir").value.trim() || "";
      const data = await api("/api/report", { outdir, open: true });
      if (!data.path) throw new Error("报告接口未返回文件路径");
      state.lastReport = data.path;
      state.reportStale = false;
      refreshReportStats();
      toast("报告已生成：" + data.path);
      status("报告已生成");
    } catch (e) {
      toast("生成报告失败：" + e.message, "err");
      status("生成报告失败");
    } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  }

  async function doOpenDir() {
    if (!state.info.reports && !$("#outDir").value.trim()) return toast("没有可打开的输出目录", "warn");
    try {
      await api("/api/open", { path: ($("#outDir").value.trim() || state.info.reports) });
    } catch (e) {
      toast("打开目录失败：" + e.message, "err");
    }
  }

  // ---------------- 06 修复 ----------------

  function repairSnippetNet() {
    return [
      "# 1) 限制 Oracle Net 1521 仅可信来源访问（示例，按实际网段/防火墙实施）",
      "#    iptables/nftables/云安全组/边界防火墙均可；WAF 通常看不到 Oracle Net 流量",
      "# 2) 如不需要 XDB HTTP/HTTPS，可在数据库内关闭对应端口：",
      "sqlplus / as sysdba <<'SQL'",
      "EXEC DBMS_XDB_CONFIG.SETHTTPPORT(0);",
      "EXEC DBMS_XDB_CONFIG.SETHTTPSPORT(0);",
      "SQL",
      "# 3) 如业务不需要 XDB HTTP 路径，在边界阻断 (PRESENTATION=HTTP) 访问",
    ].join("\n");
  }

  function repairSnippetPatch() {
    return [
      "# 核对补丁清单与实际版本",
      "$ORACLE_HOME/OPatch/opatch lsinventory -detail",
      "sqlplus / as sysdba <<'SQL'",
      "SET LINESIZE 200",
      "COL patch_id FORMAT A12",
      "COL action FORMAT A10",
      "COL status FORMAT A10",
      "COL description FORMAT A40",
      "SELECT patch_id, action, status, description FROM dba_registry_sqlpatch ORDER BY action_time;",
      "SELECT banner FROM v$version;",
      "SQL",
      "# 修复目标：23ai/Free 23.26.4+；19c 19.33+；21c 2026 年 12 月 CSPU (MOS Doc ID CPU465)",
    ].join("\n");
  }

  function doRepairDetect(showToast = true) {
    const vuln = state.scan.filter((r) => r.verdict === "VULNERABLE");
    const needs = state.scan.filter((r) => r.verdict === "NEEDS-INVENTORY");
    const fixed = state.scan.filter((r) => r.verdict === "FIXED");
    const inc = state.scan.filter((r) => !["VULNERABLE", "NEEDS-INVENTORY", "FIXED"].includes(r.verdict));
    const body = $("#repairDetectBody");
    const hint = $("#repairDetectHint");
    if (!state.scan.length && !state.host.assess && !state.host.binary) {
      body.innerHTML = '<div class="empty-tip">尚无排查或主机核验数据。请先到「排查」扫描目标，或在「主机」核查版本/二进制。</div>';
      if (hint) hint.textContent = "数据不足";
      if (showToast) toast("请先完成排查或主机核验", "warn");
      return;
    }
    const items = [];
    if (vuln.length) {
      items.push(`<div class="rd-item"><b>版本受影响（待核验）：</b>${vuln.length} 条返回记录命中版本区间（${esc(vuln.map((r) => r.target + (r.db_version ? " · " + r.db_version : "")).join("、"))}）→ 优先升级/打补丁并收敛暴露面</div>`);
    }
    if (needs.length) {
      items.push(`<div class="rd-item"><b>需核对补丁清单（21c）：</b>${needs.length} 个目标（${esc(needs.map((r) => r.target).join("、"))}）→ 用 opatch lsinventory / dba_registry_sqlpatch 核对 CPU465</div>`);
    }
    if (fixed.length) {
      items.push(`<div class="rd-item"><b>版本达到修复基线（待核验）：</b>${fixed.length} 条返回记录；仍建议复核 1521 暴露面与监听器访问控制</div>`);
    }
    if (inc.length) {
      items.push(`<div class="rd-item"><b>无法判定 / 不可达：</b>${inc.length} 个目标 → 确认端口可达性、服务名与目标版本</div>`);
    }
    if (state.host.assess) {
      const a = state.host.assess;
      items.push(`<div class="rd-item"><b>版本判定器：</b>${esc(a.version)} → ${esc(a.status)}（${esc(verdictLabel(a.status))}）</div>`);
    }
    if (state.host.binary && !state.host.binary.error) {
      const b = state.host.binary;
      items.push(`<div class="rd-item"><b>二进制核验：</b>${esc(verdictLabel(b.verdict))}（版本 ${esc(b.version || "未知")}，patched=${esc(String(b.patched))}）</div>`);
    }
    if (!items.length) items.push('<div class="rd-item">当前没有识别到需要紧急修复的目标，仍建议保持 1521/XDB 最小暴露面。</div>');
    body.innerHTML = items.join("");
    if (hint) hint.textContent = vuln.length ? "建议立即修复" : "已根据当前数据汇总";
    if (showToast) state.repairAssessed = true;
    refreshWorkflow();
    const kind = vuln.length ? "hit" : "warn-b";
    setBanner("#repairBanner", kind,
      vuln.length ? `${vuln.length} 条版本受影响记录（待核验），请核对补丁` : "已有证据已汇总 · 修复完成状态待复测",
      "仅本地评估，不执行修复；版本基线不等于修复验收。复测需在排查页手动开始。", "");
    const log = $("#repairLog");
    if (log) {
      log.innerHTML = `<div class="mini-log-line"><b>建议顺序：</b>①限制 TCP/1521 与不必要的 XDB HTTP 端口；②升级到 23.26.4+ / 19.33+ / 21c CPU465；③核对 opatch 与 dba_registry_sqlpatch；④重启后在「排查」页复测。</div>`;
    }
    if (showToast) toast("修复需求评估完成");
  }

  // ---------------- 07 运维管理 ----------------

  const OPS_SQL_TEMPLATES = [
    { name: "实例信息", sql: "SELECT instance_name, host_name, version, status, TO_CHAR(startup_time,'YYYY-MM-DD HH24:MI:SS') AS startup_time FROM v$instance" },
    { name: "数据库状态", sql: "SELECT name, db_unique_name, open_mode, log_mode, database_role FROM v$database" },
    { name: "用户会话", sql: "SELECT sid, serial#, username, status, machine, program, sql_id, event, last_call_et FROM v$session WHERE type='USER' ORDER BY status" },
    { name: "表空间使用", sql: "SELECT t.tablespace_name, NVL(df.total_mb,0) AS total_mb, NVL(fs.free_mb,0) AS free_mb, NVL(df.total_mb,0)-NVL(fs.free_mb,0) AS used_mb FROM dba_tablespaces t LEFT JOIN (SELECT tablespace_name, ROUND(SUM(bytes)/1024/1024,1) AS total_mb FROM dba_data_files GROUP BY tablespace_name) df ON df.tablespace_name=t.tablespace_name LEFT JOIN (SELECT tablespace_name, ROUND(SUM(bytes)/1024/1024,1) AS free_mb FROM dba_free_space GROUP BY tablespace_name) fs ON fs.tablespace_name=t.tablespace_name ORDER BY used_mb DESC" },
    { name: "Top SQL", sql: "SELECT * FROM (SELECT sql_id, ROUND(elapsed_time/1000000,2) AS elapsed_sec, executions, SUBSTR(REPLACE(sql_text, CHR(10), ' '),1,120) AS sql_text FROM v$sqlarea ORDER BY elapsed_time DESC) WHERE ROWNUM <= 20" },
    { name: "参数查询", sql: "SELECT name, value, isdefault FROM v$parameter WHERE name LIKE '%sga%' ORDER BY name" },
    { name: "数据文件", sql: "SELECT file#, name, ROUND(bytes/1024/1024,1) AS size_mb, autoextensible, ROUND(maxbytes/1024/1024,1) AS max_mb FROM v$datafile ORDER BY file#" },
    { name: "对象统计", sql: "SELECT owner, object_type, COUNT(*) AS cnt FROM dba_objects GROUP BY owner, object_type ORDER BY cnt DESC" },
  ];

  function valText(v) {
    if (v === null || v === undefined || v === "") return "-";
    return String(v);
  }

  function valTitle(v) {
    return String(v === null || v === undefined ? "" : v).slice(0, 400);
  }

  function opsTable(columns, rows) {
    if (!rows || !rows.length) return '<div class="ops-empty">暂无数据</div>';
    const head = columns.map((c) => `<th>${esc(c.label)}</th>`).join("");
    const body = rows.map((row) => {
      const tds = columns.map((c) => {
        const raw = c.key ? row[c.key] : "";
        const content = c.render ? c.render(row, raw) : esc(valText(raw));
        const cls = c.cls ? " " + c.cls : "";
        const title = c.key ? valTitle(raw) : "";
        return `<td class="${cls.trim()}" title="${esc(title)}">${content}</td>`;
      }).join("");
      return `<tr>${tds}</tr>`;
    }).join("");
    return `<div class="ops-table-wrap"><table class="ops-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function opsArrayTable(columns, rows) {
    if (!rows || !rows.length) return '<div class="ops-empty">查询成功，无返回行</div>';
    const head = (columns || []).map((c) => `<th>${esc(c)}</th>`).join("");
    const body = rows.map((row) => "<tr>" + row.map((v) => {
      const cls = typeof v === "number" ? "num" : "";
      return `<td class="${cls}" title="${esc(valTitle(v))}">${esc(valText(v))}</td>`;
    }).join("") + "</tr>").join("");
    return `<div class="ops-table-wrap"><table class="ops-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function opsTablespaceCols() {
    return [
      { key: "name", label: "表空间", cls: "mono" },
      { key: "type", label: "类型" },
      { key: "status", label: "状态" },
      { key: "total_mb", label: "总容量(MB)" },
      { key: "used_mb", label: "已用(MB)" },
      { key: "free_mb", label: "可用(MB)" },
      {
        key: "used_pct", label: "使用率",
        render: (r, v) => {
          if (v === null || v === undefined || v === "") return '<span class="mono">-</span>';
          const p = Math.max(0, Math.min(100, Number(v) || 0));
          const cls = p >= 90 ? "bad" : p >= 75 ? "warn" : "";
          return `<div style="display:flex;align-items:center;gap:8px"><div class="ops-bar ${cls}"><i style="width:${p}%"></i></div><span class="mono">${esc(p.toFixed(1))}%</span></div>`;
        },
      },
      { key: "files", label: "文件数" },
      { key: "autoext", label: "自动扩展" },
    ];
  }

  function opsWaitCols() {
    return [
      { key: "event", label: "等待事件", cls: "wrap" },
      { key: "wait_class", label: "等待类" },
      { key: "total_waits", label: "等待次数" },
      { key: "time_waited_sec", label: "累计等待(s)" },
      { key: "avg_wait_cs", label: "平均(厘秒)" },
    ];
  }

  function opsTopSQLCols() {
    return [
      { key: "sql_id", label: "SQL_ID", cls: "mono" },
      { key: "elapsed_sec", label: "累计耗时(s)" },
      { key: "executions", label: "执行次数" },
      { key: "avg_ms", label: "平均(ms)" },
      { key: "buffer_gets", label: "逻辑读" },
      { key: "disk_reads", label: "物理读" },
      { key: "rows_processed", label: "处理行数" },
      { key: "schema_name", label: "解析用户" },
      { key: "sql_text", label: "SQL 文本", cls: "wrap" },
    ];
  }

  function opsSessionsCols() {
    return [
      { key: "sid", label: "SID", cls: "mono" },
      { key: "serial", label: "SERIAL#", cls: "mono" },
      { key: "username", label: "用户" },
      {
        key: "status", label: "状态",
        render: (r, v) => {
          const s = String(v || "").toUpperCase();
          const cls = s === "ACTIVE" ? "ok" : s === "KILLED" ? "bad" : "muted";
          return `<span class="badge ${cls}">${esc(valText(v))}</span>`;
        },
      },
      { key: "machine", label: "客户端" },
      { key: "program", label: "程序" },
      { key: "sql_id", label: "SQL_ID", cls: "mono" },
      { key: "event", label: "等待事件" },
      { key: "elapsed_sec", label: "持续(s)" },
      { key: "logon_time", label: "登录时间" },
      {
        label: "操作",
        render: (r) => `<button class="ops-kill-btn" type="button" data-kill-sid="${esc(r.sid)}" data-kill-serial="${esc(r.serial)}">终止</button>`,
      },
    ];
  }

  function opsParamCols() {
    return [
      { key: "name", label: "参数名", cls: "mono" },
      { key: "value", label: "当前值", cls: "wrap" },
      { key: "isdefault", label: "默认" },
      { key: "ismodified", label: "已修改" },
      { key: "description", label: "说明", cls: "wrap" },
    ];
  }

  function opsCurrentSession() {
    return (state.ops.sessions || []).find((s) => s.id === state.ops.sessionId) || null;
  }

  function opsRenderConnBox() {
    const box = $("#opsConnBox");
    if (!box) return;
    const s = opsCurrentSession();
    if (!s) {
      box.innerHTML = '<div class="ops-empty">未连接</div>';
      return;
    }
    box.innerHTML = `<div class="oc-status"><span class="oc-dot"></span><span>已连接</span></div>
      <div class="oc-name">${esc(s.name || (s.user + "@" + s.host + ":" + s.port + "/" + s.service))}</div>
      <div class="oc-meta">${esc(s.host)}:${esc(s.port)}/${esc(s.service)}</div>
      <div class="oc-meta">${esc(s.user)}${s.role ? " · " + esc(s.role) : ""}${s.use_ssl ? " · SSL" : ""}</div>
      ${s.version ? `<div class="oc-meta">版本 ${esc(s.version)}</div>` : ""}
      ${s.instance_name ? `<div class="oc-meta">实例 ${esc(s.instance_name)}${s.instance_state ? " (" + esc(s.instance_state) + ")" : ""}</div>` : ""}
      <div class="oc-meta">连接于 ${esc(s.connected_at || "-")}</div>`;
  }

  function opsRenderSessionList() {
    const box = $("#opsSessions");
    if (!box) return;
    if (!state.ops.sessions || state.ops.sessions.length <= 1) {
      box.innerHTML = "";
      return;
    }
    box.innerHTML = `<div class="hint" style="margin:2px 0 4px">已连接实例（${state.ops.sessions.length}）</div>` +
      state.ops.sessions.map((s) => `<button class="ops-session-item${s.id === state.ops.sessionId ? " active" : ""}" type="button" data-ops-sess="${esc(s.id)}"><span>${esc(s.name)}</span><span>›</span></button>`).join("");
  }

  function opsShowWorkspace(show) {
    const ws = $("#opsWorkspace");
    const cc = $("#opsConnectCard");
    if (ws) ws.hidden = !show;
    if (cc) cc.hidden = show;
  }

  function clearOpsResults() {
    for (const id of ["opsOverview", "opsTablespaces", "opsSessionsTable", "opsTopSQL", "opsWaits", "opsParams", "opsAlertLog", "opsSqlResult"]) {
      $("#" + id).innerHTML = '<div class="ops-empty">当前会话尚未读取，请显式点击读取 / 刷新。</div>';
    }
    $("#opsFileContent").textContent = "当前会话尚未读取文件";
    $("#opsAlertNote").textContent = "";
    state.ops.params = [];
    state.ops.fileContent = "";
  }

  function opsSetSessions(list, currentId) {
    const previousId = state.ops.sessionId;
    state.ops.sessions = Array.isArray(list) ? list : [];
    if (currentId !== undefined) state.ops.sessionId = currentId;
    if (currentId === undefined && (!state.ops.sessionId || !state.ops.sessions.some((s) => s.id === state.ops.sessionId))) {
      state.ops.sessionId = state.ops.sessions.length ? state.ops.sessions[0].id : "";
    }
    if (state.ops.sessionId && !state.ops.sessions.some((s) => s.id === state.ops.sessionId)) {
      state.ops.sessionId = "";
    }
    if (previousId !== state.ops.sessionId) clearOpsResults();
    opsRenderConnBox();
    opsRenderSessionList();
    opsShowWorkspace(!!state.ops.sessionId);
  }

  function opsMaybeExpired(e) {
    const msg = String((e && e.message) || e || "");
    if (msg.indexOf("会话不存在") >= 0 || msg.indexOf("已断开") >= 0) {
      state.ops.sessionId = "";
      state.ops.sessions = [];
      opsRenderConnBox();
      opsRenderSessionList();
      opsShowWorkspace(false);
      toast("数据库连接已断开，请重新连接", "warn");
      return true;
    }
    return false;
  }

  function opsFillTemplates() {
    const box = $("#opsSqlTemplates");
    if (!box || box.dataset.ready === "1") return;
    box.dataset.ready = "1";
    box.innerHTML = OPS_SQL_TEMPLATES.map((t, i) => `<button class="ops-chip" type="button" data-ops-tpl="${i}">${esc(t.name)}</button>`).join("");
  }

  function opsRenderOverview(data) {
    const box = $("#opsOverview");
    if (!box) return;
    data = data || {};
    const inst = (data.instance && data.instance[0]) || {};
    const db = (data.database && data.database[0]) || {};
    const ver = (data.version && data.version[0]) || {};
    const stats = (data.session_stats && data.session_stats[0]) || {};
    const mem = data.memory || {};
    const tbs = data.tablespaces || [];
    const waits = data.wait_events || [];
    const pdbs = data.pdbs || [];
    const errors = data.errors || {};
    const uptimeMin = Number(inst.uptime_minutes);
    let uptime = "-";
    if (isFinite(uptimeMin)) {
      const m = Math.max(0, Math.round(uptimeMin));
      if (m < 60) uptime = m + " 分钟";
      else if (m < 1440) uptime = Math.floor(m / 60) + " 小时 " + (m % 60) + " 分";
      else uptime = Math.floor(m / 1440) + " 天 " + Math.floor((m % 1440) / 60) + " 小时";
    }
    const bannerStr = String(ver.banner || "");
    const vm = bannerStr.match(/Release\s+([0-9][0-9.]*)/);
    const fullVer = vm ? vm[1].replace(/[.,;]+$/, "") : valText(inst.version);
    const sga = mem.sga_mb != null ? Number(mem.sga_mb) : null;
    const pga = mem.pga_mb != null ? Number(mem.pga_mb) : null;
    const memText = (sga != null || pga != null)
      ? (sga != null ? sga.toFixed(1) : "0") + " / " + (pga != null ? pga.toFixed(1) : "0") + " MB"
      : "-";
    const cards = `
      <div class="ops-cards">
        <div class="ops-metric accent"><div class="k">实例状态</div><div class="v sm">${esc(valText(inst.status))}</div><div class="s">${esc(valText(inst.instance_name))} · ${esc(valText(inst.host_name))}</div></div>
        <div class="ops-metric"><div class="k">数据库版本</div><div class="v sm">${esc(fullVer)}</div><div class="s">${esc(String(valText(ver.banner)).slice(0, 56))}</div></div>
        <div class="ops-metric"><div class="k">运行时长</div><div class="v sm">${esc(uptime)}</div><div class="s">启动于 ${esc(valText(inst.startup_time))}</div></div>
        <div class="ops-metric"><div class="k">活跃 / 总会话</div><div class="v">${esc(valText(stats.active_sessions))} / ${esc(valText(stats.total_sessions))}</div><div class="s">用户会话 ${esc(valText(stats.user_sessions))}</div></div>
        <div class="ops-metric"><div class="k">SGA / PGA 已分配</div><div class="v sm">${esc(memText)}</div><div class="s">共享池与进程内存</div></div>
        <div class="ops-metric"><div class="k">数据库模式</div><div class="v sm">${esc(valText(db.open_mode))}</div><div class="s">${esc(valText(db.log_mode))} · ${esc(valText(db.database_role))}</div></div>
      </div>`;
    const kv = [];
    kv.push(kvItem("数据库名", valText(db.name), "唯一名 " + valText(db.db_unique_name)));
    kv.push(kvItem("归档 / 强制日志", valText(db.log_mode) + " / " + valText(db.force_logging), "闪回 " + valText(db.flashback_on)));
    kv.push(kvItem("启动时间 / 版本", valText(inst.startup_time), "发布版本 " + fullVer));
    if (pdbs.length) {
      kv.push(kvItem("可插拔数据库", pdbs.map((p) => valText(p.name) + "(" + valText(p.open_mode) + ")").join(" · "), ""));
    } else if (errors.pdbs) {
      kv.push(kvItem("可插拔数据库", "未读取", errors.pdbs));
    } else {
      kv.push(kvItem("可插拔数据库", "-", ""));
    }
    const infoCard = `<div class="card" style="margin-top:14px"><div class="card-head"><h2>实例与数据库信息</h2><span class="hint" title="${esc(valText(ver.banner))}">${esc(String(valText(ver.banner)).slice(0, 80))}</span></div><div class="kv-grid" style="grid-template-columns:repeat(2,minmax(0,1fr))">${kv.join("")}</div></div>`;
    let html = cards + infoCard;
    if (data.rce_mode) {
      html += `<div class="ops-msg warn ops-section">当前通过 RCE 通道精简模式读取（无需数据库账号）；部分汇总指标不可用</div>`;
    }
    html += `<div class="ops-section card flush"><div class="card-head pad"><h2>表空间使用（Top ${tbs.length}）</h2></div>${opsTable(opsTablespaceCols(), tbs)}</div>`;
    html += `<div class="ops-section card flush"><div class="card-head pad"><h2>等待事件（Top ${waits.length}）</h2></div>${opsTable(opsWaitCols(), waits)}</div>`;
    const errKeys = Object.keys(errors);
    if (errKeys.length) {
      html += `<div class="ops-msg warn ops-section">部分查询未成功：${errKeys.map((k) => esc(k) + " → " + esc(errors[k])).join("；")}</div>`;
    }
    box.innerHTML = html;
  }

  function opsRenderTablespaces(rows) {
    const box = $("#opsTablespaces");
    if (!box) return;
    const list = rows || [];
    box.innerHTML = `<div class="ops-msg" style="margin:12px">共 ${list.length} 个表空间 · 使用率 ≥ 75% 标黄，≥ 90% 标红</div>` + opsTable(opsTablespaceCols(), list);
  }

  function opsRenderSessions(rows) {
    const box = $("#opsSessionsTable");
    if (!box) return;
    const list = rows || [];
    const active = list.filter((r) => String(r.status || "").toUpperCase() === "ACTIVE").length;
    box.innerHTML = `<div class="ops-msg" style="margin:12px">共 ${list.length} 个用户会话，活动 ${active} 个</div>` + opsTable(opsSessionsCols(), list);
  }

  function opsRenderPerformance(data) {
    const top = $("#opsTopSQL");
    const waits = $("#opsWaits");
    const errors = (data && data.errors) || {};
    if (top) {
      top.innerHTML = (errors.top_sql ? `<div class="ops-msg err" style="margin:12px">${esc(errors.top_sql)}</div>` : "") + opsTable(opsTopSQLCols(), (data && data.top_sql) || []);
    }
    if (waits) {
      waits.innerHTML = (errors.wait_events ? `<div class="ops-msg err" style="margin:12px">${esc(errors.wait_events)}</div>` : "") + opsTable(opsWaitCols(), (data && data.wait_events) || []);
    }
  }

  function opsRenderParams() {
    const box = $("#opsParams");
    if (!box) return;
    const q = String(state.ops.paramQuery || "").trim().toLowerCase();
    const all = state.ops.params || [];
    const rows = all.filter((r) => {
      if (!q) return true;
      return ["name", "value", "description"].some((k) => String(r[k] == null ? "" : r[k]).toLowerCase().indexOf(q) >= 0);
    });
    const note = `<div class="ops-msg" style="margin:12px">共 ${all.length} 个参数，当前显示 ${rows.length} 个${q ? "（筛选：" + esc(q) + "）" : ""}</div>`;
    box.innerHTML = note + opsTable(opsParamCols(), rows);
  }

  function opsRenderAlertLog(rows, note) {
    const noteBox = $("#opsAlertNote");
    const box = $("#opsAlertLog");
    if (noteBox) noteBox.innerHTML = note ? `<div class="ops-msg warn" style="margin:12px">${esc(note)}</div>` : "";
    if (box) box.innerHTML = opsTable([
      { key: "ts", label: "时间", cls: "mono" },
      { key: "message", label: "日志内容", cls: "wrap" },
    ], rows || []);
  }

  function opsRenderSqlResult(data) {
    const box = $("#opsSqlResult");
    if (!box) return;
    if (data.kind === "query") {
      const msg = `<div class="ops-msg ok">查询成功 · 返回 ${esc(data.row_count)} 行${data.truncated ? "（已达 200 行上限，已截断）" : ""} · ${esc(data.elapsed_ms)} ms<br><span class="mono">${esc(data.sql || "")}</span></div>`;
      box.innerHTML = msg + opsArrayTable(data.columns || [], data.rows || []);
    } else {
      box.innerHTML = `<div class="ops-msg ok">${esc(data.message || "执行成功")} · ${esc(data.elapsed_ms)} ms<br><span class="mono">${esc(data.sql || "")}</span></div>`;
    }
  }

  async function opsLoadTab(tab) {
    const sid = state.ops.sessionId;
    if (!sid) return;
    const map = { overview: "overview", tablespaces: "tablespaces", sessions: "sessions", performance: "performance", parameters: "parameters", alertlog: "alertlog" };
    const action = map[tab];
    if (!action) return;
    if (state.busy) return toast("其他请求执行中，请等待完成", "warn");
    if (!opsAuthorize("读取运维数据：" + tab)) return;
    const targetSel = { overview: "#opsOverview", tablespaces: "#opsTablespaces", sessions: "#opsSessionsTable", parameters: "#opsParams", alertlog: "#opsAlertLog" }[tab];
    const target = targetSel ? $(targetSel) : null;
    if (target) target.innerHTML = '<div class="ops-loading">加载中…</div>';
    if (tab === "performance") {
      if ($("#opsTopSQL")) $("#opsTopSQL").innerHTML = '<div class="ops-loading">加载中…</div>';
      if ($("#opsWaits")) $("#opsWaits").innerHTML = '<div class="ops-loading">加载中…</div>';
    }
    try {
      const data = await api("/api/ops/action", { session_id: sid, action, authorized: true });
      if (state.ops.sessionId !== sid) return;
      if (tab === "overview") opsRenderOverview(data.data || {});
      else if (tab === "tablespaces") opsRenderTablespaces(data.rows || []);
      else if (tab === "sessions") opsRenderSessions(data.rows || []);
      else if (tab === "performance") opsRenderPerformance(data);
      else if (tab === "parameters") {
        state.ops.params = data.rows || [];
        opsRenderParams();
      } else if (tab === "alertlog") opsRenderAlertLog(data.rows || [], data.note || "");
    } catch (e) {
      if (opsMaybeExpired(e)) return;
      if (target) target.innerHTML = `<div class="ops-msg err" style="margin:12px">加载失败：${esc(e.message)}</div>`;
      toast("加载失败：" + e.message, "err");
    }
  }

  function opsSwitchTab(tab) {
    state.ops.tab = tab;
    $$("#opsNav .ops-nav-item").forEach((el) => el.classList.toggle("active", el.dataset.tab === tab));
    $$("#page-ops .ops-panel").forEach((el) => el.classList.toggle("active", el.dataset.panel === tab));
    if (tab === "sql") {
      opsFillTemplates();
      return;
    }
    if (tab === "files") {
      const session = opsCurrentSession();
      const ready = !!session && session.mode === "rce";
      $("#opsFilesReason").textContent = ready ? "当前 RCE 会话；每次读取均需确认目标、路径与风险" : "不可用：文件管理仅支持已连接的 RCE 会话；数据库账号模式不提供目标主机文件读取";
      for (const id of ["btnOpsFileList", "btnOpsFileRead", "btnOpsFileDownload"]) {
        $("#" + id).disabled = !ready;
        $("#" + id).title = ready ? "点击后逐次确认" : "不可用：需已连接的 RCE 会话";
      }
      const inp = $("#opsFilePath");
      if (inp && !inp.value.trim()) inp.value = "$ORACLE_BASE/diag/rdbms";
      return;
    }
    // 导航仅切换视图；显式读取按钮负责请求。
  }

  function opsOnEnter() {
    opsFillTemplates();
    opsShowWorkspace(!!state.ops.sessionId);
    if (state.ops.sessionId) opsSwitchTab(state.ops.tab || "overview");
    syncOpsAvailability();
  }

  function syncOpsAvailability() {
    const rce = $("#opsMode").value === "rce";
    const ready = consoleReady();
    const note = $("#opsRiskNote");
    if (note) note.textContent = rce ? (ready ? "RCE 通道目标：" + state.verify.target + "；每次读取、SQL 或文件请求都会确认风险" : "不可用：RCE 通道需先阅读须知并取得目标回显；可切换数据库账号连接") : "数据库账号模式：显式连接后，点击读取 / 刷新才发请求。写操作另需确认。";
    $("#btnOpsConnect").disabled = state.busy || (rce && !ready);
  }

  function opsAuthorize(action, detail = "") {
    const s = opsCurrentSession();
    // 未知会话不按低风险处理，必须重新连接以核实模式与目标。
    if (!s) { toast("会话来源未核实，请重新连接", "warn"); return false; }
    if (s.mode !== "rce") return true;
    return confirmRisk(s.target || s.host, action, detail);
  }

  async function opsConnect() {
    if (state.busy) return toast("其他请求执行中，请等待完成", "warn");
    const modeSel = $("#opsMode");
    const mode = modeSel ? modeSel.value : "rce";
    const btn = $("#btnOpsConnect");
    const old = btn ? btn.textContent : "";
    if (mode === "rce") {
      if (!(state.verify && state.verify.console_ready)) {
        return toast("RCE 通道需要先在「RCE 验证探测」中成功回显；也可切换为数据库账号连接", "warn");
      }
      if (!confirmRisk(state.verify.target, "连接 RCE 运维通道")) return;
      if (btn) { btn.disabled = true; btn.textContent = "连接中…"; }
      try {
        const data = await api("/api/ops/connect", {
          mode: "rce",
          authorized: true,
          target: state.verify.target,
          callback_url: state.verify.callback_url || "",
        });
        state.ops.tab = "overview";
        opsSetSessions(data.sessions || [data.session], data.session.id);
        opsSwitchTab("overview");
        toast("RCE 通道已连接；尚未读取总览，请显式点击读取");
        status("已连接 " + data.session.name);
      } catch (e) {
        toast("RCE 连接失败：" + e.message, "err");
        status("连接失败");
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = old || "连接并管理"; }
      }
      return;
    }
    const host = ($("#opsHost").value || "").trim();
    const port = Number($("#opsPort").value) || 1521;
    const service = ($("#opsService").value || "").trim();
    const user = ($("#opsUser").value || "").trim();
    const password = $("#opsPass").value || "";
    if (!host) return toast("请填写数据库主机地址", "warn");
    if (!service) return toast("请填写 Oracle 服务名（如 FREEPDB1 / FREEXDB）", "warn");
    if (!user) return toast("请填写数据库用户名", "warn");
    if (!password) return toast("请填写数据库密码", "warn");
    if (btn) { btn.disabled = true; btn.textContent = "连接中…"; }
    try {
      const data = await api("/api/ops/connect", {
        host, port, service, user, password,
        role: $("#opsRole").value,
        use_ssl: !!($("#opsSSL") && $("#opsSSL").checked),
        ssl_verify: !!($("#opsSSLVerify") && $("#opsSSLVerify").checked),
      });
      const pwdInput = $("#opsPass");
      if (pwdInput) pwdInput.value = "";
      state.ops.tab = "overview";
      opsSetSessions(data.sessions || [data.session], data.session.id);
      opsSwitchTab("overview");
      toast(data.message || "已连接 Oracle 实例");
      status("已连接 " + data.session.name);
    } catch (e) {
      toast("连接失败：" + e.message, "err");
      status("连接失败");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = old || "连接并管理"; }
    }
  }

  async function opsDisconnect() {
    const id = state.ops.sessionId;
    if (!id) return;
    try {
      const data = await api("/api/ops/disconnect", { session_id: id });
      state.ops.sessionId = "";
      state.ops.tab = "overview";
      state.ops.params = [];
      state.ops.paramQuery = "";
      state.ops.fileContent = "";
      const fileBox = $("#opsFileContent");
      if (fileBox) fileBox.textContent = "文件列表 / 内容将显示在这里";
      const sqlInput = $("#opsSqlInput");
      if (sqlInput) sqlInput.value = "";
      const sqlResult = $("#opsSqlResult");
      if (sqlResult) sqlResult.innerHTML = '<div class="ops-empty">执行结果将显示在这里</div>';
      opsSetSessions(data.sessions || [], "");
      toast("已断开连接");
      status("已断开数据库连接");
    } catch (e) {
      if (!opsMaybeExpired(e)) toast("断开失败：" + e.message, "err");
    }
  }

  async function opsRunSql() {
    const sid = state.ops.sessionId;
    if (!sid) return toast("请先连接 Oracle 实例", "warn");
    const input = $("#opsSqlInput");
    const sql = (input.value || "").trim();
    if (!sql) { toast("请输入 SQL 语句", "warn"); input.focus(); return; }
    if (sql.length > 20000) return toast("SQL 语句过长（最大 20000 字节）", "warn");
    const allowWrite = !!($("#opsAllowWrite") && $("#opsAllowWrite").checked);
    if (!opsAuthorize("执行 SQL", sql)) return;
    if (allowWrite && !window.confirm("已允许自动提交写操作，可能改变数据库。确认目标 " + (opsCurrentSession().target || opsCurrentSession().host) + " 与 SQL：\n" + sql)) return;
    const btn = $("#btnOpsRunSql");
    const old = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "执行中…"; }
    const resultBox = $("#opsSqlResult");
    if (resultBox) resultBox.innerHTML = '<div class="ops-loading">执行中…</div>';
    try {
      const data = await api("/api/ops/sql", { session_id: sid, sql, allow_write: allowWrite, max_rows: 200, authorized: true });
      if (state.ops.sessionId !== sid) return;
      opsRenderSqlResult(data);
      status("SQL 执行完成（" + data.elapsed_ms + " ms）");
    } catch (e) {
      if (state.ops.sessionId !== sid) return;
      if (opsMaybeExpired(e)) return;
      if (resultBox) resultBox.innerHTML = `<div class="ops-msg err">执行失败：${esc(e.message)}</div>`;
      status("SQL 执行失败");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = old || "执行 SQL"; }
    }
  }

  async function opsFileAction(action) {
    const sid = state.ops.sessionId;
    if (!sid) return toast("请先连接 Oracle 实例", "warn");
    const inp = $("#opsFilePath");
    const path = (inp && inp.value || "").trim();
    if (!path) { if (inp) inp.focus(); return toast("请填写目录或文件路径（支持 $ORACLE_BASE 等环境变量）", "warn"); }
    if (!opsAuthorize(action === "list" ? "列出目标目录" : "读取目标文件", path)) return;
    const box = $("#opsFileContent");
    if (box) box.textContent = action === "list" ? "正在读取目录…" : "正在读取文件…";
    try {
      const data = await api("/api/ops/files", { session_id: sid, action, path, authorized: true });
      if (state.ops.sessionId !== sid) return;
      state.ops.fileContent = data.content || "";
      if (box) box.textContent = state.ops.fileContent || "（空）";
      toast(action === "list" ? "目录读取完成" : "文件读取完成");
      status(action === "list" ? "目录：" + path : "文件：" + path);
    } catch (e) {
      if (opsMaybeExpired(e)) return;
      if (box) box.textContent = "操作失败：" + e.message;
      toast((action === "list" ? "读取目录" : "读取文件") + "失败：" + e.message, "err");
    }
  }

  async function opsFileDownload() {
    const sid = state.ops.sessionId;
    if (!sid) return toast("请先连接 Oracle 实例", "warn");
    const inp = $("#opsFilePath");
    const path = (inp && inp.value || "").trim();
    if (!path) return toast("请填写要下载的文件路径", "warn");
    if (!opsAuthorize("读取并下载目标文件", path)) return;
    const box = $("#opsFileContent");
    if (box) box.textContent = "正在读取待下载文件…";
    try {
      const data = await api("/api/ops/files", { session_id: sid, action: "read", path, authorized: true });
      const content = data.content || "";
      state.ops.fileContent = content;
      if (box) box.textContent = content;
      const base = path.replace(/[\\/]+$/, "").replace(/[\\/]/g, "/").split("/").pop() || "file.txt";
      const blob = new Blob([content], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = base;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast("已下载：" + base);
    } catch (e) {
      if (opsMaybeExpired(e)) return;
      if (box) box.textContent = "下载失败：" + e.message;
      toast("下载失败：" + e.message, "err");
    }
  }

  async function opsKillSession(sidStr, serialStr, btn) {
    const sid = state.ops.sessionId;
    if (!sid) return;
    if (btn.dataset.armed !== "1") {
      btn.dataset.armed = "1";
      btn.classList.add("armed");
      btn.textContent = "确认终止";
      toast(`再次点击确认终止会话 SID=${sidStr}, SERIAL#=${serialStr}`, "warn");
      setTimeout(() => {
        if (btn.isConnected && btn.dataset.armed === "1") {
          btn.dataset.armed = "";
          btn.classList.remove("armed");
          btn.textContent = "终止";
        }
      }, 4000);
      return;
    }
    if (!opsAuthorize("终止数据库会话", `SID=${sidStr}, SERIAL#=${serialStr}`)) return;
    if (!window.confirm(`确认终止 ${opsCurrentSession().target || opsCurrentSession().host} 的会话 SID=${sidStr}, SERIAL#=${serialStr}？可能中断事务。`)) return;
    btn.dataset.armed = "";
    btn.classList.remove("armed");
    btn.disabled = true;
    btn.textContent = "终止中…";
    try {
      const data = await api("/api/ops/kill", { session_id: sid, sid: Number(sidStr), serial: Number(serialStr), authorized: true });
      toast(data.message || "已提交终止会话");
      status("已提交终止；请显式刷新核对结果");
    } catch (e) {
      if (!opsMaybeExpired(e)) {
        toast("终止会话失败：" + e.message, "err");
        btn.disabled = false;
        btn.textContent = "终止";
      }
    }
  }

  // ---------------- 初始化与事件 ----------------

  function bindEvents() {
    $$('[data-design]').forEach(el => el.addEventListener("click", () => applyDesign(el.dataset.design)));
    $$('[data-flow]').forEach(el => el.addEventListener("click", () => switchPage(el.dataset.flow)));
    $("#btnNextStep").addEventListener("click", () => switchPage($("#btnNextStep").dataset.page));
    $("#btnConsentClose").addEventListener("click", closeConsentModal);
    $("#btnOpsRefreshOverview").addEventListener("click", () => opsLoadTab("overview"));
    $("#opsMode").addEventListener("change", syncOpsAvailability);
    $("#targets").addEventListener("input", updateScanStats);
    $$(".field").forEach(field => {
      const label = field.querySelector("label");
      const input = field.querySelector("input, select, textarea");
      if (label && input && input.id) label.setAttribute("for", input.id);
    });
    $$("input,textarea,select").forEach(input => {
      if (!input.labels || !input.labels.length) input.setAttribute("aria-label", input.getAttribute("placeholder") || input.id);
    });
    $("#targets").setAttribute("aria-label", "目标清单，每行一个已授权目标");
    $("#swVerify").setAttribute("aria-label", "校验 TLS 证书");
    $$('[data-copy]').forEach(button => button.setAttribute("aria-label", "复制" + (button.dataset.copy === "reqText" ? "请求摘要" : "响应回显")));
    document.addEventListener("keydown", event => {
      if ($("#consentModal").hidden) return;
      if (event.key === "Escape") { event.preventDefault(); closeConsentModal(); return; }
      if (event.key !== "Tab") return;
      const buttons = $$("button:not(:disabled),a[href],input:not(:disabled),[tabindex='0']", $("#consentModal"));
      const first = buttons[0], last = buttons[buttons.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    });
    $$("#nav .step").forEach((el) => el.addEventListener("click", () => switchPage(el.dataset.page)));
    bindSwitch($("#swVerify"));
    $$("[data-copy]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.dataset.copy);
        copyText(target ? target.textContent : "", "内容");
      });
    });

    $("#btnScan").addEventListener("click", doScan);

    const btnConsent = $("#btnConsent");
    if (btnConsent) btnConsent.addEventListener("click", signConsent);

    $("#btnLabTargets").addEventListener("click", () => {
      const ta = $("#targets");
      ta.value = "127.0.0.1:1521\nhttp://127.0.0.1:8080/";
      updateScanStats();
      toast("已填入本地靶场目标，未发送请求；点击开始排查才连接");
    });
    $("#btnLocalScan").addEventListener("click", () => {
      $("#targets").value = "127.0.0.1:1521\nhttp://127.0.0.1:8080/";
      doScan();
    });
    $("#btnClearTargets").addEventListener("click", () => {
      if (state.busy) return toast("任务执行中，暂不能清空结果", "warn");
      $("#targets").value = "";
      $("#scanBody").innerHTML = '<tr class="empty-row"><td colspan="6">还没有结果，填入目标后点「开始排查」</td></tr>';
      state.scan = [];
      state.scanCompleted = false;
      state.scanOutOfSync = true;
      state.selectedTarget = "";
      evidenceChanged();
      resetScanStats();
      updateScanStats();
      $("#scanDetailCard").hidden = true;
      $("#scanBar").style.width = "0%";
      refreshReportStats();
    });

    $$("#modeSeg .seg-item").forEach((el) => el.addEventListener("click", () => setMode(el.dataset.mode)));
    $("#btnPoc").addEventListener("click", doVerify);
    $("#btnRun").addEventListener("click", runCmd);
    $("#cmdInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); runCmd(); return; }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        if (!state.cmdHistory.length) return;
        if (state.cmdCursor > 0) state.cmdCursor--;
        else state.cmdCursor = 0;
        $("#cmdInput").value = state.cmdHistory[state.cmdCursor] || "";
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        if (!state.cmdHistory.length) return;
        if (state.cmdCursor < state.cmdHistory.length - 1) state.cmdCursor++;
        else { state.cmdCursor = state.cmdHistory.length; $("#cmdInput").value = ""; return; }
        $("#cmdInput").value = state.cmdHistory[state.cmdCursor] || "";
      }
    });

    $("#btnHost").addEventListener("click", () => doHostEnv(false));
    $("#btnAssess").addEventListener("click", () => doAssess(false));
    $("#btnBinary").addEventListener("click", () => doBinary(false));

    $("#btnLogs").addEventListener("click", doLogs);
    $("#btnLogsAuto").addEventListener("click", () => autoFillLogsFromContext(true));
    $("#btnSampleLogs").addEventListener("click", () => {
      const samples = (state.info && state.info.samples) || "";
      if (!samples) return toast("未获取到示例目录", "warn");
      $("#logDir1").value = samples;
      $("#logDir2").value = "";
      toast("已填入示例日志目录：" + samples);
    });

    $("#btnReport").addEventListener("click", doReport);
    $("#btnOpenDir").addEventListener("click", doOpenDir);

    $("#btnRepairDetect").addEventListener("click", () => doRepairDetect(true));
    $("#btnCopyNet").addEventListener("click", () => copyText(repairSnippetNet(), "网络收敛命令"));
    $("#btnCopyPatch").addEventListener("click", () => copyText(repairSnippetPatch(), "补丁核验命令"));
    $("#btnGoScan").addEventListener("click", () => {
      switchPage("scan");
      $("#targets").focus();
    });

    // ---- 07 运维管理事件 ----
    $("#btnOpsConnect").addEventListener("click", opsConnect);
    $("#btnOpsDisconnect").addEventListener("click", opsDisconnect);
    $("#btnOpsLabFill").addEventListener("click", () => {
      $("#opsHost").value = "127.0.0.1";
      $("#opsPort").value = "1521";
      $("#opsService").value = "FREEPDB1";
      $("#opsUser").value = "system";
      $("#opsPass").value = "Oracle12345";
      $("#opsRole").value = "NORMAL";
      toast("已填入本地靶场连接信息：127.0.0.1:1521/FREEPDB1 · system / Oracle12345");
    });
    $$("#opsNav .ops-nav-item").forEach((el) => el.addEventListener("click", () => opsSwitchTab(el.dataset.tab)));
    $("#opsSessions").addEventListener("click", (e) => {
      const item = e.target.closest("[data-ops-sess]");
      if (!item) return;
      if (state.ops.sessionId !== item.dataset.opsSess) clearOpsResults();
      state.ops.sessionId = item.dataset.opsSess;
      opsRenderConnBox();
      opsRenderSessionList();
      opsSwitchTab(state.ops.tab || "overview");
    });
    $("#opsSessionsTable").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-kill-sid]");
      if (btn) opsKillSession(btn.dataset.killSid, btn.dataset.killSerial, btn);
    });
    $("#opsParamSearch").addEventListener("input", (e) => {
      state.ops.paramQuery = e.target.value || "";
      opsRenderParams();
    });
    $("#opsSqlTemplates").addEventListener("click", (e) => {
      const chip = e.target.closest("[data-ops-tpl]");
      if (!chip) return;
      const tpl = OPS_SQL_TEMPLATES[Number(chip.dataset.opsTpl)];
      if (!tpl) return;
      $("#opsSqlInput").value = tpl.sql;
      $("#opsSqlInput").focus();
      toast("已填入模板 SQL：" + tpl.name);
    });
    $("#opsSqlInput").addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); opsRunSql(); }
    });
    $("#btnOpsRunSql").addEventListener("click", opsRunSql);
    $("#btnOpsRefreshTables").addEventListener("click", () => opsLoadTab("tablespaces"));
    $("#btnOpsRefreshSessions").addEventListener("click", () => opsLoadTab("sessions"));
    $("#btnOpsRefreshPerf").addEventListener("click", () => opsLoadTab("performance"));
    $("#btnOpsRefreshParams").addEventListener("click", () => opsLoadTab("parameters"));
    $("#btnOpsRefreshAlert").addEventListener("click", () => opsLoadTab("alertlog"));
    $("#btnOpsFileList").addEventListener("click", () => opsFileAction("list"));
    $("#btnOpsFileRead").addEventListener("click", () => opsFileAction("read"));
    $("#btnOpsFileDownload").addEventListener("click", opsFileDownload);
  }

  async function init() {
    bindEvents();
    applyDesign("light");
    updateScanStats();
    refreshWorkflow();
    setMode("rce");
    renderHost();
    await loadConsent();
    try {
      const info = await getInfo();
      state.info = info;
      state.lab = info.lab || {};
      if (info.consent) state.consent = info.consent;
      renderLabChips(state.lab);
      setConsentUI();
      const hn = $("#hostName");
      if (hn && info.host) hn.textContent = info.host;
      const outDir = $("#outDir");
      if (outDir && !outDir.value) outDir.value = info.reports || "";
      const binPath = $("#binPath");
      if (binPath && !binPath.value) binPath.value = "docker:o24-lab:/opt/oracle/product/26ai/dbhomeFree/bin/oracle";
      updateOobInfo(info);
    } catch (e) {
      toast("初始化信息获取失败：" + e.message, "err");
    }
    try {
      const d = await getState();
      if (!d.ok) return;
      if (d.scan && d.scan.length) {
        state.scan = d.scan;
        $("#scanBody").innerHTML = "";
        d.scan.forEach(scanRow);
        updateScanStats();
        $("#scanBar").style.width = "100%";
      }
      if (d.verify) {
        renderVerify(d.verify);
      }
      if (d.host) {
        state.host = { env: null, assess: null, binary: null, ...d.host };
        if (d.host.env) {
          renderHostBanner(d.host.env.level === "ok" ? "ok" : "warn-b", d.host.env.verdict_text || "主机环境已读取", "从上次会话恢复", "");
        }
        if (d.host.assess) {
          const r = d.host.assess;
          const m = ASSESS[r.status] || ASSESS.UNKNOWN;
          const cls = r.status === "VULNERABLE" ? "hot" : r.status === "FIXED" ? "ok" : "warn";
          $("#assessResult").innerHTML = `<div class="result-box ${cls}">
            <div class="rb-head"><span class="rb-title">${esc(r.version || "")}</span><span class="pill ${m[0]}">${esc(verdictLabel(r.status))}</span></div>
            ${(r.notes || []).map((n) => `<div class="rb-line">· ${esc(n)}</div>`).join("")}
          </div>`;
        }
        if (d.host.binary) {
          renderBinaryResult(d.host.binary);
        }
        renderHost();
      }
      if (Array.isArray(d.logs)) {
        state.logs = d.logs;
        state.logCompleted = !!(d.logs.length || Object.keys(d.log_stats || {}).length || (d.log_errors || []).length);
        state.logSource = d.logs.some(h => samplePath(h.file)) ? "sample" : "unknown";
        state.logScope = state.logSource === "sample" ? "恢复的演示样例（不计取证统计）" : "恢复记录 · 来源未核实（不计取证统计）";
        state.logStats = d.log_stats || {};
        state.logErrors = d.log_errors || [];
        renderLogs({ stats: state.logStats });
        $("#logBar").style.width = "100%";
        if (!$("#logDir1").value && d.logs[0] && d.logs[0].file) {
          const dir = d.logs[0].file.replace(/[\\/][^\\/]+$/, "");
          $("#logDir1").value = dir;
        }
      }
      if (d.cmdlog && d.cmdlog.length) {
        state.cmdlog = d.cmdlog;
        restoreConsole();
      }
      if (d.last_report) {
        state.lastReport = d.last_report;
        state.reportStale = true;
      }
    } catch (e) { /* ignore restore errors */ }
    syncConsole();
    refreshReportStats();
    status("就绪");
  }

  document.addEventListener("DOMContentLoaded", init);
})();
