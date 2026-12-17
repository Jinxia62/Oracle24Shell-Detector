<div align="center">

# Oracle24Shell 检测验证台

**CVE-2026-127507 · Oracle Database XML DB (XDB) 预认证 RCE 的安全排查与证据核验工作台**

单文件 Go 程序 · 界面仅绑定 127.0.0.1 · 零运行时外部服务

[English](#oracle24shell-detection--verification-bench--english) · [快速开始](#快速开始) · [工作链](#工作链一条可审计的证据链) · [安全边界](#安全边界怎么防止误用与误判)

</div>

---

## 这是什么

一个面向**已授权资产**的 Oracle 数据库安全核验工作台。它把一次完整的核验拆成五步——**资产排查 → 证据核验 → 日志分析 → 取证报告 → 修复复测**——并且坚持一条原则：

> **版本像受影响，不等于入口可达；入口可达，不等于二进制未打补丁；二进制未打补丁，不等于命令真的能在目标上执行。**

工具界面上每一条结论都带"（待核验）"字样，报告里四类证据分开记录，任何一层都不允许被另一层顶替。这不是修辞，而是代码里的判定分支和 UI 状态机。

## 授权与适用范围

- 仅用于**你拥有**或**已获书面授权**的资产、隔离靶场与模拟端点。
- 默认工作链只做**无副作用探测**：TNS 握手、`NA` 版本指纹、无认证 GET、正常形态的 `aws "a":probe`。
- **触发型 Authorization 与 RCE 验证不在工作链里**，它是独立入口，逐次确认，永不自动执行。
- 首次启动必须阅读《用户须知与风险告知》；点"暂不确认"仍可回到工作台做安全排查，但高风险入口保持关闭。

## 工作链：一条可审计的证据链

![工作链与证据分层](docs/img/architecture.svg)

页面之间保留**当前目标**与**已有证据**：排查返回的记录会带着版本指纹与入口信息进入证据核验，核验结论再进入日志分析与报告。排查结果与当前页面不同步时，报告页会拒绝生成，避免把旧证据写成新结论。

## 界面导览

### 00 · 用户须知与风险告知

![用户须知](docs/img/01-consent.png)

确认记录只写入本机 `consent.json`，仅表示"已阅读"，不构成任何目标的授权——高风险操作每次仍需单独确认。

### 01 · 资产排查

![排查结果](docs/img/20-scan-results.png)

支持 `IP`、`host:port`、`http(s)://URL` 混排。每条记录给出判定、数据库版本、入口与指纹、耗时，以及"详情 / 去验证"的下一步动作。判定分为 **版本受影响（待核验）· 版本达到修复基线（待核验）· 无法判定 / 不可达** 三档，不可达与判定失败不会被折叠成"安全"。

### 02 · 证据核验

![主机与补丁核验](docs/img/13-host-rows.png)

版本区间判定器、本机环境核查、Oracle 二进制 ELF64 profile（符号 / 补丁特征 / gadget 匹配）各自独立触发、独立记录归属。主机名默认脱敏显示（`DESKTO***`），完整主机名需要显式设置 `ORACLE24SHELL_SHOW_HOST=1`。

### 03 · 日志分析

![日志狩猎](docs/img/24-logs.png)

内置 6 条规则扫描服务端日志目录：

| 规则 | 关注点 |
|---|---|
| aws 空引号触发头 | 下溢触发形态的原始请求特征 |
| aws 空用户名凭据 | `qmhParseAuth` 解析路径的触发形态 |
| qmhParseAuth 相关记录 | 认证解析函数名与拒绝/审计记录 |
| 后利用 / OOB 行为特征 | `/dev/tcp` 回连、`curl` 回传、临时落地文件 |
| Oracle 进程异常子命令 | `sh` / `wget` / `nc` 等不属于数据库工作负载的子进程 |
| XDB 认证交互特征 | XDB HTTP 摘要认证握手与异常 |

**样例日志与真实命中分账**：演示样例单独计数并明确标注"不计取证统计"，报告里也不会混进真实检出结论。

### 04 · 取证报告

![取证报告页](docs/img/14-report.png)

产出**自包含 HTML**（内嵌样式、全量转义、无外部请求、不含界面令牌），可直接归档或转发。参考链接与修复区间沿用项目资料，界面上明确标注"本轮未联网核验"。

### 05 · 修复与复测

![修复与加固](docs/img/15-repair.png)

网络收敛、官方补丁、复测指引三类操作，命令**只复制、不执行**。复测必须回到排查页重跑，用新证据核对修复基线——版本状态本身不能证明修复完成。

### 独立入口 · 高风险验证

![高风险验证闸门](docs/img/21-verify.png)

探测轨迹、请求摘要、命令回显在这里逐步骤展开。执行前需要界面确认框 + 请求体 `authorized:true`；OOB 回显监听只在确认后才启动。

### 三套视觉方向

| 浅色专业（默认） | 深色安全 | 简洁引导 |
|---|---|---|
| ![浅色](docs/img/20-scan-results.png) | ![深色](docs/img/22-dark-results.png) | ![引导](docs/img/23-guided-results.png) |

同一套信息架构，切换不丢上下文，也不改变任何判定口径。

## 安全边界：怎么防止误用与误判

**访问控制**

- HTTP 服务只绑定 `127.0.0.1`，端口占用时自动顺延。
- 每次启动生成随机令牌。令牌只允许出现在首次引导页面的查询串里，用于替换页面内的 `__TOKEN__` 占位；未带令牌访问任何页面或接口一律 `403`，页面源码不会泄露令牌。
- 所有 `/api/*` 只接受请求头 `X-OracleShell-Token`，**拒绝查询串令牌**，避免令牌进入访问日志与浏览器历史。

**操作闸门**

- 阅读须知 ≠ 授权。高风险接口要求**每次请求**显式携带 `authorized:true`，缺一律 `403 AUTHORIZATION_REQUIRED`，且校验发生在任何目标操作之前。
- 整目标闸门：确认框逐次说明目标、命令与可能后果，取消即不发包。

**证据完整性**

- 扫描、日志、验证三条异步链各带**轮次计数器**：上一轮的迟到结果无法覆盖新一轮共享状态，也不会混进新一轮的命令回显。
- 命令回显记录上限 200 条；请求体上限 2 MiB；报告 HTML 全字段转义。

**数据流向**

- 不向任何外部服务器回传检测结果；报告与确认记录只写本机目录。
- 远程回显监听默认绑定地址取自本机首个非回环 IPv4，仅在确认高风险操作后按需开启。

## 快速开始

从 [Releases](../../releases) 下载 `Oracle24Shell-4.1.1.exe`，双击运行——浏览器会自动打开带令牌的界面地址，关闭程序窗口即退出。

```bat
Oracle24Shell-4.1.1.exe                      :: 自动选端口并打开界面
Oracle24Shell-4.1.1.exe --port 18903         :: 指定端口
Oracle24Shell-4.1.1.exe --port 18903 --no-browser   :: 只提供接口与页面，不开窗口
```

### 从源码构建

需要 Go 1.25+，唯一第三方依赖是 `github.com/sijms/go-ora/v2`。

```bash
go build -trimpath -ldflags="-s -w" -o Oracle24Shell.exe .
go test ./... -count=3
go vet ./...
```

> 界面资源通过 `//go:embed ui/*` 打进二进制，产物是单个可执行文件。Windows 下未启用 CGO，因此用 `-count=3` 重复跑做并发回归，而不是 `-race`。

## 接口一览

| 分组 | 端点 |
|---|---|
| 状态 | `/api/info` `/api/state` `/api/consent` |
| 排查 | `/api/scan`（NDJSON 流式返回）`/api/lab` |
| 核验 | `/api/host` `/api/assess` `/api/binary` |
| 日志 | `/api/logs` `/api/logs/auto` |
| 报告 | `/api/report` `/api/open` |
| 高风险 | `/api/verify/rce`（必须逐次授权） |
| 运维 | `/api/ops/connect` `/api/ops/sql` `/api/ops/sessions` `/api/ops/kill` `/api/ops/files` `/api/ops/action` `/api/exec` |

## 已知限制

诚实清单，不是待办装饰：

- **公网目标**：验证入口的 URL 形态会把端口强制回落到 `1521`，URL 里写的其他端口不生效；裸主机名会额外探测 `8080/8081/8443/5500/2100` 五个常见入口，扫描公网资产前请确认这些端口也在授权范围内。
- **规模**：单次排查超过 100 条目标会被静默截断，并发上限 32。
- **回显可达性**：远程目标必须能主动连回你的 OOB 地址，否则只能停在"已触发 / 待确认"，不会伪装成已确认。
- **前置设备**：CDN、WAF、监听器前的连接过滤会让版本指纹拿不到，表现为"无法判定"而不是"不受影响"。
- **情报核验**：`CVE-2026-127507`、`ZDI-26-1268`、`AVD-2026-127507` 与 19.33+ / 23.26.4+ / 21c 12 月 CSPU 的修复区间沿用项目既有资料，**本仓库未联网逐条核验**。落地前请以 Oracle 官方 CSPU 公告与 `opatch lsinventory` 为准。
- **未命中 ≠ 安全**：预认证攻击通常不进数据库审计日志，WAF 也看不到 Oracle Net 监听器流量；日志无命中只是说明当前采集范围里没有证据。

## 目录结构

```
.
├── main.go            入口、端口选择、界面启动
├── server.go          本机 HTTP 服务、令牌与授权闸门、轮次守卫
├── scan.go            批量排查与 NDJSON 流式返回
├── tns.go             Oracle Net 握手与 NA 版本指纹
├── oraclebin.go       ELF64 符号 / 补丁特征 / gadget 匹配
├── loghunt.go         6 条日志狩猎规则与样例分账
├── report.go          自包含 HTML 取证报告
├── oob.go             确认后按需启动的回显监听
├── ops.go             运维管理（连接、SQL、会话、文件）
├── exploit.go         高风险验证链构造（仅授权靶场）
├── wsltrigger.go      本地隔离靶场触发脚本
├── consent.go         阅读确认记录与版本化条款
├── ui/                界面（HTML / CSS / JS，随二进制内嵌）
├── samples/           演示日志（明确标注，不计取证统计）
└── docs/              图示与功能介绍
```

## 许可与免责声明

本仓库当前为**私有**状态，未授予任何公开许可：源码包含可利用链构造与靶场触发脚本，公开前需要先决定这部分内容的分发方式与上游资料的许可来源。

工具按"现状"提供。使用者需自行评估并承担使用过程中的全部风险与责任；因超出授权范围使用或误用造成的任何损失，由使用者自行承担。严禁将本工具用于未授权的渗透测试、攻击、破坏、数据窃取、持久化驻留、横向移动或建立命令与控制基础设施。

---

# Oracle24Shell Detection & Verification Bench — English

**CVE-2026-127507 · A security-verification bench for the Oracle Database XML DB (XDB) pre-authentication RCE**

Single Go binary · UI bound to 127.0.0.1 only · no external service at runtime

## What it is

A verification bench for **assets you are authorized to test**. One engagement runs through five stages — **asset sweep → evidence verification → log analysis → forensic report → remediation retest** — and holds to one rule:

> A version that looks affected is not proof the entry point is reachable. A reachable entry point is not proof the binary is unpatched. An unpatched binary is not proof a command executed on the target.

Every verdict in the UI carries a "pending verification" qualifier, and the report keeps the four evidence layers separate. That is enforced by the decision branches and the UI state machine, not by wording.

## Authorization scope

- Use only against assets you own, isolated labs, or simulated endpoints covered by written authorization.
- The default chain performs **side-effect-free probing only**: TNS handshake, `NA` version fingerprint, unauthenticated GET, and a well-formed `aws "a":probe`.
- **Trigger-header and RCE verification are not part of the chain.** They live behind a separate entry point, confirmed per request, never auto-triggered.
- First launch requires reading the risk notice. Choosing "not now" still allows the safe sweep; the high-risk entry point stays closed.

## The chain

![Workflow and evidence layers](docs/img/architecture.svg)

Target and evidence context persist across pages. When sweep results no longer match what the page is holding, the report refuses to generate rather than writing stale evidence into a fresh conclusion.

## Screenshots

| Stage | Image |
|---|---|
| Risk notice and consent | ![consent](docs/img/01-consent.png) |
| 01 Asset sweep with three-way verdicts | ![sweep](docs/img/20-scan-results.png) |
| 02 Host, patch and ELF64 binary profile | ![host](docs/img/13-host-rows.png) |
| 03 Log hunting with sample/real separation | ![logs](docs/img/24-logs.png) |
| 04 Forensic report page | ![report](docs/img/14-report.png) |
| 05 Remediation and retest | ![repair](docs/img/15-repair.png) |
| High-risk gate (never auto-triggered) | ![gate](docs/img/21-verify.png) |

Verdicts are **version in affected range (pending verification)**, **version at remediation baseline (pending verification)**, and **inconclusive / unreachable**. Unreachable is never collapsed into "secure".

## Built-in log rules

Six rules cover the trigger shape and the post-exploitation behaviour: empty-quote `aws` trigger header, empty-username `aws` credential, `qmhParseAuth` records, post-exploitation/OOB artefacts (`/dev/tcp` callbacks, `curl` exfil, temp drop files), abnormal child processes of the Oracle binary, and XDB authentication interaction. Sample logs are counted separately and labelled as demonstrations — they never enter forensic statistics.

## Safety model

**Access control** — the server binds `127.0.0.1` only and picks the next free port when occupied. A random token is generated per run; it may appear in the query string only for the initial HTML bootstrap that replaces `__TOKEN__`. Every page and API request without it returns `403`, and the page source never discloses it. All `/api/*` calls authenticate via the `X-OracleShell-Token` header — **query-string tokens are rejected** so they cannot leak into access logs or browser history.

**Operation gates** — reading the notice is not authorization. High-risk endpoints require `authorized:true` on *every* request and return `403 AUTHORIZATION_REQUIRED` before touching a target otherwise. A per-action confirmation dialog names the target, the command and the blast radius; cancelling sends nothing.

**Evidence integrity** — the sweep, log and verification paths each carry a run counter, so a late result from a previous run cannot overwrite current shared state or join a newer command log. Command records are capped at 200 entries, request bodies at 2 MiB, and every report field is HTML-escaped.

**Data flow** — nothing is reported to external services. Reports and the acknowledgement record are written to local directories only. The remote read-back listener binds a local non-loopback IPv4 by default and starts only after a high-risk action is confirmed.

## Quick start

Download `Oracle24Shell-4.1.1.exe` from [Releases](../../releases) and run it — the UI opens with the bootstrap token, and closing the program window shuts the server down.

```bat
Oracle24Shell-4.1.1.exe
Oracle24Shell-4.1.1.exe --port 18903
Oracle24Shell-4.1.1.exe --port 18903 --no-browser
```

**Build from source** (Go 1.25+, one third-party dependency: `github.com/sijms/go-ora/v2`):

```bash
go build -trimpath -ldflags="-s -w" -o Oracle24Shell.exe .
go test ./... -count=3
go vet ./...
```

UI assets are embedded with `//go:embed ui/*`. CGO is disabled on Windows, so concurrency regressions run under `-count=3` rather than `-race`.

## Known limitations

- **Public targets**: the verification entry point forces URL forms back to port `1521`; a port written into the URL is ignored. A bare hostname additionally probes `8080/8081/8443/5500/2100` — confirm those are in scope before sweeping anything public.
- **Scale**: sweeps beyond 100 targets are silently truncated; concurrency is capped at 32 workers.
- **Read-back reachability**: a remote target must be able to reach your OOB address, otherwise the result stops at "triggered / unconfirmed" instead of pretending to be confirmed.
- **Appliances in front**: CDNs, WAFs and listener-level connection filtering hide the version fingerprint, which surfaces as *inconclusive*, never as *not affected*.
- **Intelligence not re-verified**: `CVE-2026-127507`, `ZDI-26-1268`, `AVD-2026-127507` and the 19.33+ / 23.26.4+ / 21c December-CSPU baselines come from the project's existing material and were **not re-verified online**. Confirm against Oracle's CSPU advisory and `opatch lsinventory` before acting.
- **No hit ≠ secure**: pre-authentication attacks usually bypass database auditing, and WAFs do not see Oracle Net listener traffic.

## License and disclaimer

This repository is currently **private** and grants no public license: the source contains exploit-chain construction and a lab trigger script, so publishing requires a decision about how that material is distributed and about the licensing of upstream reference content.

The tool is provided as-is. You are responsible for evaluating and accepting all risk in its use, and for any loss caused by operating outside your authorization. Do not use it for unauthorized penetration testing, attacks, destruction, data theft, persistent implantation, lateral movement, or building command-and-control infrastructure.
