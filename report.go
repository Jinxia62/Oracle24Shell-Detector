package main

import (
	"fmt"
	"html"
	"os"
	"strings"
	"time"
)

func reportFilename(t time.Time) string {
	return fmt.Sprintf("Oracle24Shell_检测报告_%s_%09d.html", t.Format("20060102_150405"), t.Nanosecond())
}

type ReportSnapshot struct {
	Scan      []ScanResult
	Verify    *VerifyResult
	Host      *HostState
	Logs      []LogHit
	LogStats  map[string]int
	LogErrors []string
	AppName   string
	AppVer    string
}

func esc(s string) string { return html.EscapeString(s) }

func buildReport(snap ReportSnapshot, path string) error {
	css, _ := readUIFile("app.css")
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">")
	b.WriteString("<title>Oracle24Shell 检测报告 · CVE-2026-127507</title><style>")
	b.WriteString(string(css))
	b.WriteString(`
body{overflow:auto;background:#F6F7F7;color:#14181A}
.rep{max-width:1100px;margin:0 auto;padding:28px 26px 48px}
.rep h1{font-size:24px;margin:0 0 6px;letter-spacing:-0.02em}
.rep .meta{color:#6E7876;font-size:12px;margin-bottom:20px}
.rep h2{font-size:16px;margin:28px 0 10px;padding-bottom:8px;border-bottom:1px solid #E6E8E8}
.rep .cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0 8px}
.rep .rc{background:#fff;border:1px solid #E6E8E8;border-radius:10px;padding:12px 14px}
.rep .rc .k{font-size:10.5px;color:#8A9492}
.rep .rc .v{font-size:19px;font-weight:700;margin-top:2px;font-family:var(--mono)}
.rep .rc.hot .v{color:#B3261E}.rep .rc.ok .v{color:#0B8563}
.rep table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #E6E8E8;border-radius:10px;overflow:hidden;font-size:12px;margin:8px 0}
.rep th{text-align:left;font-size:11px;color:#6E7876;background:#FAFBFB;border-bottom:1px solid #E6E8E8;padding:8px 10px;font-weight:600}
.rep td{padding:8px 10px;border-bottom:1px solid #F0F2F2;vertical-align:top;word-break:break-word}
.rep tr:last-child td{border-bottom:0}
.rep pre{background:#FBFCFC;border:1px solid #E6E8E8;border-radius:10px;padding:12px 14px;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:11.5px;line-height:1.6;max-height:460px;overflow:auto}
.rep .pill-dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:6px;background:#8A9492}
.rep .note{background:#fff;border:1px solid #E6E8E8;border-radius:10px;padding:12px 14px;font-size:12px;color:#4E5856;line-height:1.75}
.rep .foot{margin-top:30px;padding-top:14px;border-top:1px solid #E6E8E8;color:#8A9492;font-size:11px}
@media print{body{background:#fff}.rep{padding:0}}
`)

	now := time.Now().Format("2006-01-02 15:04:05")
	b.WriteString("</style></head><body><div class=\"rep\">")
	b.WriteString("<h1>Oracle24Shell 检测报告</h1>")
	b.WriteString("<div class=\"meta\">CVE-2026-127507 · Oracle Database XML DB (XDB) 预认证远程代码执行 · 生成时间 " + esc(now) + " · 工具 " + esc(snap.AppName) + " v" + esc(snap.AppVer) + "</div>")
	b.WriteString("<div class=\"note\">本报告用于已授权资产的证据整理。版本风险、入口可达、二进制特征和执行证据分别记录，不能互相替代。未命中或未完成不代表安全；版本区间与参考链接沿用项目资料，本轮未联网核验。样例日志只用于演示，不作为实际检出率。</div>")

	// summary cards
	vulnCount, fixedCount, incCount := 0, 0, 0
	for _, r := range snap.Scan {
		switch r.Verdict {
		case "VULNERABLE":
			vulnCount++
		case "FIXED":
			fixedCount++
		default:
			incCount++
		}
	}
	pocText, pocClass := "未验证", ""
	if snap.Verify != nil {
		pocText = "RCE 验证"
		if snap.Verify.Verdict == "RCE_CONFIRMED" {
			pocText = "RCE 已确认"
		} else if snap.Verify.Verdict == "RCE_SENT_UNVERIFIED" {
			pocText = "已触发 / 待确认"
		} else if snap.Verify.Verdict == "RCE_FAILED" {
			pocText = "RCE 失败"
		}
		if snap.Verify.Level == "bad" {
			pocClass = "hot"
		} else if snap.Verify.Level == "ok" {
			pocClass = "ok"
		}
	}
	hostText := "未核验"
	if snap.Host != nil {
		if snap.Host.Assess != nil {
			hostText = snap.Host.Assess.Status
		} else if snap.Host.Binary != nil {
			hostText = snap.Host.Binary.Verdict
		}
	}
	b.WriteString("<div class=\"cards\">")
	b.WriteString("<div class=\"rc\"><div class=\"k\">排查目标</div><div class=\"v\">" + itoa(len(snap.Scan)) + "</div></div>")
	b.WriteString("<div class=\"rc hot\"><div class=\"k\">版本受影响（待核验）</div><div class=\"v\">" + itoa(vulnCount) + "</div></div>")
	b.WriteString("<div class=\"rc ok\"><div class=\"k\">版本达到修复基线（待核验）</div><div class=\"v\">" + itoa(fixedCount) + "</div></div>")
	b.WriteString("<div class=\"rc\"><div class=\"k\">无法判定 / 不可达</div><div class=\"v\">" + itoa(incCount) + "</div></div>")
	b.WriteString("</div><div class=\"cards\">")
	b.WriteString("<div class=\"rc " + pocClass + "\"><div class=\"k\">验证结论</div><div class=\"v\" style=\"font-size:14px\">" + esc(pocText) + "</div></div>")
	b.WriteString("<div class=\"rc\"><div class=\"k\">主机 / 补丁核验</div><div class=\"v\" style=\"font-size:14px\">" + esc(hostText) + "</div></div>")
	b.WriteString("<div class=\"rc\"><div class=\"k\">日志命中</div><div class=\"v\">" + itoa(len(snap.Logs)) + "</div></div>")
	reportName := "未生成"
	reportName = strings.TrimSuffix(path, ".html")
	_ = reportName
	b.WriteString("<div class=\"rc\"><div class=\"k\">报告文件</div><div class=\"v\" style=\"font-size:11px;word-break:break-all\">" + esc(path) + "</div></div>")
	b.WriteString("</div>")

	// scan table
	b.WriteString("<h2>01 · 目标排查结果</h2>")
	if len(snap.Scan) == 0 {
		b.WriteString("<div class=\"note\">未执行目标排查。</div>")
	} else {
		b.WriteString("<table><thead><tr><th>目标</th><th>判定</th><th>数据库版本</th><th>入口与指纹</th><th>耗时</th><th>备注</th></tr></thead><tbody>")
		for _, r := range snap.Scan {
			ver := r.DBVersion
			if ver == "" {
				ver = "-"
			}
			entry := r.Entry
			if entry == "" {
				entry = "-"
			}
			notes := strings.Join(r.VerdictNotes, "；")
			b.WriteString("<tr><td>" + esc(r.Target) + "</td><td><b>" + esc(r.VerdictLabel) + "</b> (" + esc(r.Verdict) + ")</td><td>" + esc(ver) + "</td><td>" + esc(entry) + "<br>" + esc(r.Fingerprint) + "</td><td>" + itoa64(r.ElapsedMS) + " ms</td><td>" + esc(notes) + "</td></tr>")
		}
		b.WriteString("</tbody></table>")
	}

	// verify
	b.WriteString("<h2>02 · 验证记录</h2>")
	if snap.Verify == nil {
		b.WriteString("<div class=\"note\">未执行验证。</div>")
	} else {
		v := snap.Verify
		b.WriteString("<table><tbody>")
		b.WriteString("<tr><th style=\"width:18%\">模式</th><td>" + esc(v.Mode) + "</td></tr>")
		b.WriteString("<tr><th>目标</th><td>" + esc(v.Target) + "（服务名 " + esc(v.Service) + "）</td></tr>")
		b.WriteString("<tr><th>结论</th><td><b>" + esc(v.Evidence) + "</b>（" + esc(v.Verdict) + "）<br>" + esc(v.Summary) + "</td></tr>")
		b.WriteString("<tr><th>耗时</th><td>" + strconvFloat(v.Elapsed) + " s</td></tr>")
		if v.DBVersion != "" {
			b.WriteString("<tr><th>数据库版本</th><td>" + esc(v.DBVersion) + "</td></tr>")
		}
		if v.HostInfo != "" {
			b.WriteString("<tr><th>目标主机信息（RCE 自动采集）</th><td><pre>" + esc(v.HostInfo) + "</pre></td></tr>")
		}
		if v.Output != "" {
			b.WriteString("<tr><th>命令回显</th><td><pre>" + esc(v.Output) + "</pre></td></tr>")
		}
		if len(v.Trace) > 0 {
			var tb strings.Builder
			tb.WriteString("<table><thead><tr><th>步骤</th><th>探测项</th><th>结果</th><th>说明</th></tr></thead><tbody>")
			for _, s := range v.Trace {
				tb.WriteString("<tr><td>" + esc(s.Idx) + "</td><td>" + esc(s.Name) + "</td><td>" + esc(s.Code) + "</td><td>" + esc(s.Note) + "</td></tr>")
			}
			tb.WriteString("</tbody></table>")
			b.WriteString("<tr><th>探测轨迹</th><td>" + tb.String() + "</td></tr>")
		}
		b.WriteString("<tr><th>请求摘要</th><td><pre>" + esc(v.Request) + "</pre></td></tr>")
		b.WriteString("<tr><th>响应 / 回显</th><td><pre>" + esc(v.Response) + "</pre></td></tr>")
		b.WriteString("</tbody></table>")
	}

	// host
	b.WriteString("<h2>03 · 主机与补丁核验</h2>")
	if snap.Host == nil || (snap.Host.Env == nil && snap.Host.Assess == nil && snap.Host.Binary == nil) {
		b.WriteString("<div class=\"note\">未执行主机/补丁核验。</div>")
	} else {
		if snap.Host.Env != nil {
			b.WriteString("<table><thead><tr><th style=\"width:22%\">项目</th><th style=\"width:28%\">结果</th><th>说明</th></tr></thead><tbody>")
			for _, r := range snap.Host.Env.Rows {
				b.WriteString("<tr><td>" + esc(r.Item) + "</td><td>" + esc(r.Result) + "</td><td>" + esc(r.Detail) + "</td></tr>")
			}
			b.WriteString("</tbody></table>")
		}
		if snap.Host.Assess != nil {
			a := snap.Host.Assess
			b.WriteString("<div class=\"note\"><b>版本判定：</b>" + esc(a.Version) + " → " + esc(a.Status) + "（" + esc(a.Label) + "）<br>" + esc(strings.Join(a.Notes, "；")) + "</div>")
		}
		if snap.Host.Binary != nil {
			bin := snap.Host.Binary
			b.WriteString("<table><tbody>")
			b.WriteString("<tr><th style=\"width:22%\">二进制路径</th><td>" + esc(bin.Path) + "</td></tr>")
			b.WriteString("<tr><th>结论</th><td><b>" + esc(bin.VerdictText) + "</b>（" + esc(bin.Verdict) + "）</td></tr>")
			if bin.Exists {
				b.WriteString("<tr><th>构建版本 / 大小</th><td>" + esc(bin.Version) + " · " + itoa64(bin.Size) + " 字节</td></tr>")
				b.WriteString("<tr><th>SHA-256</th><td style=\"font-family:var(--mono);font-size:11px\">" + esc(bin.SHA256) + "</td></tr>")
				b.WriteString("<tr><th>补丁特征</th><td>patched=" + boolText(bin.Patched) + "；gadget 匹配 " + itoa(bin.MatchCount) + "/" + itoa(bin.MatchTotal) + "</td></tr>")
				if len(bin.Symbols) > 0 {
					sb := strings.Builder{}
					for k, v := range bin.Symbols {
						sb.WriteString(k + "=" + hexUint(v) + "  ")
					}
					b.WriteString("<tr><th>符号</th><td style=\"font-family:var(--mono);font-size:11px\">" + esc(sb.String()) + "</td></tr>")
				}
				if bin.Error != "" {
					b.WriteString("<tr><th>错误</th><td>" + esc(bin.Error) + "</td></tr>")
				}
				if len(bin.Notes) > 0 {
					b.WriteString("<tr><th>备注</th><td>" + esc(strings.Join(bin.Notes, "；")) + "</td></tr>")
				}
			} else if bin.Error != "" {
				b.WriteString("<tr><th>错误</th><td>" + esc(bin.Error) + "</td></tr>")
			}
			b.WriteString("</tbody></table>")
		}
	}

	// logs
	b.WriteString("<h2>04 · 日志分析</h2>")
	if snap.LogStats["sample_files"] > 0 {
		b.WriteString("<div class=\"note\">包含样例日志：" + itoa(snap.LogStats["sample_files"]) + " 个样例文件、" + itoa(snap.LogStats["sample_hits"]) + " 条样例命中；这些记录不是实际资产检出证据。</div>")
	}
	if len(snap.LogErrors) > 0 {
		b.WriteString("<div class=\"note\">扫描范围与完整性提示：" + esc(strings.Join(snap.LogErrors, "；")) + "</div>")
	}
	if len(snap.Logs) == 0 {
		b.WriteString("<div class=\"note\">没有日志命中记录。")
		if len(snap.LogErrors) > 0 {
			b.WriteString("<br>" + esc(strings.Join(snap.LogErrors, "；")))
		}
		b.WriteString("</div>")
	} else {
		b.WriteString("<table><thead><tr><th>时间</th><th>来源 IP</th><th>级别</th><th>文件:行</th><th>命中规则</th><th>片段</th></tr></thead><tbody>")
		for _, h := range snap.Logs {
			b.WriteString("<tr><td>" + esc(h.Time) + "</td><td>" + esc(h.Source) + "</td><td>" + esc(h.Level) + "</td><td style=\"font-size:11px\">" + esc(h.File) + ":" + itoa(h.LineNo) + "</td><td>" + esc(h.Rule) + "<br><span style=\"color:#8A9492;font-size:11px\">" + esc(h.Description) + "</span></td><td style=\"font-family:var(--mono);font-size:11px\">" + esc(h.Snippet) + "</td></tr>")
		}
		b.WriteString("</tbody></table>")
	}

	// recommendations
	b.WriteString("<h2>05 · 修复与加固建议</h2>")
	b.WriteString(`<div class="note">
<b>1. 补丁（根本修复）：</b>19c 升级至 19.33+；23ai/Free 升级至 23.26.4+；21c 安装 2026 年 12 月 CSPU（MOS Doc ID CPU465）。通过 <code>opatch lsinventory -detail</code> 与 <code>dba_registry_sqlpatch</code> 核对实际补丁，仅看版本 banner 不足以证明修复。<br>
<b>2. 网络收敛：</b>限制 TCP/1521 仅可信客户端访问；不需要 XDB HTTP 时禁用/阻断 <code>(PRESENTATION=HTTP)</code> 路径及 XDB HTTP 端口（<code>DBMS_XDB_CONFIG.SETHTTPPORT(0)</code> / <code>SETHTTPSPORT(0)</code>）。<br>
<b>3. 检测与监控：</b>WAF 通常看不到 Oracle Net 监听器流量，数据库登录审计也抓不到预认证攻击；应关注 1521 连接日志、oracle 账户异常子进程（sh/curl/wget/nc）、监听器日志及 XDB 仓库/OS 进程遥测。<br>
<b>4. 复测：</b>补丁安装与所需重启完成后，重新采集版本、补丁清单和二进制证据，并复核 1521/XDB 暴露面；不能仅凭版本状态或无命中认定修复成功。</div>`)

	b.WriteString("<h2>06 · 参考</h2><div class=\"note\">")
	b.WriteString("Xint 技术分析：https://xint.io/blog/oracle24shell-remote-code-execution<br>")
	b.WriteString("Oracle 2026 年 12 月 CSPU：https://www.oracle.com/security-alerts/cspudec2026.html<br>")
	b.WriteString("ZDI-26-1268：https://www.zerodayinitiative.com/advisories/ZDI-26-1268/<br>")
	b.WriteString("CVE-2026-127507：https://www.cve.org/CVERecord?id=CVE-2026-127507</div>")
	b.WriteString("<div class=\"foot\">" + esc(snap.AppName) + " v" + esc(snap.AppVer) + " · 本机 127.0.0.1 · 报告生成于 " + esc(now) + "</div>")
	b.WriteString("</div></body></html>")
	return os.WriteFile(path, []byte(b.String()), 0644)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func itoa64(n int64) string { return itoa(int(n)) }

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func strconvFloat(f float64) string {
	return strconvFormatFloat(f, 2)
}

func strconvFormatFloat(f float64, prec int) string {
	// 避免额外导入 strconv 冲突：使用 fmt.Sprint 并保留简单格式
	return fmt.Sprintf("%.*f", prec, f)
}

func hexUint(v uint64) string { return fmt.Sprintf("%#x", v) }
