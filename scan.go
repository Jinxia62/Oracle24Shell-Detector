package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ScanOptions struct {
	Workers   int     `json:"workers"`
	Timeout   float64 `json:"timeout"`
	Service   string  `json:"service"`
	VerifyTLS bool    `json:"verify_tls"`
}

type ScanResult struct {
	Target            string   `json:"target"`
	Service           string   `json:"service,omitempty"`
	ResolvedURL       string   `json:"resolved_url,omitempty"`
	TNS1521Open       bool     `json:"tns_1521_open"`
	TNSPort           int      `json:"tns_port,omitempty"`
	TNSOpen           bool     `json:"tns_open"`
	TNSVersion        string   `json:"tns_version,omitempty"`
	TNSReachable      bool     `json:"tns_path_reachable"`
	TNSHTTPStatus     int      `json:"tns_http_status,omitempty"`
	TNSHTTPBytes      int      `json:"tns_http_bytes,omitempty"`
	TNSHTTPStatusLine string   `json:"tns_http_status_line,omitempty"`
	XDBEndpoint       bool     `json:"xdb_endpoint"`
	HTTPPort          int      `json:"http_port,omitempty"`
	HTTPStatus        int      `json:"http_status,omitempty"`
	HTTPServer        string   `json:"http_server,omitempty"`
	HTTPRealm         string   `json:"http_realm,omitempty"`
	HTTPSafeStatus    int      `json:"httpsafe_status,omitempty"`
	HTTPSafeBytes     int      `json:"httpsafe_bytes,omitempty"`
	HTTPFingerprint   string   `json:"http_fingerprint,omitempty"`
	DBVersion         string   `json:"db_version"`
	PatchStatus       string   `json:"patch_status"`
	Verdict           string   `json:"verdict"`
	VerdictLabel      string   `json:"verdict_label"`
	VerdictNotes      []string `json:"verdict_notes"`
	Entry             string   `json:"entry,omitempty"`
	Fingerprint       string   `json:"fingerprint,omitempty"`
	Evidence          string   `json:"evidence,omitempty"`
	TNSRequest        string   `json:"tns_request,omitempty"`
	TNSResponse       string   `json:"tns_response,omitempty"`
	HTTPRequest       string   `json:"http_request,omitempty"`
	HTTPResponse      string   `json:"http_response,omitempty"`
	Error             string   `json:"error,omitempty"`
	ElapsedMS         int64    `json:"elapsed_ms"`
	ScannedAt         string   `json:"scanned_at"`
}

type HTTPProbeResult struct {
	URL           string            `json:"url"`
	Reachable     bool              `json:"reachable"`
	Status        int               `json:"status"`
	Server        string            `json:"server,omitempty"`
	WWWAuth       string            `json:"www_authenticate,omitempty"`
	BodyLen       int               `json:"body_len"`
	BodySHA       string            `json:"body_sha256,omitempty"`
	IsXDB         bool              `json:"is_xdb"`
	Fingerprint   string            `json:"fingerprint,omitempty"`
	AWSSafeStatus int               `json:"aws_safe_status,omitempty"`
	AWSSafeBytes  int               `json:"aws_safe_bytes,omitempty"`
	AWSSafeSame   bool              `json:"aws_safe_same,omitempty"`
	RequestText   string            `json:"request_text,omitempty"`
	ResponseText  string            `json:"response_text,omitempty"`
	Error         string            `json:"error,omitempty"`
	Headers       map[string]string `json:"-"`
}

func httpClientFor(timeout time.Duration, verifyTLS bool) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !verifyTLS, //nolint:gosec
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func doHTTPProbe(client *http.Client, baseURL, authHeader string) (status int, headers http.Header, body []byte, reqText, respText, errMsg string) {
	return doHTTPProbeContext(context.Background(), client, baseURL, authHeader)
}

func doHTTPProbeContext(ctx context.Context, client *http.Client, baseURL, authHeader string) (status int, headers http.Header, body []byte, reqText, respText, errMsg string) {
	reqText = fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: oracle24shell-console-go/%s\r\n", pathOfURL(baseURL), hostOfURL(baseURL), appVer)
	if authHeader != "" {
		reqText += authHeader + "\r\n"
	}
	reqText += "\r\n"
	req, err := http.NewRequest("GET", baseURL, nil)
	if err != nil {
		return 0, nil, nil, reqText, "", err.Error()
	}
	req.Header.Set("User-Agent", "oracle24shell-console-go/"+appVer)
	if authHeader != "" {
		if strings.HasPrefix(strings.ToLower(authHeader), "authorization:") {
			req.Header.Set("Authorization", strings.TrimSpace(authHeader[len("authorization:"):]))
		}
	}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return 0, nil, nil, reqText, "", err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	// 响应文本用于界面展示
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("HTTP %d %s\n", resp.StatusCode, http.StatusText(resp.StatusCode)))
	for _, k := range []string{"Server", "WWW-Authenticate", "Content-Type", "Content-Length", "MS-Author-Via", "DAV"} {
		if v := resp.Header.Get(k); v != "" {
			sb.WriteString(k + ": " + v + "\n")
		}
	}
	if len(b) > 0 {
		txt := string(b)
		if len(txt) > 1500 {
			txt = txt[:1500] + "\n…（截断）"
		}
		sb.WriteString("\n" + txt)
	}
	return resp.StatusCode, resp.Header, b, reqText, sb.String(), ""
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func pathOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.RequestURI() == "" {
		return "/"
	}
	return u.RequestURI()
}

func probeHTTPURL(baseURL string, timeout time.Duration, verifyTLS bool) HTTPProbeResult {
	return probeHTTPURLContext(context.Background(), baseURL, timeout, verifyTLS)
}

func probeHTTPURLContext(ctx context.Context, baseURL string, timeout time.Duration, verifyTLS bool) HTTPProbeResult {
	if timeout <= 0 {
		timeout = defaultTNSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := HTTPProbeResult{URL: baseURL}
	client := httpClientFor(timeout, verifyTLS)
	defer client.CloseIdleConnections()
	status, headers, body, reqText, respText, errMsg := doHTTPProbeContext(ctx, client, baseURL, "")
	res.RequestText = reqText
	res.ResponseText = respText
	if errMsg != "" {
		res.Error = errMsg
		return res
	}
	res.Reachable = true
	res.Status = status
	res.BodyLen = len(body)
	sum := sha256.Sum256(body)
	res.BodySHA = hex.EncodeToString(sum[:])
	res.Server = headers.Get("Server")
	res.WWWAuth = headers.Get("WWW-Authenticate")
	res.IsXDB = hasXDBEvidence(res.Server, res.WWWAuth, body)
	if res.IsXDB {
		parts := []string{}
		if res.Server != "" {
			parts = append(parts, "Server="+res.Server)
		}
		if res.WWWAuth != "" {
			parts = append(parts, "WWW-Authenticate="+res.WWWAuth)
		}
		res.Fingerprint = strings.Join(parts, " | ")
	}

	// 安全 aws 解析器探测：只发送非空用户名的正常形态，不发送空引号触发头。
	safeHeader := `Authorization: aws "A":probe`
	if err := assertSafeAuthHeader(safeHeader); err == nil {
		st2, _, b2, _, resp2, e2 := doHTTPProbeContext(ctx, client, baseURL, safeHeader)
		if e2 == "" {
			res.AWSSafeStatus = st2
			res.AWSSafeBytes = len(b2)
			res.AWSSafeSame = st2 == status && len(b2) == len(body) && bytesEqual(b2, body)
			_ = resp2
		}
	}
	return res
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

func parseVersionNumber(s string) (major, minor, patch int, ok bool) {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	patch = 0
	if m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	return major, minor, patch, true
}

type AssessResult struct {
	Version string   `json:"version"`
	Status  string   `json:"status"`
	Label   string   `json:"label"`
	Notes   []string `json:"notes"`
}

var verdictLabels = map[string]string{
	"VULNERABLE":            "版本受影响（待核验）",
	"FIXED":                 "版本达到修复基线（待核验）",
	"NEEDS-INVENTORY":       "需核对补丁清单",
	"NEEDS-PATCH-INVENTORY": "需核对补丁清单",
	"INCONCLUSIVE":          "无法判定",
	"UNREACHABLE":           "不可达 / 非端点",
	"UNKNOWN":               "未知",
}

func assessVersion(ver string) AssessResult {
	res := AssessResult{Version: strings.TrimSpace(ver)}
	major, minor, patch, ok := parseVersionNumber(ver)
	if !ok {
		res.Status = "UNKNOWN"
		res.Label = "无法解析版本号"
		res.Notes = []string{"请输入类似 23.26.3.0.0、19.32.0.0.0 的版本号"}
		return res
	}
	res.Version = fmt.Sprintf("%d.%d.%d", major, minor, patch)
	switch major {
	case 23:
		if minor < 4 {
			res.Status = "UNKNOWN"
			res.Label = "不在公告区间"
			res.Notes = []string{fmt.Sprintf("版本 %d.%d 低于公告受影响区间 23.4.0，不在本次支持范围；建议核对 Oracle 支持矩阵", major, minor)}
		} else if minor > 26 || (minor == 26 && patch >= 4) {
			res.Status = "FIXED"
			res.Label = "版本达到修复基线（待核验）"
			res.Notes = []string{fmt.Sprintf("版本 %d.%d.%d 在修复基线 23.26.4+ 范围内", major, minor, patch)}
		} else {
			res.Status = "VULNERABLE"
			res.Label = "版本受影响（待核验）"
			res.Notes = []string{fmt.Sprintf("版本 %d.%d.%d 落在受影响区间 23.4.0–23.26.3（需升级至 23.26.4+ / 安装 12 月 CSPU）", major, minor, patch)}
		}
	case 19:
		if minor < 3 {
			res.Status = "UNKNOWN"
			res.Label = "不在公告区间"
			res.Notes = []string{fmt.Sprintf("版本 19.%d 低于公告受影响区间 19.3；请人工核对 Oracle 支持状态", minor)}
		} else if minor >= 33 {
			res.Status = "FIXED"
			res.Label = "版本达到修复基线（待核验）"
			res.Notes = []string{fmt.Sprintf("版本 19.%d 在修复基线 19.33+ 范围内", minor)}
		} else {
			res.Status = "VULNERABLE"
			res.Label = "版本受影响（待核验）"
			res.Notes = []string{fmt.Sprintf("版本 19.%d 落在受影响区间 19.3–19.32（需升级至 19.33+ / 安装 12 月 CSPU）", minor)}
		}
	case 21:
		if minor >= 3 && minor <= 24 {
			res.Status = "NEEDS-INVENTORY"
			res.Label = "需核对补丁清单"
			res.Notes = []string{fmt.Sprintf("21c（21.%d）位于受影响区间 21.3–21.24，修复仅随 2026 年 12 月 CSPU（MOS Doc ID CPU465）提供；请用 opatch lsinventory / dba_registry_sqlpatch 核对实际补丁", minor)}
		} else {
			res.Status = "UNKNOWN"
			res.Label = "不在公告区间"
			res.Notes = []string{fmt.Sprintf("版本 21.%d 不在公告列出的 21.3–21.24 区间，请核对 Oracle 实际补丁策略", minor)}
		}
	default:
		res.Status = "UNKNOWN"
		res.Label = "不在已知区间"
		res.Notes = []string{"该主版本不在 CVE-2026-127507 公开公告列出的 19c/21c/23ai 范围内；旧版 9.2/10.2 等请另行核对"}
	}
	if res.Label == "" {
		res.Label = verdictLabels[res.Status]
	}
	return res
}

func commonHTTPPort(port int) bool {
	switch port {
	case 80, 443, 8080, 8081, 8443, 5500, 2100, 8000, 8888:
		return true
	}
	return false
}

func validateServiceName(service string) string {
	service = strings.TrimSpace(service)
	if service == "" {
		return "FREEXDB"
	}
	ok, _ := regexp.MatchString(`^[A-Za-z0-9_.$#-]+$`, service)
	if !ok {
		return "FREEXDB"
	}
	return service
}

func valOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return strings.TrimSpace(s)
}

func scanTarget(target string, opts ScanOptions) ScanResult {
	return scanTargetContext(context.Background(), target, opts)
}

func scanTargetContext(ctx context.Context, target string, opts ScanOptions) ScanResult {
	start := time.Now()
	res := ScanResult{
		Target:       strings.TrimSpace(target),
		ScannedAt:    time.Now().Format("2006-01-02 15:04:05"),
		VerdictNotes: []string{},
	}
	timeout := time.Duration(opts.Timeout * float64(time.Second))
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	// Every candidate and operation shares this target budget and parent cancellation.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw := res.Target
	if raw == "" {
		res.Verdict, res.VerdictLabel, res.PatchStatus = "INCONCLUSIVE", verdictLabels["INCONCLUSIVE"], "UNKNOWN"
		res.Error = "空目标"
		res.ElapsedMS = time.Since(start).Milliseconds()
		return res
	}

	var tnsPort int
	var httpURLs []string
	host := ""

	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			res.Verdict, res.VerdictLabel, res.PatchStatus = "INCONCLUSIVE", verdictLabels["INCONCLUSIVE"], "UNKNOWN"
			res.Error = "URL 解析失败"
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res
		}
		host = u.Hostname()
		port := 0
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		if port == 0 {
			if u.Scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		}
		base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
		if base == "" {
			base = raw
		}
		if u.RequestURI() == "" || u.RequestURI() == "/" {
			base += "/"
		} else {
			base += u.RequestURI()
		}
		httpURLs = append(httpURLs, base)
		if port == 1521 {
			tnsPort = 1521
		} else {
			tnsPort = 1521
		}
	} else if h, pstr, err := net.SplitHostPort(raw); err == nil {
		pos, perr := strconv.Atoi(pstr)
		if perr != nil || pos <= 0 || pos > 65535 {
			res.Verdict, res.VerdictLabel, res.PatchStatus = "INCONCLUSIVE", verdictLabels["INCONCLUSIVE"], "UNKNOWN"
			res.Error = "端口无效"
			res.ElapsedMS = time.Since(start).Milliseconds()
			return res
		}
		host = h
		if pos == 1521 {
			tnsPort = 1521
		} else if commonHTTPPort(pos) {
			scheme := "http"
			if pos == 443 || pos == 8443 || pos == 5500 {
				scheme = "https"
			}
			httpURLs = append(httpURLs, fmt.Sprintf("%s://%s/", scheme, raw))
			tnsPort = 1521
		} else {
			tnsPort = pos
		}
	} else {
		host = strings.Trim(raw, "[]")
		tnsPort = 1521
		for _, p := range []int{8080, 8081, 8443, 5500, 2100} {
			scheme := "http"
			if p == 8443 || p == 5500 {
				scheme = "https"
			}
			httpURLs = append(httpURLs, fmt.Sprintf("%s://%s:%d/", scheme, host, p))
		}
	}
	if host == "" {
		host = raw
	}
	services := candidateServiceNames(opts.Service, serviceNamesFromHost(host)...)
	res.Service = services[0]

	// 并发执行 TNS 与 HTTP 候选探测，共享目标截止时间。
	tnsCh := make(chan TNSProbeResult, 1)
	if tnsPort > 0 {
		go func() {
			var best TNSProbeResult
			for _, s := range services {
				if ctx.Err() != nil {
					break
				}
				r := probeTNSSafeContext(ctx, host, tnsPort, s, timeout, false)
				if r.XDBReachable || r.Version != "" {
					best = r
					break
				}
				if best.Service == "" || (r.Open && !best.Open) {
					best = r
				}
				// 端口不可达或 TNS 握手超时：继续尝试其它服务名只会重复超时，直接结束。
				if !r.Open || isTimeoutErr(fmt.Errorf("%s", r.Error)) {
					break
				}
			}
			tnsCh <- best
		}()
	}
	httpCh := make(chan HTTPProbeResult, len(httpURLs)+1)
	for _, u := range httpURLs {
		go func(u string) {
			httpCh <- probeHTTPURLContext(ctx, u, timeout, opts.VerifyTLS)
		}(u)
	}

	var tnsRes TNSProbeResult
	if tnsPort > 0 {
		tnsRes = <-tnsCh
	}
	var httpResults []HTTPProbeResult
	for i := 0; i < len(httpURLs); i++ {
		httpResults = append(httpResults, <-httpCh)
	}

	tnsOpen := tnsRes.Open || tnsRes.XDBReachable
	res.TNSOpen = tnsRes.Open
	res.TNSPort = tnsPort
	if tnsPort == 1521 {
		res.TNS1521Open = tnsOpen
	}
	res.TNSVersion = tnsRes.Version
	if tnsRes.Service != "" {
		res.Service = tnsRes.Service
	}
	if len(services) > 1 {
		res.VerdictNotes = append(res.VerdictNotes, fmt.Sprintf("候选 XDB 服务名共 %d 个：%s；本次采用 %s（不代表 XDB 已确认）", len(services), strings.Join(services, " / "), valOrDash(tnsRes.Service)))
	}
	res.TNSReachable = tnsRes.XDBReachable
	res.TNSHTTPStatus = tnsRes.HTTPStatus
	res.TNSHTTPStatusLine = tnsRes.HTTPStatusLine
	res.TNSHTTPBytes = tnsRes.HTTPBytes
	if tnsRes.Version != "" {
		res.DBVersion = tnsRes.Version
	}
	res.TNSRequest = tnsRes.RequestText
	res.TNSResponse = tnsRes.ResponseText
	if tnsRes.Error != "" {
		res.Error = tnsRes.Error
	}

	var pick *HTTPProbeResult
	var firstReachable *HTTPProbeResult
	for i := range httpResults {
		hr := &httpResults[i]
		if hr.Reachable && firstReachable == nil {
			firstReachable = hr
		}
		if hr.IsXDB && pick == nil {
			pick = hr
		}
	}
	if pick == nil && firstReachable != nil && firstReachable.IsXDB {
		pick = firstReachable
	}
	if pick != nil {
		res.XDBEndpoint = true
		res.ResolvedURL = pick.URL
		res.HTTPStatus = pick.Status
		res.HTTPServer = pick.Server
		res.HTTPRealm = pick.WWWAuth
		res.HTTPSafeStatus = pick.AWSSafeStatus
		res.HTTPSafeBytes = pick.AWSSafeBytes
		res.HTTPFingerprint = pick.Fingerprint
		res.HTTPRequest = pick.RequestText
		res.HTTPResponse = pick.ResponseText
		if u, err := url.Parse(pick.URL); err == nil {
			if p := u.Port(); p != "" {
				res.HTTPPort, _ = strconv.Atoi(p)
			} else if u.Scheme == "https" {
				res.HTTPPort = 443
			} else {
				res.HTTPPort = 80
			}
		}
	} else if firstReachable != nil && res.Error == "" {
		res.Error = fmt.Sprintf("HTTP %d 但未识别为 Oracle XML DB: %s", firstReachable.Status, firstReachable.URL)
	}

	// 入口与指纹
	var entryParts []string
	if res.TNSReachable {
		entryParts = append(entryParts, fmt.Sprintf("TCP/%d · TNS/XDB", tnsPort))
	} else if res.TNSOpen {
		entryParts = append(entryParts, fmt.Sprintf("TCP/%d · TNS 可达", tnsPort))
	}
	if res.XDBEndpoint {
		entryParts = append(entryParts, fmt.Sprintf("XDB HTTP :%d", res.HTTPPort))
	}
	res.Entry = strings.Join(entryParts, " + ")
	if res.XDBEndpoint && res.HTTPServer != "" {
		res.Fingerprint = res.HTTPServer
	} else if res.TNSReachable && res.HTTPServer != "" {
		res.Fingerprint = res.HTTPServer
	} else if tnsRes.Fingerprint != "" {
		res.Fingerprint = tnsRes.Fingerprint
	} else if res.XDBEndpoint {
		res.Fingerprint = "Oracle XML DB"
	} else if res.TNSOpen {
		res.Fingerprint = "Oracle Net（未确认 XDB）"
	} else {
		res.Fingerprint = "-"
	}
	if res.XDBEndpoint && res.HTTPServer != "" {
		res.TNSResponse = res.HTTPResponse
	}

	exposed := res.TNSReachable || res.XDBEndpoint
	if res.DBVersion != "" {
		ar := assessVersion(res.DBVersion)
		res.PatchStatus = ar.Status
		for _, n := range ar.Notes {
			res.VerdictNotes = append(res.VerdictNotes, n)
		}
		res.Verdict = "INCONCLUSIVE"
		if !exposed {
			res.VerdictNotes = append(res.VerdictNotes, "已取得版本指纹，但未确认 XDB 路径；版本评估与路径证据分离，总判定无法确定")
		} else {
			switch ar.Status {
			case "VULNERABLE", "FIXED", "NEEDS-INVENTORY":
				res.Verdict = ar.Status
			default:
				if ar.Label != "" {
					res.VerdictNotes = append(res.VerdictNotes, "版本判定："+ar.Label)
				}
			}
		}
		if res.Verdict == "VULNERABLE" {
			res.VerdictNotes = append(res.VerdictNotes, "已确认 XDB 路径，版本落在受影响区间；尚未核验实际补丁与运行二进制，不代表漏洞利用成立")
		} else if res.Verdict == "FIXED" {
			res.VerdictNotes = append(res.VerdictNotes, "版本达到修复基线，尚未核验实际补丁与运行二进制；建议继续限制 XDB 访问")
		}
	} else {
		res.PatchStatus = "UNKNOWN"
		if exposed {
			res.Verdict = "INCONCLUSIVE"
			if res.XDBEndpoint && !res.TNSReachable {
				res.VerdictNotes = append(res.VerdictNotes, "发现 XDB HTTP 端点但未能从 TNS/1521 获取数据库版本；请确认监听器服务名或升级至 1521 路径核验")
			} else {
				res.VerdictNotes = append(res.VerdictNotes, "发现 XDB 入口但未取得可判定的数据库版本")
			}
		} else if res.TNSOpen {
			res.Verdict = "INCONCLUSIVE"
			res.VerdictNotes = append(res.VerdictNotes, "1521 端口可达但未完成 XDB 握手；可能是服务名不匹配、shared_servers 未启用或非 Oracle XDB")
		} else {
			res.Verdict = "INCONCLUSIVE"
			if res.Error != "" {
				res.VerdictNotes = append(res.VerdictNotes, "未确认 XDB 路径；连接失败："+res.Error)
			} else {
				res.VerdictNotes = append(res.VerdictNotes, "目标端口不可达或未发现 Oracle XDB 入口，无法判定修复状态")
			}
		}
	}
	if ctx.Err() != nil {
		res.Error = ctx.Err().Error()
	}
	if res.VerdictNotes == nil {
		res.VerdictNotes = []string{}
	}
	res.VerdictLabel = verdictLabels[res.Verdict]
	if res.VerdictLabel == "" {
		res.VerdictLabel = res.Verdict
	}
	switch res.Verdict {
	case "VULNERABLE":
		res.Evidence = "版本受影响且已确认 XDB 路径；实际补丁待核验"
	case "FIXED":
		res.Evidence = "版本达到修复基线；实际补丁待核验"
	case "NEEDS-INVENTORY":
		res.Evidence = "命中受影响区间，修复取决于补丁清单"
	case "INCONCLUSIVE":
		if !exposed {
			res.Evidence = "未确认 XDB 路径，版本与修复状态不能作总判定"
		} else {
			res.Evidence = "已确认 XDB 路径，但版本或修复证据不足"
		}
	default:
		res.Evidence = "未发现可达的 Oracle XDB 入口"
	}
	if res.Fingerprint == "" {
		res.Fingerprint = "-"
	}
	res.ElapsedMS = time.Since(start).Milliseconds()
	return res
}

func scanStats(results []ScanResult) map[string]int {
	st := map[string]int{"total": len(results), "vulnerable": 0, "fixed": 0, "inconclusive": 0}
	for _, r := range results {
		switch r.Verdict {
		case "VULNERABLE":
			st["vulnerable"]++
		case "FIXED":
			st["fixed"]++
		default:
			st["inconclusive"]++
		}
	}
	return st
}

func scanTargetsStream(ctx context.Context, targets []string, opts ScanOptions, onRow func(completed, total, idx int, r ScanResult), onDone func(stats map[string]int, results []ScanResult)) []ScanResult {
	workers := opts.Workers
	if workers < 1 {
		workers = 8
	}
	if workers > 32 {
		workers = 32
	}
	total := len(targets)
	results := make([]ScanResult, total)
	type job struct {
		idx    int
		target string
	}
	type jobRes struct {
		idx int
		r   ScanResult
	}
	jobs := make(chan job)
	out := make(chan jobRes, total)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				out <- jobRes{idx: j.idx, r: scanTargetContext(ctx, j.target, opts)}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i, t := range targets {
			select {
			case jobs <- job{idx: i, target: t}:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(out)
	}()
	completed := 0
	for jr := range out {
		results[jr.idx] = jr.r
		completed++
		onRow(completed, total, jr.idx, jr.r)
	}
	for i := range results {
		if results[i].Verdict == "" {
			results[i] = ScanResult{
				Target: targets[i], Verdict: "INCONCLUSIVE", VerdictLabel: verdictLabels["INCONCLUSIVE"], PatchStatus: "UNKNOWN",
				Error: "任务取消或未完成", Evidence: "本目标未完成探测，不能据此判断安全",
			}
		}
	}
	stats := scanStats(results)
	if onDone != nil {
		onDone(stats, results)
	}
	return results
}
