package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NA 协商报文（与公开 Oracle24Shell PoC 相同的 Oracle Net 协商包）。
var naPacket = mustHex(
	"00000096062000000000deadbeef008c0000000000040000040003000000000004" +
		"0005171a30000008000100000513d9605f8a00120001deadbeef00030000000400" +
		"04000100010002000100030000000000040005171a300000020003e0e100020006" +
		"fcff000200020000000000040005171a3000000400010011100f00030002000000" +
		"0000040005171a3000000500010005040603")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func defaultConnectString(host string, port int, service string) string {
	return fmt.Sprintf("(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=%s)(PORT=%d))(CONNECT_DATA=(SERVICE_NAME=%s)(PRESENTATION=HTTP)(SESSION=RAW)))",
		host, port, service)
}

func buildTNSConnect(host string, port int, service string) []byte {
	cs := []byte(defaultConnectString(host, port, service))
	p := make([]byte, 66)
	binary.BigEndian.PutUint16(p[0:], 0x0140)
	binary.BigEndian.PutUint16(p[2:], 0x012C)
	binary.BigEndian.PutUint16(p[4:], 0x0041)
	binary.BigEndian.PutUint16(p[6:], 0x2000)
	binary.BigEndian.PutUint16(p[8:], 0xFFFF)
	binary.BigEndian.PutUint16(p[10:], 0x7F08)
	binary.BigEndian.PutUint16(p[14:], 0x0100)
	binary.BigEndian.PutUint16(p[16:], uint16(len(cs)))
	binary.BigEndian.PutUint16(p[18:], 74)
	binary.BigEndian.PutUint32(p[20:], 0x1400)
	p[24] = 0x41
	p[25] = 0x41
	binary.BigEndian.PutUint16(p[52:], 0x2000)
	binary.BigEndian.PutUint16(p[54:], 0x0020)
	payload := append(p, cs...)
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint16(hdr[0:], uint16(8+len(payload)))
	binary.BigEndian.PutUint16(hdr[2:], 0)
	hdr[4] = 1 // TNS CONNECT
	hdr[5] = 0
	binary.BigEndian.PutUint16(hdr[6:], 0)
	return append(hdr, payload...)
}

const defaultTNSTimeout = 8 * time.Second

type tnsSession struct {
	conn      net.Conn
	closeConn func()
}

func (s *tnsSession) close() {
	if s != nil && s.closeConn != nil {
		s.closeConn()
	} else if s != nil && s.conn != nil {
		_ = s.conn.Close()
	}
}

// Apply an operation deadline even after the handshake clears its deadline.
// The context and handshake limit always take precedence over that timeout.
type tnsDeadlineConn struct {
	net.Conn
	ctx               context.Context
	timeout           time.Duration
	deadlineMu        sync.Mutex
	handshakeDeadline time.Time
	readDeadline      time.Time
	writeDeadline     time.Time
}

func (c *tnsDeadlineConn) operationDeadline(writing bool) time.Time {
	deadline := time.Now().Add(c.timeout)
	if d, ok := c.ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if !c.handshakeDeadline.IsZero() && c.handshakeDeadline.Before(deadline) {
		deadline = c.handshakeDeadline
	}
	explicit := c.readDeadline
	if writing {
		explicit = c.writeDeadline
	}
	if !explicit.IsZero() && explicit.Before(deadline) {
		deadline = explicit
	}
	return deadline
}

func (c *tnsDeadlineConn) SetReadDeadline(d time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = d
	c.deadlineMu.Unlock()
	return c.Conn.SetReadDeadline(c.operationDeadline(false))
}

func (c *tnsDeadlineConn) SetWriteDeadline(d time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = d
	c.deadlineMu.Unlock()
	return c.Conn.SetWriteDeadline(c.operationDeadline(true))
}

func (c *tnsDeadlineConn) SetDeadline(d time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = d
	c.writeDeadline = d
	c.deadlineMu.Unlock()
	if err := c.Conn.SetReadDeadline(c.operationDeadline(false)); err != nil {
		return err
	}
	return c.Conn.SetWriteDeadline(c.operationDeadline(true))
}

func (c *tnsDeadlineConn) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.Conn.SetReadDeadline(c.operationDeadline(false)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *tnsDeadlineConn) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.Conn.SetWriteDeadline(c.operationDeadline(true)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

// dialTNS keeps the existing caller contract; scanning uses its context variant.
func dialTNS(host string, port int, service string, timeout time.Duration) (sess *tnsSession, na []byte, opened bool, err error) {
	return dialTNSContext(context.Background(), host, port, service, timeout)
}

// 返回的 opened 表示 TCP 是否已连上，不代表 XDB 路径已确认。
func dialTNSContext(ctx context.Context, host string, port int, service string, timeout time.Duration) (sess *tnsSession, na []byte, opened bool, err error) {
	if timeout <= 0 {
		timeout = defaultTNSTimeout
	}
	d := net.Dialer{Timeout: timeout}
	rawConn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, nil, false, err
	}
	opened = true
	conn := &tnsDeadlineConn{Conn: rawConn, ctx: ctx, timeout: timeout, handshakeDeadline: time.Now().Add(timeout)}
	watchDone := make(chan struct{})
	var closeOnce sync.Once
	closeConn := func() { closeOnce.Do(func() { close(watchDone); _ = rawConn.Close() }) }
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				closeConn()
			case <-watchDone:
			}
		}()
	}
	sess = &tnsSession{conn: conn, closeConn: closeConn}
	defer func() {
		if err != nil {
			// Capture the connection cleanup, not sess: return nil overwrites sess.
			closeConn()
			sess = nil
		} else {
			conn.deadlineMu.Lock()
			conn.handshakeDeadline = time.Time{}
			conn.deadlineMu.Unlock()
			if e := rawConn.SetDeadline(time.Time{}); e != nil {
				err = e
				closeConn()
				sess = nil
			}
		}
	}()

	pkt := buildTNSConnect(host, port, service)
	if _, err = conn.Write(pkt); err != nil {
		return nil, nil, true, err
	}

	readFull := func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, e := io.ReadFull(conn, b)
		return b, e
	}

	first, err := readFull(8)
	if err != nil {
		return nil, nil, true, fmt.Errorf("读取 TNS 响应失败: %w", err)
	}
	for i := 0; i < 3 && len(first) >= 8 && first[4] == 11; i++ { // RESEND
		if _, err = conn.Write(pkt); err != nil {
			return nil, nil, true, err
		}
		first, err = readFull(8)
		if err != nil {
			return nil, nil, true, fmt.Errorf("读取 TNS 响应失败: %w", err)
		}
	}
	if len(first) < 8 {
		return nil, nil, true, fmt.Errorf("TNS 响应过短")
	}
	length := int(binary.BigEndian.Uint16(first[:2]))
	if length < 8 || length > 32768 {
		return nil, nil, true, fmt.Errorf("TNS 响应长度异常: %d", length)
	}
	body := make([]byte, length-8)
	if _, err = io.ReadFull(conn, body); err != nil {
		return nil, nil, true, fmt.Errorf("读取 TNS 响应体失败: %w", err)
	}
	if first[4] != 2 {
		txt := strings.TrimRight(string(body), "\x00")
		if len(txt) > 180 {
			txt = txt[:180]
		}
		return nil, nil, true, fmt.Errorf("TNS 拒绝（类型 %d）: %s", first[4], txt)
	}

	if _, err = conn.Write(naPacket); err != nil {
		return nil, nil, true, err
	}
	hdr, err := readFull(8)
	if err != nil {
		return nil, nil, true, fmt.Errorf("读取 NA 响应失败: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 8 || n > 1<<20 {
		return nil, nil, true, fmt.Errorf("NA 响应长度异常: %d", n)
	}
	na = make([]byte, int(n)-8)
	if _, err = io.ReadFull(conn, na); err != nil {
		return nil, nil, true, fmt.Errorf("读取 NA 响应体失败: %w", err)
	}
	if len(na) < 6 || !bytes.Equal(na[2:6], []byte{0xde, 0xad, 0xbe, 0xef}) {
		return nil, nil, true, fmt.Errorf("NA 响应标记不匹配")
	}
	if err = ctx.Err(); err != nil {
		return nil, nil, true, err
	}
	return sess, na, true, nil
}

func fingerprintVersion(na []byte) string {
	i := bytes.Index(na, []byte{0x00, 0x04, 0x00, 0x05})
	if i < 0 || i+8 > len(na) {
		return ""
	}
	b := na[i+4 : i+8]
	return fmt.Sprintf("%d.%d.%d.%d.%d", b[0], b[1], b[2]>>4, b[2]&0x0F, b[3])
}

func sendTNSApp(conn net.Conn, data []byte) error {
	const chunkSize = 8192 - 10
	var out bytes.Buffer
	for off := 0; off < len(data); off += chunkSize {
		end := off + chunkSize
		if end > len(data) {
			end = len(data)
		}
		part := data[off:end]
		total := 8 + 2 + len(part)
		hdr := make([]byte, 8)
		binary.BigEndian.PutUint32(hdr[0:], uint32(total))
		hdr[4] = 6    // TNS DATA
		hdr[5] = 0x20 // end of response
		out.Write(hdr)
		out.Write([]byte{0x00, 0x00})
		out.Write(part)
	}
	_, err := conn.Write(out.Bytes())
	return err
}

type httpOverTNS struct {
	Any        bool
	StatusLine string
	StatusCode int
	Headers    map[string]string
	Server     string
	WWWAuth    string
	Body       []byte
	RawLen     int
}

func parseHTTPData(data []byte) httpOverTNS {
	res := httpOverTNS{Headers: map[string]string{}, RawLen: len(data)}
	idx := bytes.Index(data, []byte("HTTP/"))
	if idx < 0 {
		return res
	}
	raw := data[idx:]
	res.Any = true
	hEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	var head []byte
	if hEnd < 0 {
		head = raw
	} else {
		head = raw[:hEnd]
		res.Body = raw[hEnd+4:]
	}
	lines := strings.Split(string(head), "\r\n")
	if len(lines) == 0 {
		return res
	}
	res.StatusLine = strings.TrimSpace(lines[0])
	fields := strings.Fields(res.StatusLine)
	if len(fields) >= 2 {
		if c, err := strconv.Atoi(fields[1]); err == nil {
			res.StatusCode = c
		}
	}
	for _, ln := range lines[1:] {
		pos := strings.Index(ln, ":")
		if pos <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(ln[:pos]))
		v := strings.TrimSpace(ln[pos+1:])
		res.Headers[k] = v
	}
	res.Server = res.Headers["server"]
	res.WWWAuth = res.Headers["www-authenticate"]
	return res
}

// Status 401/403 alone identifies authentication, not an Oracle XDB service.
func hasXDBEvidence(server, wwwAuth string, body []byte) bool {
	return strings.Contains(strings.ToLower(server), "oracle xml db") ||
		strings.Contains(strings.ToLower(wwwAuth), `realm="xdb"`) ||
		bytes.Contains(body, []byte("Not a recovery appliance servlet."))
}

func httpDataComplete(data []byte) bool {
	idx := bytes.Index(data, []byte("HTTP/"))
	if idx < 0 {
		return false
	}
	raw := data[idx:]
	hEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	if hEnd < 0 {
		return false
	}
	head := string(raw[:hEnd])
	bodyLen := len(raw) - (hEnd + 4)
	cl := -1
	for _, ln := range strings.Split(head, "\r\n") {
		pos := strings.Index(ln, ":")
		if pos <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(ln[:pos]), "content-length") {
			if n, err := strconv.Atoi(strings.TrimSpace(ln[pos+1:])); err == nil {
				cl = n
			}
		}
	}
	if cl >= 0 && bodyLen >= cl {
		return true
	}
	if bytes.Contains(raw, []byte("</BODY></HTML>")) || bytes.Contains(raw, []byte("</html>")) {
		return true
	}
	return false
}

func readTNSHTTP(conn net.Conn, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = defaultTNSTimeout
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	var data []byte
	for packets := 0; packets < 16; packets++ {
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			if len(data) > 0 {
				break
			}
			return nil, err
		}
		n := int(binary.BigEndian.Uint32(hdr[:4]))
		if n < 8 || n > 1<<20 {
			break
		}
		payload := make([]byte, n-8)
		if _, err := io.ReadFull(conn, payload); err != nil {
			if len(data) > 0 {
				break
			}
			return nil, err
		}
		ptype := hdr[4]
		if ptype == 6 && len(payload) >= 2 {
			data = append(data, payload[2:]...)
		}
		if ptype == 4 || ptype == 12 {
			break
		}
		if httpDataComplete(data) {
			break
		}
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("未收到 XDB HTTP 响应（超时或连接关闭）")
	}
	return data, nil
}

// tnsHTTPOnce 在一条独立 TNS/XDB 连接上发送一条 HTTP 请求并读取响应。
func tnsHTTPOnce(host string, port int, service string, timeout time.Duration, req []byte) (handshakeResp []byte, respData []byte, opened bool, err error) {
	return tnsHTTPOnceContext(context.Background(), host, port, service, timeout, req)
}

func tnsHTTPOnceContext(ctx context.Context, host string, port int, service string, timeout time.Duration, req []byte) (handshakeResp []byte, respData []byte, opened bool, err error) {
	if timeout <= 0 {
		timeout = defaultTNSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sess, na, opened, err := dialTNSContext(ctx, host, port, service, timeout)
	if err != nil {
		return na, nil, opened, err
	}
	defer sess.close()
	if err = sendTNSApp(sess.conn, req); err != nil {
		return na, nil, true, err
	}
	data, err := readTNSHTTP(sess.conn, timeout)
	if ctx.Err() != nil {
		return na, data, true, ctx.Err()
	}
	return na, data, true, err
}

// assertSafeAuthHeader 硬防误触：拒绝任何可能进入空用户名 aws 解析分支的 Authorization 头。
func assertSafeAuthHeader(header string) error {
	h := strings.ToLower(strings.TrimSpace(header))
	if !strings.HasPrefix(h, "authorization:") {
		return nil
	}
	val := strings.TrimSpace(strings.TrimPrefix(h, "authorization:"))
	if strings.HasPrefix(val, "aws") {
		rest := strings.TrimSpace(strings.TrimPrefix(val, "aws"))
		if !strings.HasPrefix(rest, `"a":`) {
			return fmt.Errorf("拒绝发送：非安全形态的 aws Authorization 头")
		}
	}
	return nil
}

type TNSProbeResult struct {
	Open            bool        `json:"open"`
	Port            int         `json:"port"`
	Service         string      `json:"service"`
	HandshakeOK     bool        `json:"handshake_ok"`
	Version         string      `json:"version,omitempty"`
	XDBReachable    bool        `json:"xdb_reachable"`
	HTTPStatus      int         `json:"http_status,omitempty"`
	HTTPStatusLine  string      `json:"http_status_line,omitempty"`
	HTTPBytes       int         `json:"http_bytes,omitempty"`
	Server          string      `json:"server,omitempty"`
	WWWAuth         string      `json:"www_authenticate,omitempty"`
	Fingerprint     string      `json:"fingerprint,omitempty"`
	AWSParserOK     bool        `json:"aws_parser_ok"`
	AWSStatus       int         `json:"aws_status,omitempty"`
	AWSBytes        int         `json:"aws_bytes,omitempty"`
	AWSStatusLine   string      `json:"aws_status_line,omitempty"`
	RequestText     string      `json:"request_text,omitempty"`
	ResponseText    string      `json:"response_text,omitempty"`
	AWSRequestText  string      `json:"aws_request_text,omitempty"`
	AWSResponseText string      `json:"aws_response_text,omitempty"`
	Error           string      `json:"error,omitempty"`
	Trace           []TraceStep `json:"trace,omitempty"`
}

func formatHTTPRespForView(res httpOverTNS) string {
	var b strings.Builder
	b.WriteString(res.StatusLine + "\n")
	for k, v := range res.Headers {
		b.WriteString(k + ": " + v + "\n")
	}
	if len(res.Body) > 0 {
		body := string(res.Body)
		if len(body) > 1500 {
			body = body[:1500] + "\n…（截断）"
		}
		b.WriteString("\n" + body)
	}
	return b.String()
}

// Safe probes retain their existing retry count but share one overall budget.
func probeTNSSafe(host string, port int, service string, timeout time.Duration, awsCheck bool) TNSProbeResult {
	return probeTNSSafeContext(context.Background(), host, port, service, timeout, awsCheck)
}

func probeTNSSafeContext(ctx context.Context, host string, port int, service string, timeout time.Duration, awsCheck bool) TNSProbeResult {
	if timeout <= 0 {
		timeout = defaultTNSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := probeTNSSafeOnceContext(ctx, host, port, service, timeout, awsCheck)
	if !res.Open || res.XDBReachable || res.Version != "" || ctx.Err() != nil {
		return res
	}
	retryTimeout := timeout
	if retryTimeout > 4*time.Second {
		retryTimeout = 4 * time.Second
	}
	for i := 0; i < 2; i++ {
		timer := time.NewTimer(1500 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return res
		case <-timer.C:
		}
		next := probeTNSSafeOnceContext(ctx, host, port, service, retryTimeout, awsCheck)
		if next.XDBReachable || !next.Open || next.Version != "" {
			return next
		}
		res = next
		if ctx.Err() != nil {
			return res
		}
	}
	return res
}

func probeTNSSafeOnce(host string, port int, service string, timeout time.Duration, awsCheck bool) TNSProbeResult {
	if timeout <= 0 {
		timeout = defaultTNSTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return probeTNSSafeOnceContext(ctx, host, port, service, timeout, awsCheck)
}

func probeTNSSafeOnceContext(ctx context.Context, host string, port int, service string, timeout time.Duration, awsCheck bool) TNSProbeResult {
	res := TNSProbeResult{Port: port, Service: service}
	start := time.Now()

	req := []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: oracle24shell-console-go/%s\r\n\r\n", host, appVer))
	na, data, opened, err := tnsHTTPOnceContext(ctx, host, port, service, timeout, req)
	res.Open = opened
	res.HandshakeOK = len(na) >= 6 && bytes.Equal(na[2:6], []byte{0xde, 0xad, 0xbe, 0xef})
	if res.HandshakeOK {
		res.Version = fingerprintVersion(na)
	}
	res.RequestText = string(req)
	if err != nil {
		res.Error = err.Error()
		if ctx.Err() != nil {
			res.Error = ctx.Err().Error()
		}
		if !opened {
			res.Trace = append(res.Trace, TraceStep{Idx: "1/4", Name: "TCP 连接", Code: "失败", Note: res.Error})
		} else {
			res.Trace = append(res.Trace, TraceStep{Idx: "1/4", Name: "TCP 连接", Code: "OPEN"})
			if res.HandshakeOK {
				res.Trace = append(res.Trace, TraceStep{Idx: "2/4", Name: "TNS CONNECT + NA 协商", Code: "OK", Note: "版本指纹 " + res.Version},
					TraceStep{Idx: "3/4", Name: "XDB HTTP 响应", Code: "失败", Note: res.Error})
			} else {
				res.Trace = append(res.Trace, TraceStep{Idx: "2/4", Name: "TNS CONNECT + NA 协商", Code: "失败", Note: res.Error})
			}
		}
		return res
	}
	res.Open = true
	res.HandshakeOK = true
	res.Version = fingerprintVersion(na)
	res.RequestText = string(req)
	if len(data) == 0 {
		res.Trace = append(res.Trace,
			TraceStep{Idx: "1/4", Name: "TCP/1521 连接", Code: "OPEN"},
			TraceStep{Idx: "2/4", Name: "TNS CONNECT + NA 协商", Code: "OK"},
			TraceStep{Idx: "3/4", Name: "XDB 无认证 GET /", Code: "无响应", Note: "握手成功但未返回 HTTP 数据"},
		)
		res.Error = "TNS 握手成功但未收到 XDB HTTP 响应"
		return res
	}
	hr := parseHTTPData(data)
	res.HTTPStatus = hr.StatusCode
	res.HTTPStatusLine = hr.StatusLine
	res.HTTPBytes = len(data)
	res.Server = hr.Server
	res.WWWAuth = hr.WWWAuth
	res.ResponseText = formatHTTPRespForView(hr)
	res.XDBReachable = hr.Any && hr.StatusCode >= 100 && hr.StatusCode <= 599 && hasXDBEvidence(hr.Server, hr.WWWAuth, hr.Body)
	if res.XDBReachable {
		parts := []string{}
		if hr.Server != "" {
			parts = append(parts, "Server="+hr.Server)
		}
		if hr.WWWAuth != "" {
			parts = append(parts, "WWW-Authenticate="+hr.WWWAuth)
		}
		res.Fingerprint = strings.Join(parts, " | ")
	}

	res.Trace = append(res.Trace,
		TraceStep{Idx: "1/4", Name: "TCP/1521 连接", Code: "OPEN"},
		TraceStep{Idx: "2/4", Name: "TNS CONNECT + NA 协商", Code: "OK", Note: "版本指纹 " + res.Version},
	)
	if res.XDBReachable {
		res.Trace = append(res.Trace, TraceStep{
			Idx: "3/4", Name: "XDB 无认证 GET /（不发 Authorization）", Code: fmt.Sprintf("HTTP %d", res.HTTPStatus),
			Note: "Oracle XML DB HTTP 预认证路径可达 · 耗时 " + time.Since(start).Round(time.Millisecond).String(),
		})
	} else {
		res.Trace = append(res.Trace, TraceStep{
			Idx: "3/4", Name: "XDB 无认证 GET /", Code: "HTTP " + strconv.Itoa(res.HTTPStatus), Note: "响应未识别为 Oracle XML DB",
		})
	}

	if awsCheck && res.XDBReachable {
		awsReq := []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: oracle24shell-console-go/%s\r\nAuthorization: aws \"A\":probe\r\n\r\n", host, appVer))
		if err := assertSafeAuthHeader(`Authorization: aws "A":probe`); err != nil {
			res.Error = err.Error()
		} else {
			_, awsData, _, aerr := tnsHTTPOnceContext(ctx, host, port, service, timeout, awsReq)
			res.AWSRequestText = string(awsReq)
			if aerr == nil && len(awsData) > 0 {
				ar := parseHTTPData(awsData)
				res.AWSParserOK = ar.Any
				res.AWSStatus = ar.StatusCode
				res.AWSStatusLine = ar.StatusLine
				res.AWSBytes = len(awsData)
				res.AWSResponseText = formatHTTPRespForView(ar)
				code := fmt.Sprintf("HTTP %d", ar.StatusCode)
				if ar.StatusCode == 0 {
					code = "已响应"
				}
				res.Trace = append(res.Trace, TraceStep{
					Idx: "4/4", Name: "aws 解析器探测（aws \"A\":probe，非触发形态）", Code: code,
					Note: "仅确认 aws 解析分支可达，用户名非空，不触发下溢",
				})
			} else {
				res.Trace = append(res.Trace, TraceStep{
					Idx: "4/4", Name: "aws 解析器探测", Code: "失败", Note: fmt.Sprintf("%v", aerr),
				})
			}
		}
	} else if awsCheck {
		res.Trace = append(res.Trace, TraceStep{
			Idx: "4/4", Name: "aws 解析器探测", Code: "跳过", Note: "XDB HTTP 路径未确认",
		})
	}
	return res
}
