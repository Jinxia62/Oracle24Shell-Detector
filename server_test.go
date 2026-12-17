package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifyRequiresPerRequestAuthorization(t *testing.T) {
	for _, body := range []string{`{}`, `{"authorized":false}`} {
		r := httptest.NewRequest(http.MethodPost, "/api/verify/rce", strings.NewReader(body))
		r.Header.Set("X-OracleShell-Token", token)
		w := httptest.NewRecorder()
		handleVerifyRCE(w, r)
		var response map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &response)
		if w.Code != http.StatusForbidden || response["code"] != "AUTHORIZATION_REQUIRED" {
			t.Fatalf("authorization must be rejected before any target operation: status=%d body=%s", w.Code, w.Body.String())
		}
	}
}

func TestHTMLDoesNotDiscloseTokenWithoutAuthentication(t *testing.T) {
	for _, path := range []string{"/", "/index.html", "/verify", "/static/index.html"} {
		w := httptest.NewRecorder()
		serveHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), token) {
			t.Fatalf("unauthenticated HTML disclosed bootstrap token at %s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	serveHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/?t="+token, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("authenticated bootstrap failed: %d", w.Code)
	}
}

func TestAPIRejectsQueryToken(t *testing.T) {
	if authOK(httptest.NewRequest(http.MethodGet, "/api/state?t="+token, nil)) {
		t.Fatal("API accepted a query token")
	}
}

type stateMutationWriter struct {
	*httptest.ResponseRecorder
	mutate func()
}

func (w stateMutationWriter) WriteHeader(code int) {
	w.mutate()
	w.ResponseRecorder.WriteHeader(code)
}

func TestStateResponseIsDetachedSnapshot(t *testing.T) {
	state.Lock()
	oldVerify, oldHost, oldStats := state.Verify, state.Host, state.LogStats
	state.Verify = &VerifyResult{Summary: "original", Trace: []TraceStep{{Name: "original"}}}
	state.Host = &HostState{Env: &HostEnvResult{Rows: []HostRow{{Item: "original"}}}}
	state.LogStats = map[string]int{"hits": 1}
	state.Unlock()
	defer func() {
		state.Lock()
		state.Verify, state.Host, state.LogStats = oldVerify, oldHost, oldStats
		state.Unlock()
	}()
	r := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	r.Header.Set("X-OracleShell-Token", token)
	recorder := httptest.NewRecorder()
	w := stateMutationWriter{recorder, func() {
		state.Lock()
		state.Verify.Summary = "changed"
		state.Verify.Trace[0].Name = "changed"
		state.Host.Env.Rows[0].Item = "changed"
		state.LogStats["hits"] = 2
		state.Unlock()
	}}
	serveHandler().ServeHTTP(w, r)
	if strings.Contains(recorder.Body.String(), "changed") || !strings.Contains(recorder.Body.String(), `"hits":1`) {
		t.Fatalf("response shared mutable state: %s", recorder.Body.String())
	}
}

func TestDecodeBodyRejectsOversizedInput(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"x":"`+strings.Repeat("a", 2*1024*1024)+`"}`))
	var dst map[string]string
	if decodeBody(r, &dst) == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestStaleLogScanCannotOverwriteNewerEvidence(t *testing.T) {
	state.Lock()
	oldLogs, oldStats, oldErrs, oldRun := state.Logs, state.LogStats, state.LogErrors, state.logRun
	state.Unlock()
	defer func() {
		state.Lock()
		state.Logs, state.LogStats, state.LogErrors, state.logRun = oldLogs, oldStats, oldErrs, oldRun
		state.Unlock()
	}()

	first := beginLogRun()
	second := beginLogRun()
	if commitLogRun(first, []LogHit{{Rule: "旧批次"}}, map[string]int{"hits": 1}, []string{"旧批次"}) {
		t.Fatal("已开始的下一轮日志扫描仍可被上一轮结果覆盖")
	}
	if !commitLogRun(second, []LogHit{{Rule: "新批次"}}, map[string]int{"hits": 2}, nil) {
		t.Fatal("最新一轮日志扫描无法写入共享状态")
	}
	state.Lock()
	defer state.Unlock()
	if len(state.Logs) != 1 || state.Logs[0].Rule != "新批次" || state.LogStats["hits"] != 2 {
		t.Fatalf("日志证据归属错误: %+v %+v", state.Logs, state.LogStats)
	}
}

func TestLateCommandOutputCannotJoinAnotherVerifyRun(t *testing.T) {
	state.Lock()
	oldCmdLog, oldVerifyRun := state.CmdLog, state.verifyRun
	state.Unlock()
	defer func() {
		state.Lock()
		state.CmdLog, state.verifyRun = oldCmdLog, oldVerifyRun
		state.Unlock()
	}()
	cmdSnapshot := func() []CmdLogEntry {
		state.Lock()
		defer state.Unlock()
		return append([]CmdLogEntry(nil), state.CmdLog...)
	}

	staleRun := beginVerifyRun()
	if !commitCmdRun(staleRun, CmdLogEntry{Cmd: "id", Output: "当前轮次回显"}) {
		t.Fatal("当前验证轮次的命令回显未被记录")
	}
	newRun := beginVerifyRun()
	if commitCmdRun(staleRun, CmdLogEntry{Cmd: "id", Output: "迟到的旧轮次回显"}) {
		t.Fatal("旧验证轮次的迟到回显进入了新的证据列表")
	}
	if got := cmdSnapshot(); len(got) != 0 {
		t.Fatalf("新一轮验证未清空上一轮命令记录: %+v", got)
	}
	if !commitCmdRun(newRun, CmdLogEntry{Cmd: "uname", Output: "新轮次回显"}) {
		t.Fatal("新一轮验证的命令回显被误丢弃")
	}
	if got := cmdSnapshot(); len(got) != 1 || got[0].Cmd != "uname" {
		t.Fatalf("命令记录归属错误: %+v", got)
	}
}
