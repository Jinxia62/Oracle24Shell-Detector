package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// All sessions, database rows and transport replies are synthetic. No target is contacted.
func opsTestSession(t *testing.T, sess *OpsSession) {
	t.Helper()
	opsStore.Lock()
	opsStore.sessions[sess.ID] = sess
	opsStore.Unlock()
	t.Cleanup(func() {
		opsStore.Lock()
		delete(opsStore.sessions, sess.ID)
		opsStore.Unlock()
	})
}

func opsTestRequest(t *testing.T, handler http.HandlerFunc, body string) (int, map[string]interface{}) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/ops/test", strings.NewReader(body))
	r.Header.Set("X-OracleShell-Token", token)
	w := httptest.NewRecorder()
	handler(w, r)
	var reply map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("invalid JSON reply: %v", err)
	}
	return w.Code, reply
}

func opsTestTransport(t *testing.T, raw string) *int {
	t.Helper()
	old := opsRunTargetCommand
	calls := new(int)
	opsRunTargetCommand = func(context.Context, string, int, string, string, int, time.Duration, time.Duration, bool, string) (string, error) {
		*calls = *calls + 1
		return raw, nil
	}
	t.Cleanup(func() { opsRunTargetCommand = old })
	return calls
}

func TestOpsExplicitRCEConnectionPreparesEnvironment(t *testing.T) {
	calls := opsTestTransport(t, "oracle environment\n__X=0")
	state.Lock()
	old := state.Verify
	state.Verify = &VerifyResult{Target: "example.invalid:1521", Service: "FREEXDB", CallbackURL: "mock", ConsoleReady: true}
	state.Unlock()
	defer func() { state.Lock(); state.Verify = old; state.Unlock() }()
	status, reply := opsTestRequest(t, handleOpsConnect, `{"mode":"rce","target":"example.invalid:1521"}`)
	if status != 200 || reply["ok"] != true || *calls != 1 {
		t.Fatalf("explicit connection did not prepare its environment: %d %v calls=%d", status, reply, *calls)
	}
	if sess, ok := reply["session"].(map[string]interface{}); ok {
		id, _ := sess["id"].(string)
		opsStore.Lock()
		delete(opsStore.sessions, id)
		opsStore.Unlock()
	}
}

func TestOpsMissingExitCodeIsNotSuccess(t *testing.T) {
	if err := opsCheckExitCode(""); err == nil {
		t.Fatal("missing exit code reported as success")
	}
}

func TestOpsRCEDisconnectDoesNotPanic(t *testing.T) {
	opsTestSession(t, &OpsSession{ID: "rce-disconnect", Mode: "rce"})
	status, reply := opsTestRequest(t, handleOpsDisconnect, `{"session_id":"rce-disconnect"}`)
	if status != 200 || reply["ok"] != true {
		t.Fatalf("disconnect failed: %d %v", status, reply)
	}
	if _, exists := opsGetSession("rce-disconnect"); exists {
		t.Fatal("RCE session retained after disconnect")
	}
	status, _ = opsTestRequest(t, handleOpsDisconnect, `{"session_id":"rce-disconnect"}`)
	if status != 404 {
		t.Fatalf("second disconnect status = %d; want 404", status)
	}
}

func TestOpsRCEDisconnectOnlyRemovesMemory(t *testing.T) {
	db, state := opsTestDB(t, 0)
	opsTestSession(t, &OpsSession{ID: "rce-memory", Mode: "rce", db: db})
	status, reply := opsTestRequest(t, handleOpsDisconnect, `{"session_id":"rce-memory"}`)
	if status != 200 || reply["ok"] != true || state.closes != 0 {
		t.Fatalf("RCE disconnect touched database: %d %v %+v", status, reply, state)
	}
}

func TestOpsKillRequiresNativeDatabase(t *testing.T) {
	calls := opsTestTransport(t, "")
	for _, tc := range []struct {
		id, mode string
		status   int
		text     string
	}{
		{"kill-rce", "rce", 403, "RCE"},
		{"kill-native-nil", "", 400, "数据库"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			opsTestSession(t, &OpsSession{ID: tc.id, Mode: tc.mode})
			body := `{"session_id":"` + tc.id + `","sid":12,"serial":34}`
			status, reply := opsTestRequest(t, handleOpsKill, body)
			if status != tc.status || reply["ok"] != false || !strings.Contains(reply["error"].(string), tc.text) {
				t.Fatalf("kill not explicitly rejected: %d %v", status, reply)
			}
		})
	}
	if *calls != 0 {
		t.Fatal("kill invoked RCE transport")
	}
}

func TestOpsSQLRejectsUnsafeInputBeforeExecution(t *testing.T) {
	calls := opsTestTransport(t, "")
	db, state := opsTestDB(t, 1)
	for _, mode := range []string{"rce", "native"} {
		opsTestSession(t, &OpsSession{ID: mode, Mode: mode, db: db, Target: "example.invalid:1521", Service: "FREE", CallbackURL: "mock"})
	}
	for _, tc := range []struct {
		name, query string
		allow       bool
		onlyRCE     bool
	}{
		{"write-default", "DELETE FROM example_table", false, false},
		{"write-enabled-rce", "UPDATE example_table SET n=1", true, true},
		{"multiple", "SELECT 1 FROM dual; DELETE FROM example_table", true, false},
		{"repeated-terminator", "SELECT 1 FROM dual;;", true, false},
		{"cte-write", "WITH x AS (SELECT 1 n FROM dual) DELETE FROM example_table", false, false},
		{"locking-read", "SELECT n FROM example_table FOR UPDATE", false, false},
		{"sequence-write", "SELECT s.NEXTVAL FROM dual", false, false},
		{"sequence-quoted", `SELECT s."NEXTVAL" FROM dual`, false, false},
		{"sequence-enabled-rce", "SELECT s.NEXTVAL FROM dual", true, true},
		{"explain-write", "EXPLAIN PLAN FOR DELETE FROM example_table", false, false},
		{"empty", " /* empty */ ", false, false},
		{"too-long", "SELECT '" + strings.Repeat("x", 20000) + "' FROM dual", false, false},
		{"unterminated", "SELECT 'oops FROM dual", false, false},
		{"control-byte", "SELECT 1\x00 FROM dual", false, false},
	} {
		for _, mode := range []string{"rce", "native"} {
			if tc.onlyRCE && mode != "rce" {
				continue
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				body, _ := json.Marshal(map[string]interface{}{"session_id": mode, "sql": tc.query, "allow_write": tc.allow})
				status, reply := opsTestRequest(t, handleOpsSQL, string(body))
				if status != 400 || reply["ok"] != false {
					t.Fatalf("unsafe SQL not rejected: %d %v", status, reply)
				}
				if *calls != 0 || state.queries != 0 || state.execs != 0 {
					t.Fatalf("execution happened before gate: transport=%d database=%+v", *calls, state)
				}
			})
		}
	}
}

func TestOpsRCEQueryAlsoEnforcesGate(t *testing.T) {
	calls := opsTestTransport(t, "")
	sess := &OpsSession{Mode: "rce", Target: "example.invalid:1521", Service: "FREE", CallbackURL: "mock"}
	for _, query := range []string{"DELETE FROM example_table", "SELECT 1 FROM dual; SELECT 2 FROM dual"} {
		if _, err := opsRCEQuery(context.Background(), sess, query); err == nil {
			t.Fatalf("internal RCE query accepted %q", query)
		}
	}
	if *calls != 0 {
		t.Fatal("internal gate ran after transport")
	}
}

func TestOpsSQLNormalizationAndReadClassification(t *testing.T) {
	for _, tc := range []struct {
		query, want string
		read        bool
	}{
		{" /* safe */ SELECT ';' AS value FROM dual; ", "SELECT ';' AS value FROM dual", true},
		{"SELECT\n 1 -- note\n FROM dual", "SELECT 1 FROM dual", true},
		{"WITH x AS (SELECT 1 n FROM dual) SELECT n FROM x", "WITH x AS (SELECT 1 n FROM dual) SELECT n FROM x", true},
		{"SELECT 'DELETE' AS value FROM dual", "SELECT 'DELETE' AS value FROM dual", true},
		{"EXPLAIN PLAN FOR SELECT 1 FROM dual", "EXPLAIN PLAN FOR SELECT 1 FROM dual", false},
	} {
		plan, err := opsPrepareSQL(tc.query, "native", true, 0)
		if err != nil || plan.Query != tc.want || plan.ReadOnly != tc.read || plan.MaxRows != 200 {
			t.Fatalf("normalization %q: %+v, %v", tc.query, plan, err)
		}
	}
}

func TestOpsSQLMaxRowsBothChannels(t *testing.T) {
	raw := "\"N\"\n\"1\"\n\"2\"\n\"3\"\n3 rows selected.\n__X=0\n"
	calls := opsTestTransport(t, raw)
	db, _ := opsTestDB(t, 3)
	for _, mode := range []string{"rce", "native"} {
		id := "limit-" + mode
		opsTestSession(t, &OpsSession{ID: id, Mode: mode, db: db, Target: "example.invalid:1521", Service: "FREE", CallbackURL: "mock"})
		status, reply := opsTestRequest(t, handleOpsSQL, `{"session_id":"`+id+`","sql":"SELECT n FROM example_table;","max_rows":2}`)
		if status != 200 || reply["ok"] != true || reply["row_count"] != float64(2) || reply["truncated"] != true || reply["sql"] != "SELECT n FROM example_table" {
			t.Fatalf("row limit differs in %s: %d %v", mode, status, reply)
		}
		if rows := reply["rows"].([]interface{}); len(rows) != 2 {
			t.Fatalf("%s returned %d rows", mode, len(rows))
		}
	}
	if *calls != 1 {
		t.Fatalf("RCE calls = %d; want 1", *calls)
	}
	for _, tc := range []struct{ requested, want int }{{-1, 200}, {0, 200}, {2, 2}, {501, 500}} {
		for _, mode := range []string{"rce", "native"} {
			plan, err := opsPrepareSQL("SELECT 1 FROM dual", mode, false, tc.requested)
			if err != nil || plan.MaxRows != tc.want {
				t.Fatalf("%s limit: %+v %v", mode, plan, err)
			}
		}
	}
}

func TestOpsRCEErrorsNeverBecomeEmptySuccess(t *testing.T) {
	for _, raw := range []string{
		"ORA-00942: table or view does not exist\n__X=0",
		"SP2-0734: unknown command\n__X=0",
		"ERROR at line 1:\n__X=0",
		"\"N\"\n\"1\"\n__X=7",
		"\"N\"\n\"1\"\nORA-01031: insufficient privileges\n__X=0",
		"\"N\"\n\"1\"\n__X=bad",
		"\"N\"\n\"1\"\n__X=",
		"\"N\"\n\"1\"\n__X=7\n__X=0",
		"\"A\",\"B\"\n\"1\"\n__X=0",
		"\"N\"\n\"unterminated\n__X=0",
		"__X=0",
	} {
		if result, err := opsParseRCEQueryOutput(raw, 2); err == nil {
			t.Fatalf("failure parsed as success: %q => %+v", raw, result)
		}
	}
}

func TestOpsRCEQueryPropagatesSQLError(t *testing.T) {
	calls := opsTestTransport(t, "ORA-00942: missing table\n__X=0")
	opsTestSession(t, &OpsSession{ID: "sql-error", Mode: "rce", Target: "example.invalid:1521", Service: "FREE", CallbackURL: "mock"})
	status, reply := opsTestRequest(t, handleOpsSQL, `{"session_id":"sql-error","sql":"SELECT n FROM example_table"}`)
	if status != 200 || reply["ok"] != false || !strings.Contains(reply["error"].(string), "ORA-00942") || *calls != 1 {
		t.Fatalf("SQL error hidden: %d %v calls=%d", status, reply, *calls)
	}
	if _, exists := reply["rows"]; exists {
		t.Fatal("SQL error presented as rows")
	}
}

func TestOpsRCECSVPreservesEmptyAndRealRows(t *testing.T) {
	for _, tc := range []struct {
		raw       string
		rows      int
		truncated bool
	}{
		{"no rows selected.\n__X=0", 0, false},
		{"\"N\"\n__X=0", 0, false},
		{"\"N\"\n\"ORA-00001 is a value\"\n__X=0", 1, false},
		{"\"N\"\n\"1\"\n\"2\"\n__X=0", 2, false},
		{"\"N\"\n\"1\"\n\"2\"\n\"3\"\n__X=0", 2, true},
		{"\"N\"\n\"line one\nORA-00001 is a multiline value\"\n__X=0", 1, false},
		{"\"N\"\n\"line one\n__X=7\"\n__X=0", 1, false},
	} {
		result, err := opsParseRCEQueryOutput(tc.raw, 2)
		if err != nil || len(result.Rows) != tc.rows || result.Truncated != tc.truncated {
			t.Fatalf("CSV %q: %+v %v", tc.raw, result, err)
		}
	}
}

func TestOpsRCEOverviewNoRowsDoesNotInventData(t *testing.T) {
	opsTestTransport(t, "no rows selected.\n__X=0")
	opsTestSession(t, &OpsSession{ID: "overview-empty", Mode: "rce", Target: "example.invalid:1521", Service: "FREE", CallbackURL: "mock"})
	status, reply := opsTestRequest(t, handleOpsAction, `{"session_id":"overview-empty","action":"overview"}`)
	if status != 200 || reply["ok"] != true {
		t.Fatalf("empty overview failed: %d %v", status, reply)
	}
	data := reply["data"].(map[string]interface{})
	for _, key := range []string{"instance", "database", "version", "session_stats"} {
		if len(data[key].([]interface{})) != 0 {
			t.Fatalf("empty overview invented %s: %v", key, data[key])
		}
	}
}

func TestOpsNativeActionSQLFailureIsNotSuccess(t *testing.T) {
	db, state := opsTestDB(t, 0)
	state.queryErr = errors.New("synthetic query failure")
	opsTestSession(t, &OpsSession{ID: "action-error", db: db})
	for _, action := range []string{"alertlog", "pdbs"} {
		status, reply := opsTestRequest(t, handleOpsAction, `{"session_id":"action-error","action":"`+action+`"}`)
		if status != 200 || reply["ok"] != false || !strings.Contains(reply["error"].(string), "synthetic query failure") {
			t.Fatalf("action SQL error hidden: %d %v", status, reply)
		}
	}
}

func TestOpsTLSDefaultsAndExplicitFalse(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"use_ssl":true}`, "true"},
		{`{"use_ssl":true,"ssl_verify":null}`, "true"},
		{`{"use_ssl":true,"ssl_verify":true}`, "true"},
		{`{"use_ssl":true,"ssl_verify":false}`, "false"},
		{`{"use_ssl":false,"ssl_verify":false}`, ""},
	} {
		var req opsConnectRequest
		if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
			t.Fatal(err)
		}
		opts := map[string]string{}
		opsApplyTLSOptions(opts, req.UseSSL, req.SSLVerify)
		if opts["SSL VERIFY"] != tc.want {
			t.Fatalf("TLS %s => %v; want %s", tc.body, opts, tc.want)
		}
		if req.UseSSL && opts["SSL"] != "true" {
			t.Fatal("TLS not enabled")
		}
	}
}

func TestOpsNativeWriteStillRequiresExplicitAllowWrite(t *testing.T) {
	db, state := opsTestDB(t, 0)
	opsTestSession(t, &OpsSession{ID: "write-native", db: db})
	status, reply := opsTestRequest(t, handleOpsSQL, `{"session_id":"write-native","sql":"DELETE FROM example_table","allow_write":true}`)
	if status != 200 || reply["ok"] != true || reply["kind"] != "exec" || state.execs != 1 || state.queries != 0 {
		t.Fatalf("explicit native write changed: %d %v %+v", status, reply, state)
	}
}

func TestOpsFilesRejectUnsafePathsBeforeTransport(t *testing.T) {
	calls := opsTestTransport(t, "")
	opsTestSession(t, &OpsSession{ID: "files", Mode: "rce", Target: "example.invalid:1521", Service: "FREE", CallbackURL: "mock"})
	for _, path := range []string{"/tmp/a\x00", "/tmp/a\n", "/tmp/a;ls", strings.Repeat("x", 4097)} {
		body, _ := json.Marshal(map[string]string{"session_id": "files", "action": "read", "path": path})
		status, reply := opsTestRequest(t, handleOpsFiles, string(body))
		if status != 400 || reply["ok"] != false || *calls != 0 {
			t.Fatalf("unsafe path executed: %q %d %v", path, status, reply)
		}
	}
}

func TestOpsNativeDisconnectReportsCloseFailure(t *testing.T) {
	db, state := opsTestDB(t, 0)
	state.closeErr = errors.New("synthetic close failure")
	opsTestSession(t, &OpsSession{ID: "close-error", db: db})
	status, reply := opsTestRequest(t, handleOpsDisconnect, `{"session_id":"close-error"}`)
	if status != 200 || reply["ok"] != false || !strings.Contains(reply["error"].(string), "synthetic close failure") {
		t.Fatalf("close error ignored: %d %v", status, reply)
	}
	if _, exists := opsGetSession("close-error"); exists {
		t.Fatal("failed close retained memory session")
	}
}

type opsTestDBState struct {
	count, queries, execs, closes int
	closeErr, queryErr            error
}
type opsTestConnector struct{ state *opsTestDBState }
type opsTestDriver struct{}
type opsTestConn struct{ state *opsTestDBState }
type opsTestRows struct{ count, next int }

func opsTestDB(t *testing.T, count int) (*sql.DB, *opsTestDBState) {
	t.Helper()
	state := &opsTestDBState{count: count}
	db := sql.OpenDB(opsTestConnector{state})
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, state
}
func (c opsTestConnector) Connect(context.Context) (driver.Conn, error) {
	return &opsTestConn{c.state}, nil
}
func (opsTestConnector) Driver() driver.Driver             { return opsTestDriver{} }
func (opsTestDriver) Open(string) (driver.Conn, error)     { return nil, errors.New("unused driver.Open") }
func (c *opsTestConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused Prepare") }
func (c *opsTestConn) Close() error                        { c.state.closes++; return c.state.closeErr }
func (c *opsTestConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused Begin") }
func (c *opsTestConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	c.state.queries++
	if c.state.queryErr != nil {
		return nil, c.state.queryErr
	}
	return &opsTestRows{count: c.state.count}, nil
}
func (c *opsTestConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	c.state.execs++
	return driver.RowsAffected(1), nil
}
func (*opsTestRows) Columns() []string { return []string{"N"} }
func (*opsTestRows) Close() error      { return nil }
func (r *opsTestRows) Next(values []driver.Value) error {
	if r.next >= r.count {
		return io.EOF
	}
	r.next++
	values[0] = int64(r.next)
	return nil
}
