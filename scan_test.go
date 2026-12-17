package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestVersionAssessmentIsProvisional(t *testing.T) {
	for _, tc := range []struct{ version, status, label string }{
		{"23.26.3.0.0", "VULNERABLE", "版本受影响（待核验）"},
		{"23.26.4.0.0", "FIXED", "版本达到修复基线（待核验）"},
		{"19.32.0.0.0", "VULNERABLE", "版本受影响（待核验）"},
		{"19.33.0.0.0", "FIXED", "版本达到修复基线（待核验）"},
		{"21.24.0.0.0", "NEEDS-INVENTORY", "需核对补丁清单"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			got := assessVersion(tc.version)
			if got.Status != tc.status || got.Label != tc.label {
				t.Fatalf("assessment=%+v, want %s/%s", got, tc.status, tc.label)
			}
			if verdictLabels[tc.status] != tc.label {
				t.Fatal("scan and assessment labels disagree")
			}
			if tc.status == "NEEDS-INVENTORY" && !strings.Contains(strings.Join(got.Notes, " "), "补丁") {
				t.Fatal("lost 21c inventory requirement")
			}
		})
	}
}

func TestCancelledScanPreservesUnfinishedTargets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	targets := []string{"first.invalid:1521", "second.invalid:1521"}
	results := scanTargetsStream(ctx, targets, ScanOptions{Workers: 1}, func(int, int, int, ScanResult) {}, nil)
	for i, result := range results {
		if result.Target != targets[i] || result.Verdict != "INCONCLUSIVE" || result.Error == "" {
			t.Fatalf("unfinished target lost or presented without a reason: %+v", result)
		}
	}
}

func TestScanEmptyTargetIsInconclusive(t *testing.T) {
	res := scanTarget("", ScanOptions{})
	if res.Verdict != "INCONCLUSIVE" || res.PatchStatus != "UNKNOWN" {
		t.Fatalf("unconfirmed target result=%+v", res)
	}
}

func TestScanStreamPropagatesCancellation(t *testing.T) {
	ready := make(chan struct{})
	host, port, done := loopbackTNS(t, func(conn net.Conn) error {
		if err := readFixtureConnect(conn); err != nil {
			return err
		}
		close(ready)
		_, err := conn.Read(make([]byte, 1))
		if err != io.EOF {
			return fmt.Errorf("scan connection not released: %v", err)
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-ready:
			cancel()
		case <-ctx.Done():
		}
	}()
	start := time.Now()
	results := scanTargetsStream(ctx, []string{net.JoinHostPort(host, strconv.Itoa(port))}, ScanOptions{Workers: 1, Timeout: 2}, func(int, int, int, ScanResult) {}, nil)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("stream cancellation not propagated: %s", elapsed)
	}
	if len(results) != 1 || results[0].Verdict != "INCONCLUSIVE" {
		t.Fatalf("canceled result=%+v", results)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// This calls only a loopback fixture, never a real target or exploit path.
func TestScanSeparatesVersionAndEntry(t *testing.T) {
	for _, tc := range []struct {
		name            string
		version         [4]byte
		exposed         bool
		status, verdict string
	}{
		{"affected without XDB", [4]byte{23, 26, 0x30, 0}, false, "VULNERABLE", "INCONCLUSIVE"},
		{"baseline without XDB", [4]byte{23, 26, 0x40, 0}, false, "FIXED", "INCONCLUSIVE"},
		{"inventory without XDB", [4]byte{21, 24, 0, 0}, false, "NEEDS-INVENTORY", "INCONCLUSIVE"},
		{"confirmed XDB affected", [4]byte{23, 26, 0x30, 0}, true, "VULNERABLE", "VULNERABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, port, done := loopbackTNS(t, func(conn net.Conn) error {
				if err := fixtureHandshake(conn, tc.version); err != nil {
					return err
				}
				server := "gateway"
				if tc.exposed {
					server = "Oracle XML DB"
				}
				return fixtureHTTP(conn, "HTTP/1.1 401 Unauthorized\r\nServer: "+server+"\r\nContent-Length: 0\r\n\r\n")
			})
			res := scanTarget(net.JoinHostPort(host, strconv.Itoa(port)), ScanOptions{Service: "FREEXDB", Timeout: 0.3})
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if res.PatchStatus != tc.status || res.Verdict != tc.verdict {
				t.Fatalf("status=%s verdict=%s, want %s/%s", res.PatchStatus, res.Verdict, tc.status, tc.verdict)
			}
			if !tc.exposed && (res.TNSReachable || res.XDBEndpoint || strings.Contains(strings.Join(res.VerdictNotes, " "), "入口可达")) {
				t.Fatal("unconfirmed XDB claimed reachable")
			}
			if tc.exposed && res.VerdictLabel != "版本受影响（待核验）" {
				t.Fatalf("non-provisional label: %s", res.VerdictLabel)
			}
		})
	}
}
