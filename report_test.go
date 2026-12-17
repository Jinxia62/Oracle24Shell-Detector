package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReportFilenamesDoNotCollideWithinOneSecond(t *testing.T) {
	base := time.Date(2026, 12, 17, 13, 49, 28, 123456789, time.Local)
	first, second := reportFilename(base), reportFilename(base.Add(time.Millisecond))
	if first == second {
		t.Fatalf("same-second reports reuse one file: %s", first)
	}
	if !strings.HasPrefix(first, "Oracle24Shell_检测报告_20261217_134928_") || !strings.HasSuffix(first, ".html") {
		t.Fatalf("unexpected filename %q", first)
	}
	if strings.Contains(first, "000000000") {
		t.Fatal("fraction field is a literal format pattern instead of the real sub-second time")
	}
}

func TestReportHasValidStyleBoundaryAndHonestEvidenceLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	snap := ReportSnapshot{Scan: []ScanResult{{Verdict: "VULNERABLE"}, {Verdict: "FIXED"}}, Logs: []LogHit{{File: "samples/sample-xdb.log", Rule: "sample"}}, LogStats: map[string]int{"sample_files": 1, "sample_hits": 1}, LogErrors: []string{"读取不完整"}, AppName: appName, AppVer: appVer}
	if err := buildReport(snap, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{"</style>", "版本受影响（待核验）", "版本达到修复基线（待核验）", "样例", "读取不完整"} {
		if !strings.Contains(text, required) {
			t.Errorf("report missing %q", required)
		}
	}
	if strings.Contains(text, "存在漏洞</div>") || strings.Contains(text, "已修复 / 通过</div>") {
		t.Error("report overstated version-only evidence")
	}
}
