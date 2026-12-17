package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogScannerReportsIncompleteOversizedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 1024*1024+1)), 0600); err != nil {
		t.Fatal(err)
	}
	result := scanLogs([]string{path})
	if len(result.Errors) == 0 {
		t.Fatal("scanner failure reported as a successful empty scan")
	}
}

func TestLogScannerLabelsSampleEvidence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "samples")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sample-xdb.log")
	if err := os.WriteFile(path, []byte(`Authorization: aws ":test`), 0600); err != nil {
		t.Fatal(err)
	}
	result := scanLogs([]string{path})
	if len(result.Hits) != 1 || result.Stats["sample_files"] != 1 {
		t.Fatalf("sample source not distinguished: %+v", result)
	}
}
