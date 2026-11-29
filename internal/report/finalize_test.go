package report_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"aether/internal/report"
)

func TestFailedJSONFinalizationPreservesExistingReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.ndjson")
	previous := []byte("previous completed report\n")
	if err := os.WriteFile(path, previous, 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := report.NewConcurrentReporter(path)
	if err != nil {
		t.Fatal(err)
	}
	finding := report.NewFinding("test", report.SeverityWarning, "/artifact", "test", "Test")
	finding.Metadata["invalid"] = make(chan int)
	if err := rep.Finalize([]report.Finding{finding}); err == nil {
		t.Fatal("JSON encoding failure was ignored")
	}
	if err := rep.Close(); err == nil {
		t.Fatal("Close did not retain the finalization error")
	}
	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, previous) {
		t.Fatalf("failed finalization overwrote the previous report: %q", actual)
	}
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".aether-json-*.tmp"))
	if len(matches) != 0 {
		t.Fatalf("temporary reports were not cleaned: %v", matches)
	}
}

func TestReporterFinalizationIsIdempotentAndOwnsItsSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.ndjson")
	rep, err := report.NewConcurrentReporter(path)
	if err != nil {
		t.Fatal(err)
	}
	finding := report.NewFinding("test", report.SeverityWarning, "/artifact", "test", "Test")
	finding.Metadata["pid"] = 17
	finding.Metadata["nested"] = map[string]string{"value": "original"}
	if err := rep.Finalize([]report.Finding{finding}); err != nil {
		t.Fatal(err)
	}
	finding.Metadata["nested"].(map[string]string)["value"] = "changed"
	if err := rep.Finalize(nil); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(actual, []byte("\n")) != 1 {
		t.Fatalf("finalization duplicated JSON rows: %s", actual)
	}
	snapshot := rep.Findings()
	if snapshot[0].Metadata["pid"] != 17 || snapshot[0].Metadata["nested"].(map[string]string)["value"] != "original" {
		t.Fatal("snapshot changed or lost its typed PID")
	}
	snapshot[0].Metadata["nested"].(map[string]string)["value"] = "external mutation"
	if rep.Findings()[0].Metadata["nested"].(map[string]string)["value"] != "original" {
		t.Fatal("caller mutated the canonical reporter snapshot")
	}
}
