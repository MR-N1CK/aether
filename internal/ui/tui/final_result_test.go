package tui

import (
	"testing"
	"time"

	"aether/internal/events"
	"aether/internal/report"
)

func TestCompletionReplacesPreviewAndWorstFinding(t *testing.T) {
	preview := mkF(report.SeverityWarning, 60, "/artifact", "Test", time.Now())
	m := newTestModel([]report.Finding{preview})
	m.worstFinding = &preview
	final := preview
	final.Severity, final.Verdict = report.SeverityAlert, report.VerdictMalicious
	m.handleScanEvent(events.ScanFinished{Findings: []report.Finding{final}, Alerts: 1, TotalFindings: 1})
	if len(m.findings) != 1 || m.findings[0].Severity != report.SeverityAlert || m.worstFinding == nil || m.worstFinding.Severity != report.SeverityAlert {
		t.Fatal("TUI retained pre-correlation severity")
	}
	m.handleScanEvent(events.ScanFinished{Findings: []report.Finding{}})
	if len(m.findings) != 0 || m.worstFinding != nil {
		t.Fatal("empty final snapshot failed to clear preview findings")
	}
}
