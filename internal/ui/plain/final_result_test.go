package plain

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"aether/internal/events"
	"aether/internal/report"
	"aether/internal/ui/theme"
)

func TestPlainOutputUsesFinalFindingsInsteadOfLiveSeverity(t *testing.T) {
	var output bytes.Buffer
	consumer := NewConsumer(&output, theme.NewTheme(true), true)
	preview := report.NewFinding("process", report.SeverityWarning, "/artifact", "preview observation", "Test")
	consumer.renderEvent(events.FindingRaised{Finding: preview})
	final := preview
	final.Severity, final.Verdict, final.Why = report.SeverityAlert, report.VerdictMalicious, "correlated final evidence"
	consumer.renderEvent(events.ScanFinished{Findings: []report.Finding{final}, TotalFindings: 1, Alerts: 1})
	if strings.Contains(output.String(), "preview observation") || !strings.Contains(output.String(), "correlated final evidence") {
		t.Fatalf("plain output retained stale preview: %s", output.String())
	}
	if consumer.alertsCount != 1 || consumer.warningsCount != 0 {
		t.Fatal("plain counters disagree with canonical findings")
	}
}

type brokenOutput struct{}

func (brokenOutput) Write(_ []byte) (int, error) { return 0, errors.New("synthetic broken pipe") }

func TestPlainOutputReturnsWriteFailure(t *testing.T) {
	bus := events.NewEventBus()
	defer bus.Close()
	sub := bus.Subscribe()
	defer sub.Close()
	if err := bus.Publish(events.ScanFinished{}); err != nil {
		t.Fatal(err)
	}
	if err := NewConsumer(brokenOutput{}, theme.NewTheme(true), false).Consume(context.Background(), sub); err == nil {
		t.Fatal("plain output discarded a write failure")
	}
}
