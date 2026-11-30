package events_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aether/internal/events"
	"aether/internal/report"
)

// Test100kLosslessFindingsUnderLoad verifies that 100k findings are all delivered
// to the Reporter without dropping a single event, even with a deliberately slow
// secondary UI subscriber and multiple concurrent publishers.
func Test100kLosslessFindingsUnderLoad(t *testing.T) {
	bus := events.NewEventBus()
	defer bus.Close()

	// 1. Fast subscriber: simulated Reporter
	reporterSub := bus.Subscribe()
	defer reporterSub.Close()

	// 2. Deliberately slow subscriber: simulated UI reader with latency
	slowSub := bus.Subscribe()
	defer slowSub.Close()

	var slowReceived atomic.Int64
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		// Simulates a slow UI reading in chunks with artificial delay
		for range slowSub.Events() {
			slowReceived.Add(1)
			// Small sleep on every 500 items to simulate slow frame rendering
			if slowReceived.Load()%500 == 0 {
				time.Sleep(1 * time.Millisecond)
			}
		}
	}()

	const totalFindings = 100_000
	const numPublishers = 10
	findingsPerPub := totalFindings / numPublishers

	// Start consuming findings on the fast subscriber (Reporter)
	var reporterCount atomic.Int64
	reporterDone := make(chan struct{})
	go func() {
		defer close(reporterDone)
		for e := range reporterSub.Events() {
			if e.Type() == events.TypeFindingRaised {
				if reporterCount.Add(1) == totalFindings {
					return
				}
			}
		}
	}()

	// Also publish a flood of ephemeral events concurrently to test non-interference
	var pubWg sync.WaitGroup
	pubWg.Add(numPublishers)

	start := time.Now()
	for p := 0; p < numPublishers; p++ {
		go func(pubID int) {
			defer pubWg.Done()
			for i := 0; i < findingsPerPub; i++ {
				f := report.NewFinding(
					"test-mod",
					report.SeverityAlert,
					fmt.Sprintf("/path/test_%d_%d", pubID, i),
					"benchmark finding",
					"TEST_RULE",
				)
				bus.Publish(events.FindingRaised{
					Time:    time.Now(),
					Finding: f,
				})

				// Interleave ephemeral events
				if i%10 == 0 {
					bus.Publish(events.FileScanned{
						Time: time.Now(),
						Path: fmt.Sprintf("/path/test_%d_%d", pubID, i),
						Size: 1024,
					})
				}
			}
		}(p)
	}

	pubWg.Wait()
	publishDuration := time.Since(start)
	t.Logf("Published %d findings across %d goroutines in %v", totalFindings, numPublishers, publishDuration)

	// Wait for reporter to finish receiving all 100k findings with a timeout
	select {
	case <-reporterDone:
		t.Logf("Reporter received all %d findings successfully", totalFindings)
	case <-time.After(15 * time.Second):
		t.Fatalf("Timeout waiting for reporter: received %d out of %d findings", reporterCount.Load(), totalFindings)
	}

	if reporterCount.Load() != totalFindings {
		t.Errorf("Expected %d findings in reporter, got %d", totalFindings, reporterCount.Load())
	}
}

func TestEphemeralEventsCanDropWithoutBlocking(t *testing.T) {
	bus := events.NewEventBus()
	defer bus.Close()

	// Subscriber that does not read anything
	sub := bus.Subscribe()
	defer sub.Close()

	// Publish thousands of ephemeral events rapidly
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50_000; i++ {
			bus.Publish(events.FileScanned{
				Time: time.Now(),
				Path: fmt.Sprintf("/tmp/ephem_%d", i),
				Size: int64(i),
			})
		}
		close(done)
	}()

	select {
	case <-done:
		// Succeeded in publishing without blocking on unread subscriber
	case <-time.After(2 * time.Second):
		t.Fatal("Publisher blocked on lagging subscriber during ephemeral events")
	}
}

func TestCriticalQueueIsBoundedAndCloseReportsLoss(t *testing.T) {
	bus := events.NewEventBus()
	sub := bus.Subscribe()
	defer bus.Close()
	finished := make(chan error, 1)
	go func() {
		for i := 0; i < 4096; i++ {
			if err := bus.Publish(events.ModuleStarted{ModuleName: fmt.Sprint(i)}); err != nil {
				finished <- err
				return
			}
		}
		finished <- nil
	}()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("critical publishers should apply backpressure when the bounded queue fills")
		}
	case <-time.After(100 * time.Millisecond):
		// The unread subscription keeps the bounded publisher blocked.
	}
	sub.Close()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("closing a blocked subscription must report delivery failure")
		}
	case <-time.After(time.Second):
		t.Fatal("closing subscription did not unblock publisher")
	}
	if got := sub.DroppedCritical(); got == 0 {
		t.Fatal("closing a lagging subscriber must expose undelivered critical events")
	}
}

func TestCriticalPublishHonorsCancellationAndGracefulShutdownDrains(t *testing.T) {
	bus := events.NewEventBus()
	sub := bus.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bus.PublishContext(ctx, events.ModuleStarted{ModuleName: "cancelled"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled publish returned %v", err)
	}
	sub.Close()
	bus.Close()

	bus = events.NewEventBus()
	sub = bus.Subscribe()
	var received atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range sub.Events() {
			received.Add(1)
		}
	}()
	for i := 0; i < 5000; i++ {
		if err := bus.Publish(events.ModuleStarted{ModuleName: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := bus.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if got := received.Load(); got != 5000 {
		t.Fatalf("shutdown delivered %d/5000 critical events", got)
	}
}

func TestShutdownDeadlineReportsUndeliveredCriticalEvents(t *testing.T) {
	bus := events.NewEventBus()
	sub := bus.Subscribe()
	defer sub.Close()
	for i := 0; i < 1200; i++ {
		if err := bus.Publish(events.ModuleStarted{ModuleName: "blocked"}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := bus.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown error = %v", err)
	}
	if sub.DroppedCritical() == 0 {
		t.Fatal("aborted critical delivery was not counted")
	}
}

func TestComputeVerdict(t *testing.T) {
	if v, _ := events.ComputeVerdict(nil, 0, 0, 0, 0); v != events.VerdictClean {
		t.Errorf("expected CLEAN, got %s", v)
	}
	if v, reason := events.ComputeVerdict(nil, 0, 0, 1, 0); v != events.VerdictClean || reason != "CLEAN, 1 notices to review" {
		t.Errorf("expected CLEAN, 1 notices to review, got %s (%s)", v, reason)
	}
	if v, reason := events.ComputeVerdict(nil, 0, 0, 10, 0); v != events.VerdictClean || reason != "CLEAN, 10 notices to review" {
		t.Errorf("expected CLEAN, 10 notices to review, got %s (%s)", v, reason)
	}
	// With notices threshold enabled
	if v, _ := events.ComputeVerdict(nil, 0, 0, 3, 3); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS when threshold 3 reached, got %s", v)
	}
	if v, _ := events.ComputeVerdict(nil, 0, 1, 0, 0); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS for 1 warning, got %s", v)
	}

	// Alert without high confidence -> capped at SUSPICIOUS
	weakAlert := report.NewFinding("test", report.SeverityAlert, "/path", "weak alert", "Test_Alert")
	if v, reason := events.ComputeVerdict([]report.Finding{weakAlert}, 1, 0, 0, 0); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS for alert without high confidence, got %s (reason: %s)", v, reason)
	}

	// Alert with high confidence -> COMPROMISED
	hcFinding := report.NewFinding("test", report.SeverityAlert, "/path", "reverse shell", "Persistence_Reverse_Shell_Primitive")
	hcFinding.Metadata["high_confidence"] = true
	if v, reason := events.ComputeVerdict([]report.Finding{hcFinding}, 1, 0, 0, 0); v != events.VerdictCompromised {
		t.Errorf("expected COMPROMISED for high-confidence alert, got %s (reason: %s)", v, reason)
	}

	// Alert with structured EvidenceStrength = StrengthDirect but arbitrary rule name
	structuredFinding := report.NewFinding("test", report.SeverityAlert, "/path", "arbitrary threat", "Arbitrary_Threat_XYZ")
	structuredFinding.EvidenceStrength = report.StrengthDirect
	if v, reason := events.ComputeVerdict([]report.Finding{structuredFinding}, 1, 0, 0, 0); v != events.VerdictCompromised {
		t.Errorf("expected COMPROMISED for structured StrengthDirect alert regardless of rule name, got %s (reason: %s)", v, reason)
	}

	// Alert with registered rule having StrengthDirect in registry without substring matching
	directRegisteredFinding := report.NewFinding("test", report.SeverityAlert, "/path", "ransomware locker", "Script_Python_Ransomware_Encryptor")
	if v, reason := events.ComputeVerdict([]report.Finding{directRegisteredFinding}, 1, 0, 0, 0); v != events.VerdictCompromised {
		t.Errorf("expected COMPROMISED for registered StrengthDirect rule, got %s (reason: %s)", v, reason)
	}

	// Alert with registered rule that has StrengthContextual -> stays SUSPICIOUS
	contextualFinding := report.NewFinding("test", report.SeverityAlert, "/etc/config", "world writable config", "Heuristic_World_Writable_In_Etc")
	contextualFinding.EvidenceStrength = report.StrengthContextual
	if v, reason := events.ComputeVerdict([]report.Finding{contextualFinding}, 1, 0, 0, 0); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS for contextual alert, got %s (reason: %s)", v, reason)
	}

	// Regression: Alert with StrengthContextual paired with ConfidenceHigh must yield SUSPICIOUS, not COMPROMISED.
	contextualHighFinding := report.NewFinding("test", report.SeverityAlert, "/path/script.sh", "contextual pattern", "Fake_Contextual_Rule")
	contextualHighFinding.EvidenceStrength = report.StrengthContextual
	contextualHighFinding.Confidence = report.ConfidenceHigh
	contextualHighFinding.Metadata["confidence"] = "high"
	if v, reason := events.ComputeVerdict([]report.Finding{contextualHighFinding}, 1, 0, 0, 0); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS for contextual alert even with ConfidenceHigh, got %s (reason: %s)", v, reason)
	}
}

func TestCoverageStats_DenominatorAndPercentage(t *testing.T) {
	cov := events.CoverageStats{
		FilesScanned:      4000,
		SkippedPermission: 500,
		SkippedOversize:   500,
	}

	if cov.TotalSkipped() != 1000 {
		t.Fatalf("expected TotalSkipped 1000, got %d", cov.TotalSkipped())
	}
	if cov.TotalEligible() != 5000 {
		t.Fatalf("expected TotalEligible 5000, got %d", cov.TotalEligible())
	}
	if pct := cov.CoveragePercentage(); pct != 80.0 {
		t.Fatalf("expected CoveragePercentage 80.0%%, got %.2f%%", pct)
	}

	emptyCov := events.CoverageStats{}
	if pct := emptyCov.CoveragePercentage(); pct != 0.0 {
		t.Fatalf("expected 0.0%% for zero-file empty coverage, got %.2f%%", pct)
	}
}

func TestComputeVerdict_NeutralWarningsPosture(t *testing.T) {
	neutral := []string{"Persistence_Firewall_Unowned_Config", "Persistence_SSH_RC_Exec"}
	warning := func(rule string) report.Finding {
		return report.Finding{
			Module:   "persistence",
			Severity: report.SeverityWarning,
			Path:     "/etc/x",
			Reason:   "contextual deviation",
			RuleName: rule,
		}
	}

	// Lone contextual warnings must NOT force SUSPICIOUS (real hosts carry
	// these routinely — measured 26 of 28 warnings were noise, 2026-11-21).
	findings := []report.Finding{warning("Persistence_Firewall_Unowned_Config")}
	if v, reason := events.ComputeVerdict(findings, 0, 1, 0, 3, nil, neutral); v != events.VerdictClean {
		t.Errorf("expected CLEAN for a single contextual warning, got %s (%s)", v, reason)
	}

	// Many contextual warnings crossing the notices threshold escalate.
	findings = append(findings, warning("Persistence_SSH_RC_Exec"), warning("Persistence_Firewall_Unowned_Config"))
	if v, _ := events.ComputeVerdict(findings, 0, 3, 0, 3, nil, neutral); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS when contextual warnings accumulate past threshold, got %s", v)
	}

	// One strong warning (rule outside the neutral list) escalates at once.
	strong := []report.Finding{warning("Persistence_Reverse_Shell_Primitive")}
	if v, _ := events.ComputeVerdict(strong, 0, 1, 0, 3, nil, neutral); v != events.VerdictSuspicious {
		t.Errorf("expected SUSPICIOUS for a strong warning, got %s", v)
	}
}
