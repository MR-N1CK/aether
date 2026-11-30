package realworld_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aether/internal/events"
	"aether/internal/realworld"
)

// ValidationSummaryReport aggregates real-world validation run profiles, metrics, and quality gates.
type ValidationSummaryReport struct {
	Summary struct {
		TotalProfilesEvaluated      int       `json:"total_profiles_evaluated"`
		CompliantProfiles           int       `json:"compliant_profiles"`
		PassRatePercent             float64   `json:"pass_rate_percent"`
		IsolationVerified           *bool     `json:"isolation_verified"`
		ForensicSafetyVerified      *bool     `json:"forensic_safety_verified"`
		Determinism10RunsPassed     *bool     `json:"determinism_10_runs_passed"`
		Explainability100PctPassed  *bool     `json:"explainability_100pct_passed"`
		RuntimeRaceStressIterations *int      `json:"runtime_race_stress_iterations"`
		RuntimeRacePanics           *int      `json:"runtime_race_panics"`
		ScaleMaxThroughputFPS       *float64  `json:"scale_max_throughput_fps"`
		ScalePeakMemoryMB           *float64  `json:"scale_peak_memory_mb"`
		MemoryBudgetMet             *bool     `json:"memory_budget_met"`
		Timestamp                   time.Time `json:"timestamp"`
	} `json:"summary"`
	Runs []realworld.RealWorldValidationRun `json:"runs"`
}

func TestGenerateValidationSummary(t *testing.T) {
	profilesDir := findTestProfilesDir(t)

	profiles := []string{
		realworld.ProfileDesktopStandard,
		realworld.ProfileServerWeb,
		realworld.ProfileServerMinimal,
		realworld.ProfileUpgradedPending,
		realworld.ProfileWorkstationPentest,
		realworld.ProfileWorkstationDev,
		realworld.ProfileContainerHost,
		realworld.ProfilePackageMixed,
		realworld.ProfilePrivilegeRestricted,
	}

	report := ValidationSummaryReport{}
	report.Summary.TotalProfilesEvaluated = len(profiles)
	// Null means not measured by this profile run. Dedicated safety, race,
	// determinism, and scale tests must supply their own evidence.
	report.Summary.Timestamp = time.Now().UTC()

	compliantCount := 0

	for i, pID := range profiles {
		profileDir := filepath.Join(profilesDir, pID)
		var sf events.ScanFinished
		tracker := realworld.NewMemoryTracker(time.Millisecond)
		tracker.Start()
		_, _, assessment, compliance := runProfileAudit(t, profileDir, &sf)
		peak := tracker.Stop()

		if compliance.Compliant {
			compliantCount++
		}

		run := realworld.RealWorldValidationRun{
			RunID:     fmt.Sprintf("VAL-RUN-%03d-%s", i+1, pID),
			Timestamp: time.Now().UTC(), ProfileID: pID,
			IsElevated:           os.Geteuid() == 0,
			FilesInspected:       sf.FilesScanned,
			PeakMemoryMB:         peak.RSSMB,
			Duration:             realworld.FromScanFinished(sf, 0),
			Assessment:           assessment,
			ManifestCompliance:   compliance.Compliant,
			ComplianceViolations: compliance.Violations,
		}
		if sf.ProcessCoverage != nil {
			run.ProcessesInspected = sf.ProcessCoverage.Inspected
		}
		if sf.NetworkCoverage != nil {
			run.SocketsInspected = sf.NetworkCoverage.SocketsInspected
		}
		if sf.TotalDuration > 0 {
			run.ThroughputFilesPerSec = float64(sf.FilesScanned) / sf.TotalDuration.Seconds()
		}

		report.Runs = append(report.Runs, run)
	}

	report.Summary.CompliantProfiles = compliantCount
	if len(profiles) > 0 {
		report.Summary.PassRatePercent = float64(compliantCount) / float64(len(profiles)) * 100.0
	}

	// Test execution never rewrites the repository's historical report.
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out := os.Getenv("AETHER_VALIDATION_REPORT")
	if out == "" {
		out = filepath.Join(t.TempDir(), "validation_summary.json")
	}
	if err := os.WriteFile(out, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Measured profile report: %s (%d/%d compliant); unmeasured checks are null", out, compliantCount, len(profiles))
}
