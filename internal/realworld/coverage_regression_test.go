package realworld_test

import (
	"strings"
	"testing"

	"aether/internal/events"
	"aether/internal/realworld"
)

func TestIncompleteCoverageCannotProduceSafeAssessment(t *testing.T) {
	cases := []struct {
		name string
		scan events.ScanFinished
	}{
		{"hash only", events.ScanFinished{FilesScanned: 1, Coverage: events.CoverageStats{FilesScanned: 1, HashedOversize: 1}}},
		{"timeout", events.ScanFinished{FilesScanned: 1, Coverage: events.CoverageStats{SkippedTimeout: 1}}},
		{"read error", events.ScanFinished{FilesScanned: 1, Coverage: events.CoverageStats{SkippedError: 1}}},
		{"rules failed", events.ScanFinished{FilesScanned: 1, YARACoverage: &events.YARACoverageStats{RulesFailed: 1}}},
		{"signature scan failed", events.ScanFinished{FilesScanned: 1, YARACoverage: &events.YARACoverageStats{SkippedError: 1}}},
		{"module failed", events.ScanFinished{FilesScanned: 1, ModulesNotRun: []string{"users (failed)"}}},
		{"unexplained partial", events.ScanFinished{FilesScanned: 1, Partial: true}},
		{"no targets", events.ScanFinished{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ass := realworld.NewAssessmentSynthesizer().SynthesizeFromScan(nil, tc.scan)
			if ass.Posture != realworld.PostureLimitedVisibility || len(ass.VisibilityGaps) == 0 {
				t.Fatalf("incomplete inspection misrepresented: %+v", ass)
			}
			for _, action := range ass.NextActions {
				if strings.Contains(action.Command, "sudo") {
					t.Fatal("non-permission limit incorrectly presented as requiring sudo")
				}
			}
		})
	}
}

func TestOfflineNotApplicableIsNotCollectorFailure(t *testing.T) {
	ass := realworld.NewAssessmentSynthesizer().SynthesizeFromScan(nil, events.ScanFinished{
		FilesScanned: 1, ModulesNotRun: []string{"process (not applicable in offline mode)"},
	})
	if ass.Posture != realworld.PostureSafe {
		t.Fatalf("offline inapplicability treated as failed collection: %s", ass.Posture)
	}
}
