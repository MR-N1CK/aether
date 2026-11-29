package report_test

import (
	"testing"

	"aether/internal/report"
)

func TestSeverityOrdering(t *testing.T) {
	levels := []report.Severity{report.SeverityInfo, report.SeverityNotice, report.SeverityWarning, report.SeverityAlert}
	for i := 1; i < len(levels); i++ {
		if report.SeverityRank(levels[i]) <= report.SeverityRank(levels[i-1]) {
			t.Fatalf("incorrect ordering: %s must outrank %s", levels[i], levels[i-1])
		}
	}
}

func TestExactHashOverridesContextSuppression(t *testing.T) {
	for _, path := range []string{"/tmp/readme.txt", "/usr/lib/pkg/tests/test_payload.py", "/opt/vendor/payload", "/home/user/.bash_history"} {
		t.Run(path, func(t *testing.T) {
			f := report.NewFinding("ioc", report.SeverityAlert, path, "Exact reference hash matched", "custom_reference")
			f.Metadata["hash_match"] = true
			f.Metadata["pentest_tool_path"] = true
			if got := report.DetermineVerdict(&f, nil, false, false, false, nil); got != report.VerdictMalicious {
				t.Fatalf("hash evidence suppressed: %s (%s)", got, f.ConfidenceRationale)
			}
		})
	}
}

func TestExecutableDocumentationCannotHidePayload(t *testing.T) {
	f := report.NewFinding("filesystem", report.SeverityAlert, "/tmp/readme.txt", "interactive reverse shell", "Script_Reverse_Shell_Interactive")
	if got := report.DetermineVerdict(&f, nil, true, true, false, nil); got != report.VerdictMalicious {
		t.Fatalf("executable extension suppressed evidence: %s", got)
	}
}

func TestCorroboratedVendorFindingRetainsStrength(t *testing.T) {
	f := report.NewFinding("filesystem", report.SeverityWarning, "/opt/vendor/payload", "Suspicious payload with independent persistence evidence", "Script_Download_And_Execute")
	if got := report.DetermineVerdict(&f, nil, true, false, false, []string{"persistence:/etc/cron.d/payload"}); got != report.VerdictMalicious {
		t.Fatalf("vendor context discarded corroboration: %s", got)
	}
}

func TestUnverifiedDocumentationRemainsReviewable(t *testing.T) {
	f := report.NewFinding("filesystem", report.SeverityAlert, "/home/user/readme.txt", "interactive reverse shell", "Script_Reverse_Shell_Interactive")
	if got := report.DetermineVerdict(&f, nil, false, false, false, nil); got != report.VerdictSuspicious {
		t.Fatalf("unverified direct content became %s", got)
	}
}

type digestPkgDB struct {
	mockPkgDB
	expected string
}

func (d *digestPkgDB) VerifyDigestSHA256(path, actual string) (bool, string, bool) {
	return actual == d.expected, d.expected, d.expected != ""
}

func TestPackageStatusRequiresObservedDigest(t *testing.T) {
	for _, tc := range []struct{ name, actual, expected, status string }{
		{"ownership only", "", "known", "owned_unverified"},
		{"missing reference", "actual", "", "owned_unverified"},
		{"digest verified", "known", "known", "verified_package"},
		{"digest mismatch", "actual", "known", "modified_package"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &digestPkgDB{mockPkgDB: mockPkgDB{owners: map[string]string{"/usr/bin/tool": "tool"}}, expected: tc.expected}
			f := report.NewFinding("filesystem", report.SeverityWarning, "/usr/bin/tool", "contextual anomaly", "unregistered")
			f.Hashes["SHA256"] = tc.actual
			report.DetermineVerdict(&f, db, true, false, false, nil)
			if f.EvidenceRecord.PackageStatus != tc.status {
				t.Fatalf("got %s, want %s", f.EvidenceRecord.PackageStatus, tc.status)
			}
		})
	}
}
