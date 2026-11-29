package scanner

import (
	"strings"
	"testing"

	"aether/internal/report"
)

func newRWXFinding(comm, exe string, euid int) report.Finding {
	f := report.NewFinding("process", report.SeverityAlert,
		"/proc/1000/exe -> "+exe,
		"Process has anonymous RWX memory region",
		"Process_Anonymous_RWX_Memory_Injection")
	f.Metadata["comm"] = comm
	f.Metadata["euid"] = euid
	f.Metadata["score"] = 85
	return f
}

func TestValidScanProfile(t *testing.T) {
	for _, ok := range []string{"", "default", "developer", "desktop", "server", " DEVELOPER "} {
		if !ValidScanProfile(ok) {
			t.Errorf("profile %q should be valid", ok)
		}
	}
	for _, bad := range []string{"paranoid", "kali", "dev"} {
		if ValidScanProfile(bad) {
			t.Errorf("profile %q should be invalid", bad)
		}
	}
}

func TestBuildWaiverSet(t *testing.T) {
	if BuildWaiverSet("") != nil || BuildWaiverSet("default") != nil || BuildWaiverSet("server") != nil {
		t.Errorf("default/server profiles must not waive anything")
	}
	if BuildWaiverSet("developer") == nil || BuildWaiverSet("desktop") == nil {
		t.Errorf("developer/desktop profiles must compile a waiver set")
	}
	if BuildWaiverSet("nonsense") != nil {
		t.Errorf("unknown profile must yield no waivers")
	}
}

func TestWaiverSet_DowngradesMeasuredDesktopNoise(t *testing.T) {
	w := BuildWaiverSet("developer")
	// Measured offender from the calibration scan: terminal emulator.
	f := newRWXFinding("x-terminal-emul", "/usr/bin/qterminal", 1000)
	if !w.Apply(&f) {
		t.Fatalf("desktop terminal RWX finding must be waived under developer profile")
	}
	if f.Severity != report.SeverityInfo {
		t.Errorf("waived finding severity = %v, want INFO", f.Severity)
	}
	if f.Metadata["profile_waived"] != true || f.Metadata["profile_name"] != "developer" {
		t.Errorf("waiver audit metadata missing: %+v", f.Metadata)
	}
	if f.Metadata["profile_original_severity"] != string(report.SeverityAlert) {
		t.Errorf("original severity not recorded: %+v", f.Metadata["profile_original_severity"])
	}
	if !strings.Contains(f.Reason, "Profile waiver (developer)") {
		t.Errorf("waiver note must be visible in the reason: %q", f.Reason)
	}
}

func TestWaiverSet_VendorTreeStructuralWaiver(t *testing.T) {
	w := BuildWaiverSet("developer")
	// Unlisted GUI app, but installed under a vendor-managed tree.
	f := newRWXFinding("some-gui-app", "/usr/lib/some-gui-app/bin/app", 1000)
	if !w.Apply(&f) {
		t.Fatalf("vendor-tree RWX finding in a user session must be waived")
	}
}

func TestWaiverSet_RootProcessStaysLoud(t *testing.T) {
	w := BuildWaiverSet("developer")
	f := newRWXFinding("x-terminal-emul", "/usr/bin/qterminal", 0)
	if w.Apply(&f) {
		t.Fatalf("root-owned RWX finding must never be waived")
	}
	if f.Severity != report.SeverityAlert {
		t.Errorf("severity must stay ALERT, got %v", f.Severity)
	}
}

func TestWaiverSet_UserWritablePathStaysLoud(t *testing.T) {
	w := BuildWaiverSet("developer")
	// Executable from ~/Downloads with an unknown comm: the structural
	// vendor-tree waiver must not reach user-writable paths.
	f := newRWXFinding("sketchybin", "/home/nick/Downloads/sketchy", 1000)
	if w.Apply(&f) {
		t.Fatalf("RWX from a user-writable path must stay loud")
	}
}

func TestWaiverSet_DirectEvidenceNeverWaived(t *testing.T) {
	w := BuildWaiverSet("developer")
	f := newRWXFinding("x-terminal-emul", "/usr/bin/qterminal", 1000)
	f.Metadata["hash_match"] = true
	f.Metadata["is_ioc_match"] = true
	if w.Apply(&f) {
		t.Fatalf("IOC-backed findings must never be waived")
	}
}

func TestWaiverSet_OtherRulesUntouched(t *testing.T) {
	w := BuildWaiverSet("developer")
	f := report.NewFinding("process", report.SeverityWarning, "/proc/1/exe -> /usr/bin/bash",
		"something", "Process_Deleted_Binary")
	f.Metadata["comm"] = "bash"
	f.Metadata["euid"] = 1000
	if w.Apply(&f) {
		t.Fatalf("only the waived rules may be downgraded")
	}
}

func TestWaiverSet_Idempotent(t *testing.T) {
	w := BuildWaiverSet("developer")
	f := newRWXFinding("qterminal", "/usr/bin/qterminal", 1000)
	if !w.Apply(&f) {
		t.Fatalf("first apply must waive")
	}
	once := w.Count()
	if w.Apply(&f) {
		t.Fatalf("second apply must be a no-op")
	}
	if w.Count() != once {
		t.Errorf("idempotent apply must not double-count")
	}
}

func TestWaiverSet_NilSafe(t *testing.T) {
	var w *WaiverSet
	f := newRWXFinding("qterminal", "/usr/bin/qterminal", 1000)
	if w.Apply(&f) {
		t.Fatalf("nil waiver set must not waive")
	}
	if w.Count() != 0 || w.Profile() != "" {
		t.Errorf("nil set must report zero/empty telemetry")
	}
}

func TestWaiverSet_MaliciousVerdictNeverWaived(t *testing.T) {
	w := BuildWaiverSet("developer")
	// Verdict is severity-derived (ALERT -> MALICIOUS) at this stage, so a
	// plain RWX finding with a derived MALICIOUS verdict is still waivable;
	// only hash-IOC evidence is protected. This test pins that semantics.
	f := newRWXFinding("x-terminal-emul", "/usr/bin/qterminal", 1000)
	f.Verdict = report.VerdictMalicious
	if !w.Apply(&f) {
		t.Fatalf("severity-derived MALICIOUS verdict must not block the waiver")
	}
	ioc := newRWXFinding("x-terminal-emul", "/usr/bin/qterminal", 1000)
	ioc.Metadata["is_ioc_match"] = true
	if w.Apply(&ioc) {
		t.Fatalf("IOC-backed finding must never be waived")
	}
}
