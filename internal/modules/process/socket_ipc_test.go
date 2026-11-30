package process

import (
	"os"
	"path/filepath"
	"testing"

	"aether/internal/config"
	"aether/internal/report"
)

func TestSocketInode(t *testing.T) {
	cases := []struct {
		target string
		want   uint64
		ok     bool
	}{
		{"socket:[10997]", 10997, true},
		{"socket:[0]", 0, true},
		{"/dev/pts/0", 0, false},
		{"pipe:[123]", 0, false},
		{"socket:[notanumber]", 0, false},
		{"socket:[", 0, false},
	}
	for _, tc := range cases {
		got, ok := socketInode(tc.target)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("socketInode(%q) = (%d,%v), want (%d,%v)", tc.target, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLoadUnixSocketInodes(t *testing.T) {
	root := t.TempDir()
	netDir := filepath.Join(root, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	table := "" +
		"Num       RefCount Protocol Flags    Type St Inode Path\n" +
		"00000000: 00000002 00000000 00010000 0001 01  10997 /run/user/1000/bus\n" +
		"00000000: 00000002 00000000 00010000 0001 01  1939006\n" +
		"00000000: 00000003 00000000 00010000 0001 01  0000000 unconnected\n" +
		"garbage line\n"
	if err := os.WriteFile(filepath.Join(netDir, "unix"), []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	inodes, err := LoadUnixSocketInodes(root)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(inodes) != 2 {
		t.Fatalf("expected 2 inodes (zero-inode and malformed rows skipped), got %d: %v", len(inodes), inodes)
	}
	if _, ok := inodes[10997]; !ok {
		t.Errorf("inode 10997 missing")
	}
	if _, ok := inodes[1939006]; !ok {
		t.Errorf("inode 1939006 missing")
	}

	// Unreadable table must surface as an error so callers fail closed.
	if _, err := LoadUnixSocketInodes(filepath.Join(root, "missing")); err == nil {
		t.Errorf("expected error for missing proc root")
	}
}

func reverseShellInfo(comm string, stdout string) *ProcessInfo {
	return &ProcessInfo{
		PID:          4242,
		Comm:         comm,
		Exe:          "/usr/bin/" + comm,
		StdinTarget:  "/dev/pts/3",
		StdoutTarget: stdout,
	}
}

func TestCheckProcessReverseShell_LocalIPCDowngraded(t *testing.T) {
	unix := map[uint64]struct{}{10997: {}}
	cfg := config.NewDefaultConfig()

	sig := CheckProcessReverseShell(reverseShellInfo("bash", "socket:[10997]"), cfg, unix)
	if sig == nil {
		t.Fatalf("expected a signal")
	}
	if sig.RuleName != "Process_Local_IPC_Socket_Stdio" {
		t.Errorf("rule = %q, want Process_Local_IPC_Socket_Stdio", sig.RuleName)
	}
	if sig.Severity != report.SeverityNotice {
		t.Errorf("severity = %v, want NOTICE", sig.Severity)
	}
	if sig.IsStrong {
		t.Errorf("local IPC observation must not be a strong signal")
	}
}

func TestCheckProcessReverseShell_InetSocketStaysAlert(t *testing.T) {
	unix := map[uint64]struct{}{10997: {}}
	cfg := config.NewDefaultConfig()

	sig := CheckProcessReverseShell(reverseShellInfo("bash", "socket:[999999]"), cfg, unix)
	if sig == nil || sig.RuleName != "Process_Interactive_Reverse_Shell" {
		t.Fatalf("expected reverse-shell signal, got %+v", sig)
	}
	if sig.Severity != report.SeverityAlert || sig.Score != 95 {
		t.Errorf("INET redirection must stay ALERT/95, got %v/%d", sig.Severity, sig.Score)
	}
}

func TestCheckProcessReverseShell_FailClosedOnNilTable(t *testing.T) {
	cfg := config.NewDefaultConfig()
	sig := CheckProcessReverseShell(reverseShellInfo("bash", "socket:[10997]"), cfg, nil)
	if sig == nil || sig.RuleName != "Process_Interactive_Reverse_Shell" || sig.Severity != report.SeverityAlert {
		t.Fatalf("nil table must fail closed to the ALERT, got %+v", sig)
	}
}

func TestCheckProcessReverseShell_MixedSocketsStayAlert(t *testing.T) {
	unix := map[uint64]struct{}{10997: {}}
	cfg := config.NewDefaultConfig()
	info := reverseShellInfo("python3", "socket:[10997]")
	info.StdinTarget = "socket:[888888]" // INET on stdin
	sig := CheckProcessReverseShell(info, cfg, unix)
	if sig == nil || sig.RuleName != "Process_Interactive_Reverse_Shell" || sig.Severity != report.SeverityAlert {
		t.Fatalf("one INET descriptor must keep the ALERT, got %+v", sig)
	}
}

func TestCheckProcessReverseShell_PtyStdioUnaffected(t *testing.T) {
	unix := map[uint64]struct{}{10997: {}}
	cfg := config.NewDefaultConfig()
	if sig := CheckProcessReverseShell(reverseShellInfo("bash", "/dev/pts/1"), cfg, unix); sig != nil {
		t.Errorf("pty stdio must not signal, got %+v", sig)
	}
}
