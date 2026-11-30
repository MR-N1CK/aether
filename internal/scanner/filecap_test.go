package scanner_test

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"aether/internal/config"
	"aether/internal/report"
	"aether/internal/scanner"
)

// capXattrV2 builds a synthetic 20-byte v2 security.capability xattr payload.
func capXattrV2(permittedLow uint32, effective bool) []byte {
	b := make([]byte, 20)
	magic := uint32(0x02000000)
	if effective {
		magic |= 0x00000001
	}
	put := func(off int, v uint32) {
		b[off] = byte(v)
		b[off+1] = byte(v >> 8)
		b[off+2] = byte(v >> 16)
		b[off+3] = byte(v >> 24)
	}
	put(0, magic) // magic_etc
	put(4, permittedLow)
	put(8, 0) // inheritable[0]
	put(12, 0)
	put(16, 0) // inheritable[1]
	return b
}

func setCapXattr(t *testing.T, path string, xattr []byte) {
	t.Helper()
	if err := unix.Setxattr(path, "security.capability", xattr, 0); err != nil {
		t.Fatalf("Setxattr failed on %s: %v", path, err)
	}
}

func openForFileCap(t *testing.T, path string) *os.File {
	t.Helper()
	fd, err := scanner.OpenRegularReadOnly(path, 1<<20)
	if err != nil {
		t.Fatalf("safeopen failed on %s: %v", path, err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	return fd.File
}

// TestCheckFileCapabilities_Matrix covers the severity matrix of the file
// capability detector using synthetic xattrs on real files. Writing the
// security.* xattr namespace requires CAP_SYS_ADMIN/root, so the privileged
// cases skip gracefully on unprivileged hosts — the decoder is still validated
// on such hosts by TestCheckFileCapabilities_RealSystemBinary.
func TestCheckFileCapabilities_Matrix(t *testing.T) {
	cfg := config.NewDefaultConfig()
	dir := t.TempDir() // under /tmp -> volatile

	writeExec := func(t *testing.T, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte{0x7f, 'E', 'L', 'F'}, 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Runs everywhere: no xattr at all -> nil
	p8 := writeExec(t, "no_cap")
	m8 := scanner.CheckFileCapabilities(p8, openForFileCap(t, p8), 0755, nil, cfg)
	if m8 != nil {
		t.Errorf("expected nil for file without capability xattr, got: %+v", m8)
	}

	// Privilege probe: synthetic security.capability writes need CAP_SYS_ADMIN/root
	probe := writeExec(t, "probe_cap")
	if err := unix.Setxattr(probe, "security.capability", capXattrV2(0, false), 0); err != nil {
		t.Skipf("synthetic capability writes require root/CAP_SYS_ADMIN (%v); decoder covered by real-binary cross-check", err)
	}

	// 1. Executable with cap_net_raw in a volatile dir -> ALERT regardless of caps
	p1 := writeExec(t, "volatile_cap")
	setCapXattr(t, p1, capXattrV2(1<<13, true)) // CAP_NET_RAW
	m1 := scanner.CheckFileCapabilities(p1, openForFileCap(t, p1), 0755, nil, cfg)
	if m1 == nil || m1.Name != "Heuristic_File_Capability_Volatile" {
		t.Errorf("expected Heuristic_File_Capability_Volatile for temp filecap, got: %+v", m1)
	}

	// 2. Dangerous capability (cap_sys_admin) on unowned exec at a non-volatile path -> WARNING
	p2 := writeExec(t, "dangerous_cap")
	setCapXattr(t, p2, capXattrV2(1<<21, true)) // CAP_SYS_ADMIN
	m2 := scanner.CheckFileCapabilities("/opt/app/bin/tool", openForFileCap(t, p2), 0755, nil, cfg)
	if m2 == nil || m2.Name != "Heuristic_File_Capability_Dangerous" {
		t.Errorf("expected Heuristic_File_Capability_Dangerous for unowned cap_sys_admin, got: %+v", m2)
	}
	if m2 != nil && m2.Severity != report.SeverityWarning {
		t.Errorf("expected WARNING for dangerous capability, got %s", m2.Severity)
	}

	// 3. Benign capability (cap_net_raw) on unowned exec at a non-volatile path -> NOTICE
	p3 := writeExec(t, "benign_cap")
	setCapXattr(t, p3, capXattrV2(1<<13, true))
	m3 := scanner.CheckFileCapabilities("/opt/app/bin/probe", openForFileCap(t, p3), 0755, nil, cfg)
	if m3 == nil || m3.Name != "Heuristic_File_Capability_Present" {
		t.Errorf("expected Heuristic_File_Capability_Present for benign capability, got: %+v", m3)
	}

	// 4. Non-effective dangerous capability -> downgraded to Present/NOTICE (inert set)
	p4 := writeExec(t, "ineffective_cap")
	setCapXattr(t, p4, capXattrV2(1<<21, false))
	m4 := scanner.CheckFileCapabilities("/opt/app/bin/legacy", openForFileCap(t, p4), 0755, nil, cfg)
	if m4 == nil || m4.Name != "Heuristic_File_Capability_Present" {
		t.Errorf("expected Heuristic_File_Capability_Present for non-effective dangerous cap, got: %+v", m4)
	}

	// 5. Package-owned executable -> nil (ping/dumpcap ship cap_net_raw legitimately)
	p5 := writeExec(t, "pkg_cap")
	setCapXattr(t, p5, capXattrV2(1<<13, true))
	mockDB := &mockTestPkgDB{owned: map[string]string{"/usr/bin/ping": "iputils-ping"}}
	m5 := scanner.CheckFileCapabilities("/usr/bin/ping", openForFileCap(t, p5), 0755, mockDB, cfg)
	if m5 != nil {
		t.Errorf("expected nil for package-owned capability, got: %+v", m5)
	}

	// 6. Non-executable file with capability -> nil (caps only apply at exec)
	p6 := writeExec(t, "nonexec_cap")
	if err := os.Chmod(p6, 0644); err != nil {
		t.Fatal(err)
	}
	setCapXattr(t, p6, capXattrV2(1<<21, true))
	m6 := scanner.CheckFileCapabilities(p6, openForFileCap(t, p6), 0644, nil, cfg)
	if m6 != nil {
		t.Errorf("expected nil for non-executable filecap, got: %+v", m6)
	}

	// 7. Malformed xattr (truncated) -> nil, never panic
	p7 := writeExec(t, "malformed_cap")
	setCapXattr(t, p7, []byte{0x01, 0x00, 0x00})
	m7 := scanner.CheckFileCapabilities(p7, openForFileCap(t, p7), 0755, nil, cfg)
	if m7 != nil {
		t.Errorf("expected nil for malformed xattr, got: %+v", m7)
	}
}

// TestCheckFileCapabilities_RealSystemBinary cross-validates the detector against
// a real setcap'd system binary (skip when the host does not ship one).
func TestCheckFileCapabilities_RealSystemBinary(t *testing.T) {
	const fping = "/usr/bin/fping"
	if _, err := os.Stat(fping); err != nil {
		t.Skip("no setcap'd fping on this host; empirical cross-check unavailable")
	}
	_, err := unix.Getxattr(fping, "security.capability", nil)
	if err != nil {
		t.Skipf("fping has no capability xattr: %v", err)
	}
	fd, err := scanner.OpenRegularReadOnly(fping, 1<<20)
	if err != nil {
		t.Skipf("cannot open %s read-only: %v", fping, err)
	}
	defer fd.Close()
	cfg := config.NewDefaultConfig()
	// Unowned view: benign cap_net_raw must render as Present/NOTICE (the ALERT
	// volatile branch is covered by the matrix test).
	m := scanner.CheckFileCapabilities(fping, fd.File, 0755, nil, cfg)
	if m == nil {
		t.Fatal("expected a finding for a real capability-bearing system binary")
	}
	if m.Name != "Heuristic_File_Capability_Present" {
		t.Errorf("expected Present/NOTICE for cap_net_raw system binary, got: %+v", m)
	}
}
