package process_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"aether/internal/config"
	"aether/internal/ioc"
	"aether/internal/modules/process"
)

// syntheticProcessTree creates inert files; the process image is never executed.
func syntheticProcessTree(t *testing.T) (root, procRoot string, content []byte) {
	t.Helper()
	root = t.TempDir()
	procRoot = filepath.Join(root, "proc")
	pidDir := filepath.Join(procRoot, "1001")
	if err := os.MkdirAll(pidDir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	image := filepath.Join(root, "sshd-image")
	content = []byte("synthetic process image; never executed")
	write(image, content)
	write(filepath.Join(pidDir, "comm"), []byte("sshd\n"))
	write(filepath.Join(pidDir, "status"), []byte("Name:\tsshd\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nPPid:\t1\n"))
	write(filepath.Join(pidDir, "stat"), []byte("1001 (sshd) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 100 4096"))
	write(filepath.Join(pidDir, "cmdline"), []byte("sshd\x00"))
	write(filepath.Join(pidDir, "maps"), nil)
	write(filepath.Join(pidDir, "environ"), nil)
	if err := os.Symlink(image, filepath.Join(pidDir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(pidDir, "cwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0755); err != nil {
		t.Fatal(err)
	}
	return root, procRoot, content
}

// A synthetic proc tree verifies hashing and policy precedence without starting
// a target process or executing the fixture executable.
func TestAlertProcessIsHashedAndMaliciousIOCOverridesAllowlist(t *testing.T) {
	root, procRoot, content := syntheticProcessTree(t)
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	feed := filepath.Join(root, "hashes.txt")
	allowlist := filepath.Join(root, "allowlist.txt")
	if err := os.WriteFile(feed, []byte(digest+" # custom_reference\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowlist, []byte(digest+" # conflicting operator trust\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewDefaultConfig()
	engine, err := ioc.NewEngine(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.LoadFile(feed); err != nil {
		t.Fatal(err)
	}
	if err := engine.LoadAllowlist(allowlist); err != nil {
		t.Fatal(err)
	}
	rep := &testFindingReporter{}
	mod := process.NewModuleWithRoots(root, procRoot, engine, nil, nil)
	if err := mod.Run(context.Background(), cfg, rep); err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings() {
		if f.Metadata["hash_match"] == true && f.Hashes["SHA256"] == digest {
			return
		}
	}
	t.Fatalf("alert process lost hashing or malicious IOC: %+v (coverage %+v)", rep.Findings(), mod.Coverage())
}
