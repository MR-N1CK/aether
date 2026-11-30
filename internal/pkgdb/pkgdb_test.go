package pkgdb_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aether/internal/pkgdb"
)

func TestPkgDB_Debian(t *testing.T) {
	root := t.TempDir()

	dpkgInfo := filepath.Join(root, "var/lib/dpkg/info")
	if err := os.MkdirAll(dpkgInfo, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Standard list file
	coreutilsList := filepath.Join(dpkgInfo, "coreutils.list")
	coreutilsContent := `/bin/ls
/bin/cat
/usr/bin/wc
/etc/coreutils.conf
`
	if err := os.WriteFile(coreutilsList, []byte(coreutilsContent), 0644); err != nil {
		t.Fatal(err)
	}

	// 2. Arch-qualified list file: libc6:amd64.list
	libc6List := filepath.Join(dpkgInfo, "libc6:amd64.list")
	libc6Content := `/lib/x86_64-linux-gnu/libc.so.6
/usr/lib/locale
`
	if err := os.WriteFile(libc6List, []byte(libc6Content), 0644); err != nil {
		t.Fatal(err)
	}

	// 3. Diversions
	diversionsPath := filepath.Join(root, "var/lib/dpkg/diversions")
	diversionsContent := `/bin/sh
/bin/sh.distrib
dash
`
	if err := os.WriteFile(diversionsPath, []byte(diversionsContent), 0644); err != nil {
		t.Fatal(err)
	}

	db := pkgdb.New(root)
	if !db.IsAvailable() {
		t.Fatalf("expected db to be available, got status: %s", db.StatusNote())
	}

	// Check coreutils with merged-/usr normalization
	// Looking up /bin/ls or /usr/bin/ls must both return "coreutils"
	if pkg, ok := db.Owner("/bin/ls"); !ok || pkg != "coreutils" {
		t.Errorf("expected /bin/ls -> coreutils, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/ls"); !ok || pkg != "coreutils" {
		t.Errorf("expected /usr/bin/ls -> coreutils, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/wc"); !ok || pkg != "coreutils" {
		t.Errorf("expected /usr/bin/wc -> coreutils, got %q (ok=%v)", pkg, ok)
	}

	// Check arch-qualified package libc6
	if pkg, ok := db.Owner("/lib/x86_64-linux-gnu/libc.so.6"); !ok || pkg != "libc6" {
		t.Errorf("expected libc6, got %q (ok=%v)", pkg, ok)
	}
	// Merged-/usr /usr/lib/...
	if pkg, ok := db.Owner("/usr/lib/x86_64-linux-gnu/libc.so.6"); !ok || pkg != "libc6" {
		t.Errorf("expected merged-/usr /usr/lib/... -> libc6, got %q (ok=%v)", pkg, ok)
	}

	// Check diverted file
	if pkg, ok := db.Owner("/bin/sh"); !ok || pkg != "dash" {
		t.Errorf("expected diversion /bin/sh -> dash, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/sh.distrib"); !ok || pkg != "dash" {
		t.Errorf("expected diversion /usr/bin/sh.distrib -> dash, got %q (ok=%v)", pkg, ok)
	}

	// Unowned path
	if pkg, ok := db.Owner("/usr/local/bin/custom"); ok {
		t.Errorf("expected unowned path to return false, got %q", pkg)
	}
}

func TestPkgDB_Pacman(t *testing.T) {
	root := t.TempDir()

	pacmanLocal := filepath.Join(root, "var/lib/pacman/local/systemd-255.4-1")
	if err := os.MkdirAll(pacmanLocal, 0755); err != nil {
		t.Fatal(err)
	}

	filesPath := filepath.Join(pacmanLocal, "files")
	filesContent := `%FILES%
usr/
usr/bin/
usr/bin/systemctl
usr/lib/systemd/system/
usr/lib/systemd/system/systemd-journald.service
`
	if err := os.WriteFile(filesPath, []byte(filesContent), 0644); err != nil {
		t.Fatal(err)
	}

	db := pkgdb.New(root)
	if !db.IsAvailable() {
		t.Fatalf("expected pacman db to be available, got status: %s", db.StatusNote())
	}

	if pkg, ok := db.Owner("/usr/bin/systemctl"); !ok || pkg != "systemd" {
		t.Errorf("expected /usr/bin/systemctl -> systemd, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/bin/systemctl"); !ok || pkg != "systemd" {
		t.Errorf("expected /bin/systemctl -> systemd (merged-/usr), got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/lib/systemd/system/systemd-journald.service"); !ok || pkg != "systemd" {
		t.Errorf("expected unit file -> systemd, got %q (ok=%v)", pkg, ok)
	}
}

func TestPkgDB_Alpine(t *testing.T) {
	root := t.TempDir()

	apkDir := filepath.Join(root, "lib/apk/db")
	if err := os.MkdirAll(apkDir, 0755); err != nil {
		t.Fatal(err)
	}

	installedContent := `C:Q1dummychecksum
P:busybox
V:1.36.1-r0
A:x86_64
S:977792
T:Size optimized toolbox
F:bin
R:busybox
a:uid=0 gid=0 mode=04755
R:sh
F:usr/bin
R:wc

C:Q1dummycurl
P:curl
V:8.5.0-r0
F:usr/bin
R:curl
`
	if err := os.WriteFile(filepath.Join(apkDir, "installed"), []byte(installedContent), 0644); err != nil {
		t.Fatal(err)
	}

	db := pkgdb.New(root)
	if !db.IsAvailable() {
		t.Fatalf("expected Alpine db to be available, got status: %s", db.StatusNote())
	}

	if pkg, ok := db.Owner("/bin/busybox"); !ok || pkg != "busybox" {
		t.Errorf("expected /bin/busybox -> busybox, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/busybox"); !ok || pkg != "busybox" {
		t.Errorf("expected /usr/bin/busybox -> busybox (merged-/usr), got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/bin/sh"); !ok || pkg != "busybox" {
		t.Errorf("expected /bin/sh -> busybox, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/wc"); !ok || pkg != "busybox" {
		t.Errorf("expected /usr/bin/wc -> busybox, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/curl"); !ok || pkg != "curl" {
		t.Errorf("expected /usr/bin/curl -> curl, got %q (ok=%v)", pkg, ok)
	}
	if pkg, ok := db.Owner("/usr/bin/unknown"); ok {
		t.Errorf("expected unknown binary to return false, got %q", pkg)
	}
}

func TestPkgDB_RPMGracefulDegradation(t *testing.T) {
	root := t.TempDir()

	rpmDir := filepath.Join(root, "var/lib/rpm")
	if err := os.MkdirAll(rpmDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Garbage bytes in an rpmdb candidate file: the loader must fail loudly
	// (status note), keep the DB unavailable, and never panic.
	_ = os.WriteFile(filepath.Join(rpmDir, "rpmdb.sqlite"), []byte("not actually a database"), 0644)

	db := pkgdb.New(root)
	if db.IsAvailable() {
		t.Fatalf("expected RPM db to be unavailable for a corrupt rpmdb file")
	}
	note := db.StatusNote()
	if !strings.Contains(note, "Failed to open RPM database") {
		t.Errorf("expected a loud open-failure note, got: %s", note)
	}
}

func TestPkgDB_RealSystemRoot(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/info"); os.IsNotExist(err) {
		t.Skip("skipping real system root test: /var/lib/dpkg/info does not exist on this host")
	}

	db := pkgdb.New("")
	if !db.IsAvailable() {
		t.Fatalf("expected real system root pkgdb to be available, got status: %s", db.StatusNote())
	}

	// Test standard system paths
	testPaths := []string{"/bin/bash", "/bin/sh", "/usr/bin/dpkg", "/bin/ls"}
	foundAny := false
	for _, p := range testPaths {
		if pkg, ok := db.Owner(p); ok {
			foundAny = true
			t.Logf("verified ownership on real host: %s -> %s", p, pkg)
			break
		}
	}
	if !foundAny {
		t.Errorf("expected at least one standard system file to be owned by an installed package")
	}
}

func TestPkgDB_VerifyDigest(t *testing.T) {
	root := t.TempDir()

	dpkgInfo := filepath.Join(root, "var/lib/dpkg/info")
	if err := os.MkdirAll(dpkgInfo, 0755); err != nil {
		t.Fatal(err)
	}

	// Create list file
	coreutilsList := filepath.Join(dpkgInfo, "coreutils.list")
	coreutilsContent := `/bin/ls
/usr/bin/wc
/etc/coreutils.conf
`
	if err := os.WriteFile(coreutilsList, []byte(coreutilsContent), 0644); err != nil {
		t.Fatal(err)
	}

	// Create md5sums file (format: 32-char hex md5, two spaces, path relative to root without leading slash)
	coreutilsMd5sums := filepath.Join(dpkgInfo, "coreutils.md5sums")
	md5Content := `d41d8cd98f00b204e9800998ecf8427e  bin/ls
0123456789abcdef0123456789abcdef  usr/bin/wc
`
	if err := os.WriteFile(coreutilsMd5sums, []byte(md5Content), 0644); err != nil {
		t.Fatal(err)
	}

	db := pkgdb.New(root)
	if !db.IsAvailable() {
		t.Fatalf("expected db to be available, got status: %s", db.StatusNote())
	}

	// 1. Exact match
	match, expected, hasDigest := db.VerifyDigest("/bin/ls", "d41d8cd98f00b204e9800998ecf8427e")
	if !hasDigest || !match || expected != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Errorf("expected match for /bin/ls, got match=%v, expected=%q, hasDigest=%v", match, expected, hasDigest)
	}

	// 2. Merged-/usr resolution match (/bin/ls -> /usr/bin/ls)
	match, expected, hasDigest = db.VerifyDigest("/usr/bin/ls", "d41d8cd98f00b204e9800998ecf8427e")
	if !hasDigest || !match || expected != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Errorf("expected match for /usr/bin/ls, got match=%v, expected=%q, hasDigest=%v", match, expected, hasDigest)
	}

	// 3. Case insensitivity
	match, expected, hasDigest = db.VerifyDigest("/bin/ls", "D41D8CD98F00B204E9800998ECF8427E")
	if !hasDigest || !match {
		t.Errorf("expected case-insensitive match for /bin/ls, got match=%v, hasDigest=%v", match, hasDigest)
	}

	// 4. Mismatch (trojaned binary)
	match, expected, hasDigest = db.VerifyDigest("/bin/ls", "deadbeefdeadbeefdeadbeefdeadbeef")
	if !hasDigest || match || expected != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Errorf("expected mismatch for /bin/ls, got match=%v, expected=%q, hasDigest=%v", match, expected, hasDigest)
	}

	// 5. Owned file but no digest recorded in .md5sums (e.g. config file)
	match, expected, hasDigest = db.VerifyDigest("/etc/coreutils.conf", "d41d8cd98f00b204e9800998ecf8427e")
	if hasDigest || !match || expected != "" {
		t.Errorf("expected hasDigest=false for file without digest entry, got match=%v, expected=%q, hasDigest=%v", match, expected, hasDigest)
	}

	// 6. Unknown file
	match, expected, hasDigest = db.VerifyDigest("/usr/local/bin/custom", "d41d8cd98f00b204e9800998ecf8427e")
	if hasDigest || !match || expected != "" {
		t.Errorf("expected hasDigest=false for unknown file, got match=%v, expected=%q, hasDigest=%v", match, expected, hasDigest)
	}
}

func TestShouldStoreDigest(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/usr/bin/ls", true},
		{"/bin/ls", true}, // legacy path, isSystemBinaryPath accepts it (NormalizePath runs before)
		{"/usr/lib/x86_64-linux-gnu/libc.so.6", true},
		{"/usr/libexec/postfix/smtpd", true},
		{"/boot/vmlinuz-6.8.0", true},
		{"/boot/initrd.img-6.8.0", true},
		// /usr/share is NOT resident-stored (memory-bound on large distros);
		// it is covered by the lazy per-package digest fallback in VerifyDigest.
		{"/usr/share/pkgtools/install.sh", false},
		{"/usr/share/perl/5.36/warnings.pm", false},
		{"/usr/share/applications/firefox.desktop", false},
		{"/usr/share/doc/coreutils/README", false},
		{"/usr/share/man/man1/ls.1.gz", false},
		{"/etc/nginx/nginx.conf", false}, // admin-edited conffiles must never digest-alert
		{"/etc/passwd", false},
		{"/opt/vendor/tool", false},
		{"/home/user/tool", false},
		{"/var/tmp/drop", false},
	}
	for _, tc := range cases {
		if got := pkgdb.ShouldStoreDigest(tc.path); got != tc.want {
			t.Errorf("ShouldStoreDigest(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestPkgDB_DigestBudgetCap(t *testing.T) {
	root := t.TempDir()

	dpkgInfo := filepath.Join(root, "var/lib/dpkg/info")
	if err := os.MkdirAll(dpkgInfo, 0755); err != nil {
		t.Fatal(err)
	}

	// Feed the loader more digest entries than maxDigestEntries (400000) and
	// verify storage stops exactly at the cap through the public API.
	var b strings.Builder
	const overCap = 400500
	for i := 0; i < overCap; i++ {
		fmt.Fprintf(&b, "d41d8cd98f00b204e9800998ecf8427e  usr/lib/data/file%07d\n", i)
	}
	if err := os.WriteFile(filepath.Join(dpkgInfo, "bulk.list"), []byte("/usr/lib/data\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dpkgInfo, "bulk.md5sums"), []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}

	db := pkgdb.New(root)
	if !db.IsAvailable() {
		t.Fatalf("expected db to be available, got status: %s", db.StatusNote())
	}

	// Entries within the cap are stored
	if _, _, has := db.VerifyDigest("/usr/lib/data/file0000000", "d41d8cd98f00b204e9800998ecf8427e"); !has {
		t.Fatal("expected first digest entry to be stored")
	}
	if _, _, has := db.VerifyDigest("/usr/lib/data/file0399999", "d41d8cd98f00b204e9800998ecf8427e"); !has {
		t.Fatal("expected last in-budget digest entry to be stored")
	}
	// Entries beyond the cap are dropped
	if _, _, has := db.VerifyDigest("/usr/lib/data/file0400000", "d41d8cd98f00b204e9800998ecf8427e"); has {
		t.Errorf("expected digest entry beyond the %d-entry budget to be dropped", 400000)
	}
}

// TestPkgDB_LazyShareDigest verifies the lazy per-package digest fallback:
// /usr/share package files are not resident-stored, but VerifyDigest resolves
// them on demand from the owning package's .md5sums file.
func TestPkgDB_LazyShareDigest(t *testing.T) {
	root := t.TempDir()

	dpkgInfo := filepath.Join(root, "var/lib/dpkg/info")
	if err := os.MkdirAll(dpkgInfo, 0755); err != nil {
		t.Fatal(err)
	}

	sharePkgList := filepath.Join(dpkgInfo, "sharetools.list")
	if err := os.WriteFile(sharePkgList, []byte("/usr/share/sharetools/tool.sh\n/usr/bin/sharetools-bin\n"), 0644); err != nil {
		t.Fatal(err)
	}
	shareMd5 := filepath.Join(dpkgInfo, "sharetools.md5sums")
	toolDigest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	binDigest := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := os.WriteFile(shareMd5, []byte(toolDigest+"  usr/share/sharetools/tool.sh\n"+binDigest+"  usr/bin/sharetools-bin\n"), 0644); err != nil {
		t.Fatal(err)
	}

	db := pkgdb.New(root)
	if !db.IsAvailable() {
		t.Fatalf("expected db to be available, got status: %s", db.StatusNote())
	}

	// 1. System-binary path: resident digest, exact match
	match, expected, hasDigest := db.VerifyDigest("/usr/bin/sharetools-bin", binDigest)
	if !hasDigest || !match || expected != binDigest {
		t.Errorf("expected resident match for /usr/bin/sharetools-bin, got match=%v expected=%q hasDigest=%v", match, expected, hasDigest)
	}

	// 2. /usr/share path: lazy digest, exact match despite not being resident-stored
	match, expected, hasDigest = db.VerifyDigest("/usr/share/sharetools/tool.sh", toolDigest)
	if !hasDigest || !match || expected != toolDigest {
		t.Errorf("expected lazy match for /usr/share/sharetools/tool.sh, got match=%v expected=%q hasDigest=%v", match, expected, hasDigest)
	}

	// 3. /usr/share path: mismatch (trojaned package script) detected via lazy lookup
	match, _, hasDigest = db.VerifyDigest("/usr/share/sharetools/tool.sh", "ffffffffffffffffffffffffffffffff")
	if !hasDigest || match {
		t.Errorf("expected lazy mismatch detection for trojaned /usr/share script, got match=%v hasDigest=%v", match, hasDigest)
	}

	// 4. Unowned /usr/share path: no digest recorded anywhere -> hasDigest=false
	// (match defaults to true: absence of a recorded digest is not tampering evidence)
	_, _, hasDigest = db.VerifyDigest("/usr/share/unowned/payload.sh", "ffffffffffffffffffffffffffffffff")
	if hasDigest {
		t.Errorf("expected hasDigest=false for unowned /usr/share path, got %v", hasDigest)
	}
}
