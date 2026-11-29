package process_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"aether/internal/config"
	"aether/internal/events"
	"aether/internal/modules/process"
	"aether/internal/report"
)

func TestCheckDeletedExe(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. Package upgrade under /usr -> NOTICE
	infoPkg := &process.ProcessInfo{
		PID: 101,
		Exe: "/usr/bin/bash (deleted)",
	}
	sigPkg := process.CheckDeletedExe(infoPkg, cfg)
	if sigPkg == nil {
		t.Fatalf("expected signal for deleted package binary")
	}
	if sigPkg.Severity != report.SeverityNotice {
		t.Errorf("expected NOTICE severity for /usr deleted binary, got %s", sigPkg.Severity)
	}
	if sigPkg.Score != 25 {
		t.Errorf("expected score 25, got %d", sigPkg.Score)
	}

	// 2. Deleted under /tmp -> ALERT (85)
	infoTemp := &process.ProcessInfo{
		PID: 102,
		Exe: "/tmp/evil_miner (deleted)",
	}
	sigTemp := process.CheckDeletedExe(infoTemp, cfg)
	if sigTemp == nil {
		t.Fatalf("expected signal for deleted temp binary")
	}
	if sigTemp.Severity != report.SeverityAlert {
		t.Errorf("expected ALERT severity for /tmp deleted binary, got %s", sigTemp.Severity)
	}
	if sigTemp.Score != 85 {
		t.Errorf("expected score 85, got %d", sigTemp.Score)
	}

	// 3. Regular non-deleted binary -> nil
	infoRegular := &process.ProcessInfo{
		PID: 103,
		Exe: "/usr/bin/bash",
	}
	if sig := process.CheckDeletedExe(infoRegular, cfg); sig != nil {
		t.Errorf("expected nil for non-deleted binary, got %+v", sig)
	}
}

func TestCompositeProcessFindingPreservesHashIOC(t *testing.T) {
	info := &process.ProcessInfo{PID: 1001, Comm: "worker", Exe: "/opt/worker"}
	f := process.ConsolidateProcessSignals([]*process.ProcessSignal{
		{RuleName: "Process_System_Daemon_Masquerade", Reason: "unexpected executable location", Score: 55, Severity: report.SeverityWarning},
		{RuleName: "custom_reference", Reason: "exact hash reference", Score: 100, Severity: report.SeverityAlert, IsIOCMatch: true},
	}, info, false)
	if f == nil || f.Verdict != report.VerdictMalicious || f.EvidenceStrength != report.StrengthDirect {
		t.Fatalf("exact hash evidence lost from composite finding: %+v", f)
	}
	if verdict, _ := events.ComputeVerdict([]report.Finding{*f}, 1, 0, 0, 5); verdict != events.VerdictCompromised {
		t.Fatalf("composite exact hash evidence lost from scan verdict: %s", verdict)
	}
}

func TestCheckFilelessExecution(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. Plain JIT mapping: anonymous mapping (empty pathname or [anon:...]) must NOT be flagged!
	infoJIT := &process.ProcessInfo{
		PID: 201,
		Maps: []process.MapEntry{
			{StartAddr: 0x1000, EndAddr: 0x2000, Perms: "rwxp", Pathname: ""},
			{StartAddr: 0x2000, EndAddr: 0x3000, Perms: "r-xp", Pathname: "[anon:v8-jit]"},
			{StartAddr: 0x3000, EndAddr: 0x4000, Perms: "rw-p", Pathname: "[heap]"},
		},
	}
	if sigs := process.CheckFilelessExecution(infoJIT, cfg); len(sigs) != 0 {
		t.Errorf("plain JIT mapping should NOT be flagged, got %+v", sigs)
	}

	// 2. memfd mapping with unreadable memory -> records coverage gap instead of speculative finding
	infoMemfd := &process.ProcessInfo{
		PID: 202,
		Maps: []process.MapEntry{
			{StartAddr: 0x1000, EndAddr: 0x2000, Perms: "r-xp", Pathname: "memfd:malware (deleted)"},
		},
	}
	sigsMemfd := process.CheckFilelessExecution(infoMemfd, cfg)
	if len(sigsMemfd) != 0 {
		t.Fatalf("expected no signals (coverage gap) for unreadable memfd mapping, got %+v", sigsMemfd)
	}
	if len(infoMemfd.CoverageGaps) == 0 {
		t.Fatalf("expected coverage gap recorded for unreadable memfd mapping")
	}

	// 3. Multi-mapping fixture: two mappings with the same memfd inode (deduped)
	// Using current process PID and /proc/self/exe inode to test ELF header recognition
	var stat unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/exe", os.Getpid()), &stat); err == nil {
		infoMulti := &process.ProcessInfo{
			PID:     os.Getpid(),
			ExeStat: &stat,
			Maps: []process.MapEntry{
				{StartAddr: 0x400000, EndAddr: 0x401000, Perms: "r-xp", Pathname: "memfd:payload (deleted)", Inode: stat.Ino},
				{StartAddr: 0x500000, EndAddr: 0x501000, Perms: "r-xp", Pathname: "memfd:payload (deleted)", Inode: stat.Ino}, // same inode -> deduplicated
			},
		}
		sigsMulti := process.CheckFilelessExecution(infoMulti, cfg)
		if len(sigsMulti) != 1 {
			t.Errorf("expected exactly 1 signal due to inode deduplication, got %d (%+v)", len(sigsMulti), sigsMulti)
		} else if sigsMulti[0].RuleName != "Process_Fileless_Memory_ELF" {
			t.Errorf("expected Process_Fileless_Memory_ELF, got %s", sigsMulti[0].RuleName)
		}
	}
}

func TestCheckMasquerading(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. Real kernel thread: [kworker/0:0] with empty exe -> NOT flagged
	kthread := &process.ProcessInfo{
		PID:  2,
		Comm: "[kworker/0:0]",
		Exe:  "",
	}
	if sig := process.CheckMasquerading(kthread, cfg); sig != nil {
		t.Errorf("real kernel thread should NOT be flagged, got %+v", sig)
	}

	// 2. Userland process masquerading as [kworker/0:0] with non-empty exe -> WARNING (60)
	fakeKthread := &process.ProcessInfo{
		PID:  301,
		Comm: "[kworker/0:0]",
		Exe:  "/tmp/malware",
	}
	sigKthread := process.CheckMasquerading(fakeKthread, cfg)
	if sigKthread == nil {
		t.Fatalf("expected signal for masquerading kernel thread")
	}
	if sigKthread.Score != 60 || sigKthread.Severity != report.SeverityWarning {
		t.Errorf("expected WARNING score 60, got score %d severity %s", sigKthread.Score, sigKthread.Severity)
	}

	// 3. Fake sshd in /tmp -> WARNING (60)
	fakeSSHD := &process.ProcessInfo{
		PID:  302,
		Comm: "sshd",
		Exe:  "/tmp/sshd",
	}
	sigSSHD := process.CheckMasquerading(fakeSSHD, cfg)
	if sigSSHD == nil {
		t.Fatalf("expected signal for masquerading system daemon")
	}
	if sigSSHD.Score != 60 {
		t.Errorf("expected score 60 for fake sshd, got %d", sigSSHD.Score)
	}

	// 4. Legitimate sshd in /usr/sbin/sshd -> NOT flagged
	realSSHD := &process.ProcessInfo{
		PID:  303,
		Comm: "sshd",
		Exe:  "/usr/sbin/sshd",
	}
	if sig := process.CheckMasquerading(realSSHD, cfg); sig != nil {
		t.Errorf("legitimate sshd should NOT be flagged, got %+v", sig)
	}
}

func TestCheckRootWritableExe(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. Root process (Euid 0) with binary in /tmp -> WARNING (70)
	rootTemp := &process.ProcessInfo{
		PID:  401,
		Euid: 0,
		Exe:  "/tmp/service",
	}
	sigRoot := process.CheckRootWritableExe(rootTemp, cfg)
	if sigRoot == nil {
		t.Fatalf("expected signal for root process with exe in /tmp")
	}
	if sigRoot.Score != 70 || sigRoot.Severity != report.SeverityWarning {
		t.Errorf("expected score 70 WARNING, got %d %s", sigRoot.Score, sigRoot.Severity)
	}

	// 2. Non-root process in /tmp -> nil from CheckRootWritableExe
	nonRootTemp := &process.ProcessInfo{
		PID:  402,
		Euid: 1000,
		Exe:  "/tmp/my_app",
	}
	if sig := process.CheckRootWritableExe(nonRootTemp, cfg); sig != nil {
		t.Errorf("non-root process should not trigger CheckRootWritableExe, got %+v", sig)
	}
}

func TestContainerNamespaceScoreReduction(t *testing.T) {
	cfg := config.NewDefaultConfig()

	signals := []*process.ProcessSignal{
		{
			RuleName:    "Process_Exe_Or_Cwd_In_Temp",
			Reason:      "Process operating in temporary directory",
			Score:       55,
			Severity:    report.SeverityWarning,
			IsPathBased: true,
		},
	}

	info := &process.ProcessInfo{
		PID:   501,
		MntNs: "mnt:[4026532888]",
	}

	selfMntNs := "mnt:[4026531840]"
	isContainer := process.ApplyContainerScoreAdjustment(signals, info, selfMntNs, cfg.Scan.ContainerScoreReduction)
	if !isContainer {
		t.Fatalf("expected isContainer to be true")
	}

	// 55 - 20 = 35 (below 50, so severity drops to NOTICE)
	if signals[0].Score != 35 {
		t.Errorf("expected container reduced score 35, got %d", signals[0].Score)
	}
	if signals[0].Severity != report.SeverityNotice {
		t.Errorf("expected container reduced severity NOTICE, got %s", signals[0].Severity)
	}
}

func TestHiddenPIDTwoPassFiltering(t *testing.T) {
	// Candidate 100: transient in pass 1, but visible in readdir pass 2 -> FILTERED OUT
	// Candidate 200: transient in pass 1, vanished by pass 2 -> FILTERED OUT
	// Candidate 300: missing in pass 1 AND missing in pass 2 AND active in stat -> CONFIRMED
	discrepantPass1 := []int{100, 200, 300}
	readdirPass2 := map[int]bool{
		100: true, // Now in readdir
		400: true,
	}

	isPIDActivePass2 := func(pid int) bool {
		// 200 is dead/exited; 300 is still active
		return pid == 300
	}

	confirmed := process.FilterTwoPassDiscrepancies(discrepantPass1, readdirPass2, isPIDActivePass2)
	if len(confirmed) != 1 || confirmed[0] != 300 {
		t.Fatalf("expected only PID 300 confirmed, got %v", confirmed)
	}
}

func TestDetectHidepid(t *testing.T) {
	mountinfoWithHidepid := `22 1 0:20 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw,hidepid=2`
	tmpFile, err := os.CreateTemp(t.TempDir(), "mountinfo*")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer tmpFile.Close()
	_, _ = tmpFile.WriteString(mountinfoWithHidepid)

	hasHidepid, reason := process.DetectHidepid(tmpFile.Name())
	if !hasHidepid {
		t.Errorf("expected hidepid to be detected")
	}
	if reason == "" {
		t.Errorf("expected non-empty reason")
	}

	mountinfoStandard := `22 1 0:20 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw`
	tmpFile2, err := os.CreateTemp(t.TempDir(), "mountinfo_clean*")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer tmpFile2.Close()
	_, _ = tmpFile2.WriteString(mountinfoStandard)

	hasHidepid2, _ := process.DetectHidepid(tmpFile2.Name())
	if hasHidepid2 {
		t.Errorf("expected standard mountinfo NOT to trigger hidepid")
	}
}

func TestVanishingProcess(t *testing.T) {
	// A non-existent PID must return ErrProcessVanished
	_, err := process.ReadProcessInfo(99999999)
	if err != process.ErrProcessVanished {
		t.Errorf("expected ErrProcessVanished for non-existent PID, got %v", err)
	}
}

func TestRealProcessTempAndDeletedExecution(t *testing.T) {
	// Copy /bin/sleep to t.TempDir()
	srcSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep binary not found on system, skipping live execution test")
	}
	// BusyBox systems (Alpine): /bin/sleep is a symlink to the multi-call
	// busybox binary, which dispatches applets by argv[0]. A copy named
	// anything else exits instantly with "applet not found", leaving a zombie
	// whose procfs cannot support the detection chain under test.
	if resolved, linkErr := filepath.EvalSymlinks(srcSleep); linkErr == nil &&
		strings.HasSuffix(resolved, "/busybox") {
		t.Skip("sleep is a BusyBox applet: copied multi-call binaries exit on argv[0] dispatch (Alpine/musl containers)")
	}

	tempDir := t.TempDir()
	tempSleep := filepath.Join(tempDir, "aether_test_sleep")

	srcData, err := os.ReadFile(srcSleep)
	if err != nil {
		t.Fatalf("failed to read sleep binary: %v", err)
	}
	if err := os.WriteFile(tempSleep, srcData, 0755); err != nil {
		t.Fatalf("failed to write temp sleep binary: %v", err)
	}

	// 1. Launch tempSleep
	cmd := exec.Command(tempSleep, "5")
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start test process: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	pid := cmd.Process.Pid
	time.Sleep(50 * time.Millisecond) // Give procfs time to register

	// Read process info
	info, err := process.ReadProcessInfo(pid)
	if err != nil {
		t.Fatalf("failed to read procfs for started process %d: %v", pid, err)
	}

	cfg := config.NewDefaultConfig()

	// Assert temp-dir execution detection
	sigTemp := process.CheckExeOrCwdInTemp(info, cfg)
	if sigTemp == nil {
		t.Errorf("expected CheckExeOrCwdInTemp to detect process running from %s", tempDir)
	} else if sigTemp.Score != 55 {
		t.Errorf("expected score 55, got %d", sigTemp.Score)
	}

	// 2. Unlink the running binary while it executes
	if err := os.Remove(tempSleep); err != nil {
		t.Fatalf("failed to unlink running binary: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	// Re-read process info
	infoDeleted, err := process.ReadProcessInfo(pid)
	if err != nil {
		t.Fatalf("failed to re-read procfs after unlinking: %v", err)
	}

	// Assert deleted detection
	sigDeleted := process.CheckDeletedExe(infoDeleted, cfg)
	if sigDeleted == nil {
		t.Errorf("expected CheckDeletedExe to detect unlinked process binary")
	} else if sigDeleted.Severity != report.SeverityAlert {
		t.Errorf("expected ALERT for deleted binary in /tmp, got %s", sigDeleted.Severity)
	}

	// Test signal consolidation & tiered escalation:
	// Strong + Weak = WARNING (raised score, capped below ALERT)
	var signals []*process.ProcessSignal
	if sigTemp != nil {
		signals = append(signals, sigTemp)
	}
	if sigDeleted != nil {
		signals = append(signals, sigDeleted)
	}

	finding := process.ConsolidateProcessSignals(signals, infoDeleted, false)
	if finding == nil {
		t.Fatalf("expected consolidated finding")
	}
	if finding.Severity != report.SeverityWarning {
		t.Errorf("strong + weak signals MUST NOT escalate to ALERT, expected WARNING, got %s", finding.Severity)
	}
	if finding.Metadata["score"].(int) < 100 {
		t.Errorf("expected raised score >= 100, got %v", finding.Metadata["score"])
	}

	// Strong + Strong = ALERT!
	strongSignals := []*process.ProcessSignal{
		sigDeleted, // Strong (85)
		{
			RuleName: "Process_Kernel_Thread_Masquerade",
			Reason:   "masquerading as kernel thread",
			Score:    60,
			IsStrong: true,
		},
	}
	strongFinding := process.ConsolidateProcessSignals(strongSignals, infoDeleted, false)
	if strongFinding == nil {
		t.Fatalf("expected consolidated finding for strong+strong")
	}
	if strongFinding.Severity != report.SeverityAlert {
		t.Errorf("strong + strong signals MUST escalate to ALERT, got %s", strongFinding.Severity)
	}
}

func TestProcessModuleRun(t *testing.T) {
	cfg := config.NewDefaultConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep, err := report.NewConcurrentReporter("")
	if err != nil {
		t.Fatalf("failed to create reporter: %v", err)
	}
	defer rep.Close()

	mod := process.NewModule(nil, nil, nil)
	if mod.Name() != "process" {
		t.Errorf("expected module name 'process', got %s", mod.Name())
	}

	err = mod.Run(ctx, cfg, rep)
	if err != nil {
		t.Fatalf("process module run returned error: %v", err)
	}

	cov := mod.Coverage()
	if cov.Inspected == 0 && cov.Limited == 0 {
		t.Errorf("expected inspected or limited processes > 0, got inspected=%d limited=%d", cov.Inspected, cov.Limited)
	}
}

func TestProcess_KernelThreadAndZombieDetection(t *testing.T) {
	// 1. Real kernel thread stat string: flags field contains 0x00200000 (2129984 = 0x208040)
	kthreadStat := "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 3 0 0 20 0 1 0 4 0 0"
	infoKThread := &process.ProcessInfo{PID: 2}
	process.ParseStatString(kthreadStat, infoKThread)
	if !process.IsKernelThread(infoKThread) {
		t.Errorf("expected PF_KTHREAD to be identified as kernel thread")
	}

	// 2. Fallback PPid == 2 kernel thread
	infoFallback := &process.ProcessInfo{PID: 99, PPid: 2}
	if !process.IsKernelThread(infoFallback) {
		t.Errorf("expected PPid 2 with empty exe/cmdline to be identified as kernel thread")
	}

	// 3. Zombie process: State: Z in status
	zombieStatus := "Name:\tdefunct_proc\nState:\tZ (zombie)\nTgid:\t1234\nPid:\t1234\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
	infoZombie := &process.ProcessInfo{PID: 1234}
	process.ParseStatusString(zombieStatus, infoZombie)
	if !infoZombie.IsZombie {
		t.Fatalf("expected IsZombie to be true for State: Z")
	}
	if process.IsKernelThread(infoZombie) {
		t.Errorf("zombie process must NEVER be counted as a kernel thread")
	}
}

func TestCheckDeletedExe_ReplacedOnDisk(t *testing.T) {
	cfg := config.NewDefaultConfig()
	cfg.Scan.TempDirs = []string{"/custom/temp_dir"}
	tmpDir := t.TempDir()

	// 1. Outside temp dirs: binary was replaced on disk with a new file
	binPath := filepath.Join(tmpDir, "zed-editor")
	if err := os.WriteFile(binPath, []byte("version 1"), 0755); err != nil {
		t.Fatal(err)
	}

	var st1 unix.Stat_t
	if err := unix.Stat(binPath, &st1); err != nil {
		t.Fatal(err)
	}

	// Remove old binary and create new version.
	// On some filesystems (OverlayFS inside containers, occasionally ext4)
	// the recreated file can reuse the deleted file's inode number, making
	// "replaced on disk" unobservable via inode identity. Retry until the
	// inode differs so the classifier is exercised where detection is
	// possible; skip where the filesystem deterministically reuses inodes.
	var st2 unix.Stat_t
	replaced := false
	for attempt := 0; attempt < 8; attempt++ {
		_ = os.Remove(binPath)
		if err := os.WriteFile(binPath, []byte(fmt.Sprintf("version 2 new content %d", attempt)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := unix.Stat(binPath, &st2); err != nil {
			t.Fatal(err)
		}
		if st2.Ino != st1.Ino {
			replaced = true
			break
		}
	}
	if !replaced {
		t.Skip("filesystem reuses inode numbers across replace at the same path (OverlayFS); replaced-on-disk classification is not observable here")
	}

	info := &process.ProcessInfo{
		PID:     0, // Will fallback to host path in statInProcessNamespace
		Exe:     binPath + " (deleted)",
		ExeStat: &st1,
	}

	sig := process.CheckDeletedExe(info, cfg)
	if sig == nil {
		t.Fatalf("expected signal for replaced binary")
	}
	if sig.RuleName != "Process_Deleted_Binary_Replaced" {
		t.Errorf("expected Process_Deleted_Binary_Replaced, got %s", sig.RuleName)
	}
	if sig.Severity != report.SeverityNotice {
		t.Errorf("expected NOTICE severity for replaced binary, got %s", sig.Severity)
	}
	if sig.Score != 25 {
		t.Errorf("expected score 25, got %d", sig.Score)
	}
	if !strings.Contains(sig.Reason, "binary was replaced on disk") {
		t.Errorf("expected reason to mention 'binary was replaced on disk', got: %s", sig.Reason)
	}

	// 2. Temp directory: NEVER downgrades even if replaced on disk
	cfgTemp := config.NewDefaultConfig()
	cfgTemp.Scan.TempDirs = []string{tmpDir}

	sigTempReplaced := process.CheckDeletedExe(info, cfgTemp)
	if sigTempReplaced == nil {
		t.Fatalf("expected signal for temp replaced binary")
	}
	if sigTempReplaced.RuleName != "Process_Deleted_Binary_Suspicious_Location" {
		t.Errorf("temp binary must NEVER downgrade on replace, got rule %s", sigTempReplaced.RuleName)
	}
	if sigTempReplaced.Score != 85 || sigTempReplaced.Severity != report.SeverityAlert {
		t.Errorf("expected score 85 and ALERT severity for temp binary, got %d %s", sigTempReplaced.Score, sigTempReplaced.Severity)
	}
	if !sigTempReplaced.IsStrong {
		t.Errorf("temp deleted binary must have IsStrong=true")
	}
}

func TestCheckDeletedExe_Locations(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. Package directories (/opt) -> NOTICE
	infoOpt := &process.ProcessInfo{
		PID: 901,
		Exe: "/opt/vendor/app/bin/worker (deleted)",
	}
	sigOpt := process.CheckDeletedExe(infoOpt, cfg)
	if sigOpt == nil || sigOpt.RuleName != "Process_Deleted_Binary_Package_Upgrade" {
		t.Fatalf("expected Process_Deleted_Binary_Package_Upgrade for /opt, got %+v", sigOpt)
	}
	if sigOpt.Severity != report.SeverityNotice {
		t.Errorf("expected NOTICE for /opt, got %s", sigOpt.Severity)
	}

	// 2. App-managed under /home (.local/share, .local/*.app, .cache, snap, flatpak, AppImage) -> NOTICE
	testCasesAppManaged := []string{
		"/home/user/.local/share/app/bin/tool (deleted)",
		"/home/user/.local/zed.app/libexec/zed-editor (deleted)",
		"/home/user/.cache/myapp/bin/runner (deleted)",
		"/home/user/snap/mytool/current/bin/app (deleted)",
		"/home/user/.local/share/flatpak/app/bin (deleted)",
		"/home/user/Applications/AppImage-tool (deleted)",
	}
	for _, tc := range testCasesAppManaged {
		info := &process.ProcessInfo{PID: 902, Exe: tc}
		sig := process.CheckDeletedExe(info, cfg)
		if sig == nil || sig.RuleName != "Process_Deleted_Binary_App_Managed" {
			t.Errorf("expected Process_Deleted_Binary_App_Managed for %s, got %+v", tc, sig)
		} else if sig.Severity != report.SeverityNotice {
			t.Errorf("expected NOTICE for %s, got %s", tc, sig.Severity)
		}
	}

	// 3. User home non-app-managed -> WARNING (60)
	infoHome := &process.ProcessInfo{
		PID: 903,
		Exe: "/home/user/my_custom_script (deleted)",
	}
	sigHome := process.CheckDeletedExe(infoHome, cfg)
	if sigHome == nil || sigHome.RuleName != "Process_Deleted_Binary_Home" {
		t.Fatalf("expected Process_Deleted_Binary_Home, got %+v", sigHome)
	}
	if sigHome.Severity != report.SeverityWarning || sigHome.Score != 60 {
		t.Errorf("expected WARNING score 60 for user home deleted binary, got %s %d", sigHome.Severity, sigHome.Score)
	}

	// 4. Other location outside package dirs, home, and temp -> WARNING (55)
	infoOther := &process.ProcessInfo{
		PID: 904,
		Exe: "/srv/custom_service/bin/daemon (deleted)",
	}
	sigOther := process.CheckDeletedExe(infoOther, cfg)
	if sigOther == nil || sigOther.RuleName != "Process_Deleted_Binary" {
		t.Fatalf("expected Process_Deleted_Binary, got %+v", sigOther)
	}
	if sigOther.Severity != report.SeverityWarning || sigOther.Score != 55 {
		t.Errorf("expected WARNING score 55 for other location, got %s %d", sigOther.Severity, sigOther.Score)
	}
	if !strings.Contains(sigOther.Reason, "/srv/custom_service/bin/daemon") {
		t.Errorf("expected reason to name actual location, got: %s", sigOther.Reason)
	}
}

func TestProcess_CoverageAndTimings(t *testing.T) {
	cfg := config.NewDefaultConfig()
	root, procRoot, _ := syntheticProcessTree(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rep, err := report.NewConcurrentReporter("")
	if err != nil {
		t.Fatalf("failed to create reporter: %v", err)
	}
	defer rep.Close()

	mod := process.NewModuleWithRoots(root, procRoot, nil, nil, nil)
	err = mod.Run(ctx, cfg, rep)
	if err != nil {
		t.Fatalf("process module run returned error: %v", err)
	}

	cov := mod.Coverage()
	if cov.DurationBreakdown == nil {
		t.Fatal("expected DurationBreakdown to be non-nil")
	}
	if cov.DurationBreakdown.Total == 0 {
		t.Errorf("expected non-zero Total duration")
	}
	if cov.Inspected != 1 || cov.Limited != 0 || cov.SkippedPermission != 0 || cov.SkippedVanished != 0 {
		t.Errorf("expected one fully inspected snapshot process, got %+v", cov)
	}
}

func TestProcess_GroupingKeyAndReasonFormatting(t *testing.T) {
	info1 := &process.ProcessInfo{
		PID:   1001,
		Exe:   "/opt/app/worker",
		MntNs: "mnt:[4026531840]",
	}
	info2 := &process.ProcessInfo{
		PID:   1002,
		Exe:   "/opt/app/worker",
		MntNs: "mnt:[4026531840]",
	}
	info3 := &process.ProcessInfo{
		PID:   1003,
		Exe:   "/opt/app/worker",
		MntNs: "mnt:[4026532999]", // Different mount namespace (container)
	}

	sig := &process.ProcessSignal{
		RuleName: "Process_Deleted_Binary_Package_Upgrade",
		Reason:   "Process binary was deleted from /opt/app/worker",
		Score:    25,
		Severity: report.SeverityNotice,
	}

	f1 := process.ConsolidateProcessSignals([]*process.ProcessSignal{sig}, info1, false)
	f2 := process.ConsolidateProcessSignals([]*process.ProcessSignal{sig}, info2, false)
	f3 := process.ConsolidateProcessSignals([]*process.ProcessSignal{sig}, info3, true)

	if f1 == nil || f2 == nil || f3 == nil {
		t.Fatalf("expected findings from ConsolidateProcessSignals")
	}

	type processGroupKey struct {
		ruleName string
		exePath  string
		mntNs    string
	}
	type groupedFinding struct {
		finding report.Finding
		pids    []int
	}

	groups := make(map[processGroupKey]*groupedFinding)
	for _, item := range []struct {
		f    *report.Finding
		info *process.ProcessInfo
	}{
		{f1, info1},
		{f2, info2},
		{f3, info3},
	} {
		key := processGroupKey{
			ruleName: item.f.RuleName,
			exePath:  item.info.Exe,
			mntNs:    item.info.MntNs,
		}
		if g, ok := groups[key]; ok {
			g.pids = append(g.pids, item.info.PID)
		} else {
			groups[key] = &groupedFinding{
				finding: *item.f,
				pids:    []int{item.info.PID},
			}
		}
	}

	if len(groups) != 2 {
		t.Fatalf("expected 2 groups (host vs container mntNs), got %d", len(groups))
	}

	hostKey := processGroupKey{ruleName: "Process_Deleted_Binary_Package_Upgrade", exePath: "/opt/app/worker", mntNs: "mnt:[4026531840]"}
	hostGroup := groups[hostKey]
	if hostGroup == nil {
		t.Fatalf("expected host group")
	}
	if len(hostGroup.pids) != 2 {
		t.Errorf("expected 2 PIDs in host group, got %d", len(hostGroup.pids))
	}

	containerKey := processGroupKey{ruleName: "Process_Deleted_Binary_Package_Upgrade", exePath: "/opt/app/worker", mntNs: "mnt:[4026532999]"}
	containerGroup := groups[containerKey]
	if containerGroup == nil {
		t.Fatalf("expected container group")
	}
	if len(containerGroup.pids) != 1 {
		t.Errorf("expected 1 PID in container group, got %d", len(containerGroup.pids))
	}
}

type testFindingReporter struct {
	findings []report.Finding
}

func (r *testFindingReporter) Report(f report.Finding) {
	r.findings = append(r.findings, f)
}
func (r *testFindingReporter) Findings() []report.Finding         { return r.findings }
func (r *testFindingReporter) Summary() (int, int, int, int, int) { return 0, 0, 0, 0, 0 }
func (r *testFindingReporter) Close() error                       { return nil }

func TestProcessModule_SelfPIDExclusion(t *testing.T) {
	mod := process.NewModule(nil, nil, nil)
	cfg := config.NewDefaultConfig()
	rep := &testFindingReporter{}

	ctx := context.Background()
	if err := mod.Run(ctx, cfg, rep); err != nil {
		t.Fatalf("module run failed: %v", err)
	}

	selfPID := os.Getpid()
	for _, f := range rep.findings {
		if pidVal, ok := f.Metadata["pid"].(int); ok && pidVal == selfPID {
			t.Errorf("self PID %d was emitted in process findings: %+v", selfPID, f)
		}
		if pidsVal, ok := f.Metadata["pids"].([]int); ok {
			for _, p := range pidsVal {
				if p == selfPID {
					t.Errorf("self PID %d was included in grouped process findings: %+v", selfPID, f)
				}
			}
		}
	}
}

func TestConsolidateProcessSignals_RuleSeverities(t *testing.T) {
	sig1 := &process.ProcessSignal{
		RuleName: "Process_Deleted_Binary_Home",
		Reason:   "deleted from home",
		Score:    60,
		Severity: report.SeverityWarning,
	}
	sig2 := &process.ProcessSignal{
		RuleName: "Process_Root_NonRoot_Owned_Exe",
		Reason:   "non-root owner",
		Score:    20,
		Severity: report.SeverityNotice,
	}

	info := &process.ProcessInfo{
		PID:  99999,
		Exe:  "/home/user/app (deleted)",
		Comm: "app",
	}

	f := process.ConsolidateProcessSignals([]*process.ProcessSignal{sig1, sig2}, info, false)
	if f == nil {
		t.Fatalf("expected non-nil finding")
	}

	ruleSevs, ok := f.Metadata["rule_severities"].(map[string]string)
	if !ok {
		t.Fatalf("expected rule_severities map in metadata, got %+v", f.Metadata["rule_severities"])
	}

	if ruleSevs["Process_Deleted_Binary_Home"] != "WARNING" {
		t.Errorf("expected WARNING for Process_Deleted_Binary_Home, got %s", ruleSevs["Process_Deleted_Binary_Home"])
	}
	if ruleSevs["Process_Root_NonRoot_Owned_Exe"] != "NOTICE" {
		t.Errorf("expected NOTICE for Process_Root_NonRoot_Owned_Exe, got %s", ruleSevs["Process_Root_NonRoot_Owned_Exe"])
	}
}

func TestCheckProcessReverseShell(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. Bash shell with stdin/stdout redirected to socket -> ALERT
	infoRev := &process.ProcessInfo{
		PID:          1337,
		Comm:         "bash",
		Exe:          "/usr/bin/bash",
		StdinTarget:  "socket:[45678]",
		StdoutTarget: "socket:[45678]",
	}
	sigRev := process.CheckProcessReverseShell(infoRev, cfg, nil)
	if sigRev == nil {
		t.Fatalf("expected signal for reverse shell")
	}
	if sigRev.Severity != report.SeverityAlert {
		t.Errorf("expected ALERT severity, got %v", sigRev.Severity)
	}
	if sigRev.Score != 95 {
		t.Errorf("expected score 95, got %d", sigRev.Score)
	}
	if sigRev.RuleName != "Process_Interactive_Reverse_Shell" {
		t.Errorf("expected rule Process_Interactive_Reverse_Shell, got %s", sigRev.RuleName)
	}

	// 2. Python process with stdout redirected to socket -> ALERT
	infoPy := &process.ProcessInfo{
		PID:          1338,
		Comm:         "python3",
		Exe:          "/usr/bin/python3",
		StdoutTarget: "socket:[45679]",
	}
	sigPy := process.CheckProcessReverseShell(infoPy, cfg, nil)
	if sigPy == nil {
		t.Fatalf("expected signal for python reverse shell")
	}
	if sigPy.Severity != report.SeverityAlert {
		t.Errorf("expected ALERT severity, got %v", sigPy.Severity)
	}

	// 3. Normal interactive shell with tty -> nil
	infoBenign := &process.ProcessInfo{
		PID:          1339,
		Comm:         "bash",
		Exe:          "/usr/bin/bash",
		StdinTarget:  "/dev/pts/1",
		StdoutTarget: "/dev/pts/1",
	}
	if sig := process.CheckProcessReverseShell(infoBenign, cfg, nil); sig != nil {
		t.Errorf("expected nil for benign shell, got %+v", sig)
	}

	// 4. Non-shell process with socket (e.g. nginx) -> nil
	infoNginx := &process.ProcessInfo{
		PID:          1340,
		Comm:         "nginx",
		Exe:          "/usr/sbin/nginx",
		StdinTarget:  "socket:[45680]",
		StdoutTarget: "socket:[45680]",
	}
	if sig := process.CheckProcessReverseShell(infoNginx, cfg, nil); sig != nil {
		t.Errorf("expected nil for non-shell process, got %+v", sig)
	}
}

func TestCheckContainerCapabilities(t *testing.T) {
	cfg := config.NewDefaultConfig()
	selfMntNs := "mnt:[4026531840]"
	containerMntNs := "mnt:[4026532888]"

	// 1. Container process with CAP_SYS_ADMIN (bit 21: 1 << 21 = 0x200000) -> WARNING
	infoPriv := &process.ProcessInfo{
		PID:    2001,
		Comm:   "dockerd_payload",
		MntNs:  containerMntNs,
		CapEff: uint64(1 << 21),
	}
	sigPriv := process.CheckContainerCapabilities(infoPriv, selfMntNs, cfg)
	if sigPriv == nil {
		t.Fatalf("expected signal for privileged container process")
	}
	if sigPriv.Severity != report.SeverityWarning {
		t.Errorf("expected WARNING severity, got %v", sigPriv.Severity)
	}
	if sigPriv.Score != 75 {
		t.Errorf("expected score 75, got %d", sigPriv.Score)
	}
	if sigPriv.RuleName != "Container_Dangerous_Capability_Overprivilege" {
		t.Errorf("expected rule Container_Dangerous_Capability_Overprivilege, got %s", sigPriv.RuleName)
	}

	// 2. Host process with CAP_SYS_ADMIN (matching selfMntNs) -> nil (expected on host)
	infoHost := &process.ProcessInfo{
		PID:    1,
		Comm:   "systemd",
		MntNs:  selfMntNs,
		CapEff: uint64(1 << 21),
	}
	if sig := process.CheckContainerCapabilities(infoHost, selfMntNs, cfg); sig != nil {
		t.Errorf("expected nil for host process, got %+v", sig)
	}

	// 3. Unprivileged container process -> nil
	infoUnpriv := &process.ProcessInfo{
		PID:    2002,
		Comm:   "web_server",
		MntNs:  containerMntNs,
		CapEff: 0,
	}
	if sig := process.CheckContainerCapabilities(infoUnpriv, selfMntNs, cfg); sig != nil {
		t.Errorf("expected nil for unprivileged container process, got %+v", sig)
	}
}

func TestCheckProcessEnviron(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. LD_PRELOAD injection -> ALERT (score 90)
	infoPreload := &process.ProcessInfo{
		PID:  1234,
		Comm: "evil_app",
		Environ: map[string]string{
			"LD_PRELOAD": "/lib/libhook.so",
			"PATH":       "/bin:/usr/bin",
		},
	}
	sigs := process.CheckProcessEnviron(infoPreload, cfg)
	if len(sigs) != 1 {
		t.Fatalf("expected 1 signal for LD_PRELOAD, got %d", len(sigs))
	}
	if sigs[0].RuleName != "Process_Environ_LDPreload" || sigs[0].Severity != report.SeverityAlert || sigs[0].Score != 90 {
		t.Errorf("unexpected LD_PRELOAD signal: %+v", sigs[0])
	}

	// 2. Anti-forensic history suppression -> WARNING (score 70)
	infoAntiForensic := &process.ProcessInfo{
		PID:  1235,
		Comm: "bash",
		Environ: map[string]string{
			"HISTFILE": "/dev/null",
			"HISTSIZE": "0",
		},
	}
	sigs = process.CheckProcessEnviron(infoAntiForensic, cfg)
	if len(sigs) != 1 {
		t.Fatalf("expected 1 signal for anti-forensic environ, got %d", len(sigs))
	}
	if sigs[0].RuleName != "Process_Environ_AntiForensic" || sigs[0].Severity != report.SeverityWarning || sigs[0].Score != 70 {
		t.Errorf("unexpected anti-forensic signal: %+v", sigs[0])
	}

	// 3. C2 Framework indicator -> WARNING (score 75)
	infoC2 := &process.ProcessInfo{
		PID:  1236,
		Comm: "implant",
		Environ: map[string]string{
			"SLIVER_CANARY": "xyz",
		},
	}
	sigs = process.CheckProcessEnviron(infoC2, cfg)
	if len(sigs) != 1 {
		t.Fatalf("expected 1 signal for C2 artifact, got %d", len(sigs))
	}
	if sigs[0].RuleName != "Process_Environ_C2_Artifact" || sigs[0].Severity != report.SeverityWarning || sigs[0].Score != 75 {
		t.Errorf("unexpected C2 signal: %+v", sigs[0])
	}

	// 4. LD_AUDIT injection hook -> ALERT (score 90)
	infoAudit := &process.ProcessInfo{
		PID:  1237,
		Comm: "stealth_app",
		Environ: map[string]string{
			"LD_AUDIT": "/lib/libaudit_hook.so",
		},
	}
	sigs = process.CheckProcessEnviron(infoAudit, cfg)
	if len(sigs) != 1 {
		t.Fatalf("expected 1 signal for LD_AUDIT, got %d", len(sigs))
	}
	if sigs[0].RuleName != "Process_Environ_LDAudit" || sigs[0].Severity != report.SeverityAlert || sigs[0].Score != 90 {
		t.Errorf("unexpected LD_AUDIT signal: %+v", sigs[0])
	}

	// 5. Suspicious LD_LIBRARY_PATH -> ALERT (score 85)
	infoLibPath := &process.ProcessInfo{
		PID:  1238,
		Comm: "hijack_app",
		Environ: map[string]string{
			"LD_LIBRARY_PATH": "/usr/lib:/dev/shm/.libs",
		},
	}
	sigs = process.CheckProcessEnviron(infoLibPath, cfg)
	if len(sigs) != 1 {
		t.Fatalf("expected 1 signal for suspicious LD_LIBRARY_PATH, got %d", len(sigs))
	}
	if sigs[0].RuleName != "Process_Environ_Suspicious_LibPath" || sigs[0].Severity != report.SeverityAlert || sigs[0].Score != 85 {
		t.Errorf("unexpected LD_LIBRARY_PATH signal: %+v", sigs[0])
	}

	// 6. Benign environment -> nil
	infoBenign := &process.ProcessInfo{
		PID:  1239,
		Comm: "systemd",
		Environ: map[string]string{
			"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
			"HOME": "/root",
		},
	}
	sigs = process.CheckProcessEnviron(infoBenign, cfg)
	if len(sigs) != 0 {
		t.Errorf("expected 0 signals for benign environment, got %d", len(sigs))
	}
}

func TestReadProcessInfo_EnvironParsing(t *testing.T) {
	tmpDir := t.TempDir()
	procDir := filepath.Join(tmpDir, "9999")
	if err := os.MkdirAll(procDir, 0755); err != nil {
		t.Fatalf("failed creating test proc dir: %v", err)
	}

	_ = os.WriteFile(filepath.Join(procDir, "comm"), []byte("testproc\n"), 0644)
	_ = os.WriteFile(filepath.Join(procDir, "status"), []byte("Name:\ttestproc\nPid:\t9999\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"), 0644)
	_ = os.WriteFile(filepath.Join(procDir, "stat"), []byte("9999 (testproc) S 1 9999 9999 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"), 0644)
	_ = os.WriteFile(filepath.Join(procDir, "cmdline"), []byte("testproc\x00arg1\x00"), 0644)

	environRaw := []byte("FOO=BAR\x00HISTFILE=/dev/null\x00EMPTY=\x00JUSTKEY\x00")
	_ = os.WriteFile(filepath.Join(procDir, "environ"), environRaw, 0644)

	info, err := process.ReadProcessInfoWithRoot(tmpDir, 9999)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !info.EnvironReadable {
		t.Errorf("expected EnvironReadable to be true")
	}
	if info.Environ["FOO"] != "BAR" {
		t.Errorf("expected FOO=BAR, got %q", info.Environ["FOO"])
	}
	if info.Environ["HISTFILE"] != "/dev/null" {
		t.Errorf("expected HISTFILE=/dev/null, got %q", info.Environ["HISTFILE"])
	}
	if _, ok := info.Environ["JUSTKEY"]; !ok {
		t.Errorf("expected JUSTKEY to be present in Environ map")
	}
}

func TestCheckAnonymousRWXInjection(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// 1. JIT process (node) with anonymous RWX: must NOT be flagged
	jitProc := &process.ProcessInfo{
		PID:  101,
		Comm: "node",
		Exe:  "/usr/bin/node",
		Maps: []process.MapEntry{
			{StartAddr: 0x7f000000, EndAddr: 0x7f001000, Perms: "rwxp", Pathname: ""},
			{StartAddr: 0x7f001000, EndAddr: 0x7f002000, Perms: "rwxp", Pathname: "[anon:v8-jit]"},
		},
	}
	if sig := process.CheckAnonymousRWXInjection(jitProc, cfg); sig != nil {
		t.Errorf("expected nil for JIT runtime with RWX mapping, got %+v", sig)
	}

	// 2. Non-JIT daemon (sshd) with normal W^X memory: must NOT be flagged
	cleanDaemon := &process.ProcessInfo{
		PID:  102,
		Comm: "sshd",
		Exe:  "/usr/sbin/sshd",
		Maps: []process.MapEntry{
			{StartAddr: 0x55550000, EndAddr: 0x55560000, Perms: "r-xp", Pathname: "/usr/sbin/sshd"},
			{StartAddr: 0x55570000, EndAddr: 0x55580000, Perms: "rw-p", Pathname: "/usr/sbin/sshd"},
			{StartAddr: 0x7fff0000, EndAddr: 0x7fff1000, Perms: "rw-p", Pathname: "[stack]"},
			{StartAddr: 0x7fff2000, EndAddr: 0x7fff3000, Perms: "r--p", Pathname: ""},
		},
	}
	if sig := process.CheckAnonymousRWXInjection(cleanDaemon, cfg); sig != nil {
		t.Errorf("expected nil for normal daemon with W^X memory, got %+v", sig)
	}

	// 3. Non-JIT daemon (nginx) with anonymous RWX memory: MUST trigger ALERT
	compromisedDaemon := &process.ProcessInfo{
		PID:  103,
		Comm: "nginx",
		Exe:  "/usr/sbin/nginx",
		Maps: []process.MapEntry{
			{StartAddr: 0x55550000, EndAddr: 0x55560000, Perms: "r-xp", Pathname: "/usr/sbin/nginx"},
			{StartAddr: 0x7f500000, EndAddr: 0x7f510000, Perms: "rwxp", Pathname: ""},
		},
	}
	sig := process.CheckAnonymousRWXInjection(compromisedDaemon, cfg)
	if sig == nil {
		t.Fatalf("expected signal for non-JIT daemon with anonymous RWX memory, got nil")
	}
	if sig.RuleName != "Process_Anonymous_RWX_Memory_Injection" {
		t.Errorf("expected Process_Anonymous_RWX_Memory_Injection, got %s", sig.RuleName)
	}
	if sig.Severity != report.SeverityAlert {
		t.Errorf("expected ALERT severity, got %v", sig.Severity)
	}
	if !sig.IsStrong {
		t.Errorf("expected IsStrong to be true")
	}
}

func TestCheckAnonymousRWXInjection_BrowserContentProcesses(t *testing.T) {
	cfg := config.NewDefaultConfig()

	anonRWX := []process.MapEntry{
		{StartAddr: 0x7f500000, EndAddr: 0x7f510000, Perms: "rwxp", Pathname: ""},
	}

	// Firefox content processes rename their comm via PR_SET_NAME ("Web
	// Content", "WebExtensions", ...) so the binary-name exemption never
	// matches, and Exe can be unreadable at scan time. Their JIT regions are
	// legitimate and must not alert.
	firefoxFamily := []struct {
		comm string
		exe  string
	}{
		{"Web Content", ""},
		{"WebExtensions", ""},
		{"Privileged Cont", ""},
		{"Socket Process", ""},
		{"web content", "/usr/lib/firefox/firefox"},
		{"Web Content", "/usr/lib/firefox-esr/firefox-esr"},
	}
	for _, tc := range firefoxFamily {
		info := &process.ProcessInfo{PID: 200, Comm: tc.comm, Exe: tc.exe, Maps: anonRWX}
		if sig := process.CheckAnonymousRWXInjection(info, cfg); sig != nil {
			t.Errorf("comm=%q exe=%q: expected nil (browser JIT), got %+v", tc.comm, tc.exe, sig)
		}
	}

	// Control: identical RWX mapping on a non-browser comm must still alert.
	info := &process.ProcessInfo{PID: 201, Comm: "Web Content Loader", Exe: "", Maps: anonRWX}
	if sig := process.CheckAnonymousRWXInjection(info, cfg); sig == nil {
		t.Error("expected signal for look-alike comm outside the exemption set")
	}
}

func TestClassifyLinkerHook_FirefoxSandboxShim(t *testing.T) {
	cfg := config.NewDefaultConfig()

	// Firefox sets LD_PRELOAD=libmozsandbox.so (bare ld.so-cache name) in
	// every content process; it must not trip the non-absolute-path tier.
	firefoxBroker := &process.ProcessInfo{
		PID:  300,
		Comm: "Web Content",
		Environ: map[string]string{
			"LD_PRELOAD": "libmozsandbox.so",
		},
	}
	if sigs := process.CheckProcessEnviron(firefoxBroker, cfg); len(sigs) != 0 {
		t.Fatalf("expected no signals for Firefox sandbox shim preload, got %+v", sigs)
	}

	// Control 1: an attacker staging the same name under /tmp still flags
	// (path prefix is never shim-exempt).
	staged := &process.ProcessInfo{
		PID:  301,
		Comm: "evil_app",
		Environ: map[string]string{
			"LD_PRELOAD": "/tmp/libmozsandbox.so",
		},
	}
	sigs := process.CheckProcessEnviron(staged, cfg)
	if len(sigs) == 0 || sigs[0].RuleName != "Process_Environ_LDPreload" {
		t.Fatalf("expected LDPreload alert for staged volatile shim, got %+v", sigs)
	}

	// Control 2: any other bare library name remains non-absolute-suspicious.
	unknownBare := &process.ProcessInfo{
		PID:  302,
		Comm: "evil_app",
		Environ: map[string]string{
			"LD_PRELOAD": "libhook.so",
		},
	}
	if sigs := process.CheckProcessEnviron(unknownBare, cfg); len(sigs) == 0 {
		t.Fatal("expected alert for non-absolute unknown preload")
	}
}
