package scanner

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"aether/internal/config"
	"aether/internal/pkgdb"
	"aether/internal/report"
)

// HeuristicMatch represents an anomaly detected by structural/heuristic analysis.
type HeuristicMatch struct {
	Name      string
	Reason    string
	Score     int
	Severity  report.Severity
	Truncated bool
	// C2Endpoints carries statically extracted C2 targets (ip:port) from ELF
	// behavioral analysis so the inspect pipeline can cross-match them
	// against the registered IP IOC feed.
	C2Endpoints []string
	// Corroboration lists independent in-file aggravation signals (e.g.
	// "elf_upx_packed", "elf_high_entropy_code", "elf_volatile_path") that
	// co-occur with this match. The inspector escalates the finding to
	// StrengthCorroborated only when at least two independent signals are
	// present, so a lone static anomaly stays SUSPICIOUS.
	Corroboration []string
}

// IsELF returns true if the buffer starts with the 4-byte ELF magic: \x7fELF.
func IsELF(header []byte) bool {
	return len(header) >= 4 && bytes.Equal(header[:4], []byte{0x7f, 'E', 'L', 'F'})
}

// isBinaryContainer reports whether the buffer starts with a non-ELF
// executable container magic: PE/COFF (MZ), Mach-O, or Java class files.
func isBinaryContainer(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	if bytes.HasPrefix(data, []byte("MZ")) { // PE image (DOS header)
		return true
	}
	if bytes.HasPrefix(data, []byte{0xca, 0xfe, 0xba, 0xbe}) || // Mach-O fat / Java class
		bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xce}) || // Mach-O 32
		bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xcf}) || // Mach-O 64
		bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}) || // Mach-O 64 LE
		bytes.HasPrefix(data, []byte{0xce, 0xfa, 0xed, 0xfe}) { // Mach-O 32 LE
		return true
	}
	if bytes.HasPrefix(data, []byte{0x7f, 'P', 'K', 0x03, 0x04}) && len(data) > 26 {
		// jar/apk/zip archives: check for META-INF — cheap probe of the
		// local header name field is unreliable, so only treat as binary
		// container when it is also tagged executable or named .jar.
		return false
	}
	return false
}

// CheckELFInTempOrDev checks for ELF binaries located in volatile/temporary/shared memory
// locations (/tmp, /var/tmp, /dev/shm) or regular files in /dev.
//
// Scoring & Escalation:
// - Under /dev (regular file, excluding /dev/shm and /dev/pts): Score = ScoreELFInDev (85, ALERT).
// - Under /tmp, /var/tmp, /dev/shm:
//   - Escalates to ScoreELFInTempEscalated (85, ALERT) if combined with another signal:
//     (executable bit + hidden filename, or an IOC signal passed via otherSignal).
//   - Lowered to ScoreELFInTempNonExec (25, NOTICE) if owned by the invoking non-root user
//     and has no executable bit (mode & 0111 == 0).
//   - Default Score = ScoreELFInTemp (55, WARNING).
func CheckELFInTempOrDev(path string, header []byte, mode uint32, uid uint32, otherSignal bool, cfg *config.Config) *HeuristicMatch {
	if !IsELF(header) {
		return nil
	}

	cleaned := filepath.Clean(path)
	scoreInTemp := config.DefaultScoreELFInTemp
	scoreInTempEsc := config.DefaultScoreELFInTempEscalated
	scoreInTempNonExec := config.DefaultScoreELFInTempNonExec
	scoreInDev := config.DefaultScoreELFInDev

	if cfg != nil {
		if cfg.Scan.ScoreELFInTemp > 0 {
			scoreInTemp = cfg.Scan.ScoreELFInTemp
		}
		if cfg.Scan.ScoreELFInTempEscalated > 0 {
			scoreInTempEsc = cfg.Scan.ScoreELFInTempEscalated
		}
		if cfg.Scan.ScoreELFInTempNonExec > 0 {
			scoreInTempNonExec = cfg.Scan.ScoreELFInTempNonExec
		}
		if cfg.Scan.ScoreELFInDev > 0 {
			scoreInDev = cfg.Scan.ScoreELFInDev
		}
	}

	// 1. Regular file under /dev (excluding pseudo-fs /dev/shm and /dev/pts)
	if strings.HasPrefix(cleaned, "/dev/") && !strings.HasPrefix(cleaned, "/dev/shm/") && !strings.HasPrefix(cleaned, "/dev/pts/") {
		return &HeuristicMatch{
			Name:     "Heuristic_ELF_In_Dev",
			Reason:   "ELF executable discovered as regular file under /dev directory tree",
			Score:    scoreInDev,
			Severity: report.SeverityAlert,
		}
	}

	// 2. Under volatile temporary dirs
	isTemp := strings.HasPrefix(cleaned, "/tmp/") || strings.HasPrefix(cleaned, "/var/tmp/") || strings.HasPrefix(cleaned, "/dev/shm/")
	if !isTemp {
		return nil
	}

	isExec := (mode & 0111) != 0
	base := filepath.Base(cleaned)
	isHidden := strings.HasPrefix(base, ".") && base != "." && base != ".."

	shouldEscalate := otherSignal || (isExec && isHidden)

	if shouldEscalate {
		return &HeuristicMatch{
			Name:     "Heuristic_ELF_In_Temp_Escalated",
			Reason:   fmt.Sprintf("ELF executable in %s (Escalated to ALERT: combined with hidden name/executable bit or IOC match)", filepath.Dir(cleaned)),
			Score:    scoreInTempEsc,
			Severity: report.SeverityAlert,
		}
	}

	// Check if owned by current invoking non-root user and has no executable bit
	if os.Geteuid() != 0 && uid == uint32(os.Getuid()) && !isExec {
		return &HeuristicMatch{
			Name:     "Heuristic_ELF_In_Temp_NonExec",
			Reason:   fmt.Sprintf("Non-executable ELF file owned by current non-root user in volatile location %s", filepath.Dir(cleaned)),
			Score:    scoreInTempNonExec,
			Severity: report.SeverityNotice,
		}
	}

	if isBuildTree, treeRoot := CheckBuildTree(path, mode, uid, shouldEscalate, cfg); isBuildTree {
		return &HeuristicMatch{
			Name:     "Heuristic_ELF_In_Temp_BuildTree",
			Reason:   fmt.Sprintf("ELF binary in volatile location looks like a build tree (%s)", treeRoot),
			Score:    scoreInTempNonExec,
			Severity: report.SeverityNotice,
		}
	}

	return &HeuristicMatch{
		Name:     "Heuristic_ELF_In_Temp",
		Reason:   fmt.Sprintf("ELF binary discovered in volatile/world-writable location %s", filepath.Dir(cleaned)),
		Score:    scoreInTemp,
		Severity: report.SeverityWarning,
	}
}

// CheckBuildTree evaluates if an ELF in a temp directory qualifies as a benign build tree artifact.
// Requires ALL of:
// - A marker among Cargo.toml, CMakeCache.txt, go.mod (from cfg.Scan.BuildMarkers);
// - The ELF lies inside a recognized build output dir (target, build, deps, out, dist) below the marker's directory;
// - ELF and marker have the same non-root owner (uid != 0 && markerUid == elfUid);
// - Path is NOT under /dev/shm;
// - File is not SUID/SGID, not hidden+executable, and has no IOC/YARA/other signal.
func CheckBuildTree(path string, mode uint32, elfUid uint32, otherSignal bool, cfg *config.Config) (bool, string) {
	if otherSignal {
		return false, ""
	}
	cleaned := filepath.Clean(path)
	// Must NOT be under /dev/shm
	if strings.HasPrefix(cleaned, "/dev/shm/") || cleaned == "/dev/shm" {
		return false, ""
	}
	// Must be non-root owned
	if elfUid == 0 {
		return false, ""
	}
	// Must not be SUID/SGID
	if (mode & (unix.S_ISUID | unix.S_ISGID)) != 0 {
		return false, ""
	}
	// Must not be hidden + executable
	isExec := (mode & 0111) != 0
	base := filepath.Base(cleaned)
	if strings.HasPrefix(base, ".") && base != "." && base != ".." && isExec {
		return false, ""
	}

	markers := config.DefaultBuildMarkers
	outputDirs := config.DefaultBuildOutputDirs
	if cfg != nil {
		if len(cfg.Scan.BuildMarkers) > 0 {
			markers = cfg.Scan.BuildMarkers
		}
		if len(cfg.Scan.BuildOutputDirs) > 0 {
			outputDirs = cfg.Scan.BuildOutputDirs
		}
	}

	// Determine temp roots
	tempRoots := []string{"/tmp", "/var/tmp"}
	if cfg != nil && len(cfg.Scan.TempDirs) > 0 {
		tempRoots = nil
		for _, td := range cfg.Scan.TempDirs {
			tdClean := filepath.Clean(td)
			if tdClean != "/dev/shm" && !strings.HasPrefix(tdClean, "/dev/shm/") {
				tempRoots = append(tempRoots, tdClean)
			}
		}
	}

	var matchedTempRoot string
	for _, tr := range tempRoots {
		if strings.HasPrefix(cleaned, tr+string(filepath.Separator)) {
			matchedTempRoot = tr
			break
		}
	}
	if matchedTempRoot == "" {
		return false, ""
	}

	// Walk up ancestor directories from filepath.Dir(cleaned) until matchedTempRoot
	cur := filepath.Dir(cleaned)
	for cur != matchedTempRoot && strings.HasPrefix(cur, matchedTempRoot+string(filepath.Separator)) {
		for _, marker := range markers {
			markerPath := filepath.Join(cur, marker)
			mStat, err := os.Lstat(markerPath)
			if err == nil && !mStat.IsDir() {
				var markerUid uint32
				if sysStat, ok := mStat.Sys().(*syscall.Stat_t); ok {
					markerUid = sysStat.Uid
				} else {
					continue
				}

				if markerUid == 0 || markerUid != elfUid {
					// Owner mismatch or root-owned marker -> do not downgrade
					return false, ""
				}

				// Verify the ELF lies inside a recognized build output directory below cur
				rel, rErr := filepath.Rel(cur, cleaned)
				if rErr != nil {
					continue
				}
				parts := strings.Split(rel, string(filepath.Separator))
				// parts has at least 2 components (subdirs... + filename)
				if len(parts) >= 2 {
					hasBuildOutDir := false
					for _, part := range parts[:len(parts)-1] {
						for _, bod := range outputDirs {
							if part == bod {
								hasBuildOutDir = true
								break
							}
						}
						if hasBuildOutDir {
							break
						}
					}
					if hasBuildOutDir {
						return true, cur
					}
				}
			}
		}
		cur = filepath.Dir(cur)
	}

	return false, ""
}

// CheckHiddenExecutableInSystemDirs checks if an executable file has a hidden filename
// (starting with '.') located in standard system directories.
func CheckHiddenExecutableInSystemDirs(path string, mode uint32, cfg *config.Config) *HeuristicMatch {
	isExec := (mode & 0111) != 0
	if !isExec {
		return nil
	}

	cleaned := filepath.Clean(path)
	base := filepath.Base(cleaned)
	if !strings.HasPrefix(base, ".") || base == "." || base == ".." {
		return nil
	}

	systemDirs := []string{
		"/bin",
		"/sbin",
		"/usr/bin",
		"/usr/sbin",
		"/usr/local/bin",
		"/usr/local/sbin",
		"/etc",
	}

	inSystemDir := false
	for _, sysDir := range systemDirs {
		if strings.HasPrefix(cleaned, sysDir+"/") {
			inSystemDir = true
			break
		}
	}

	if !inSystemDir {
		return nil
	}

	score := config.DefaultScoreHiddenExe
	if cfg != nil && cfg.Scan.ScoreHiddenExe > 0 {
		score = cfg.Scan.ScoreHiddenExe
	}

	return &HeuristicMatch{
		Name:     "Heuristic_Hidden_Executable_In_System_Dir",
		Reason:   fmt.Sprintf("Executable file with hidden filename %q located in system directory %s", base, filepath.Dir(cleaned)),
		Score:    score,
		Severity: report.SeverityWarning,
	}
}

// CheckSuspiciousSUID checks for SUID or SGID permissions on files located outside
// standard system binary locations.
func CheckSuspiciousSUID(path string, mode uint32, cfg *config.Config) *HeuristicMatch {
	hasSUID := (mode & unix.S_ISUID) != 0
	hasSGID := (mode & unix.S_ISGID) != 0
	isExec := (mode & 0111) != 0

	if (!hasSUID && !hasSGID) || !isExec {
		return nil
	}

	cleaned := filepath.Clean(path)
	standardDirs := []string{
		"/bin",
		"/sbin",
		"/usr/bin",
		"/usr/sbin",
		"/usr/lib",
		"/usr/libexec",
	}

	isStandard := false
	for _, stdDir := range standardDirs {
		if strings.HasPrefix(cleaned, stdDir+"/") {
			isStandard = true
			break
		}
	}

	if isStandard {
		return nil
	}

	score := config.DefaultScoreSuspiciousSUID
	if cfg != nil && cfg.Scan.ScoreSuspiciousSUID > 0 {
		score = cfg.Scan.ScoreSuspiciousSUID
	}

	return &HeuristicMatch{
		Name:     "Heuristic_Suspicious_SUID_SGID",
		Reason:   fmt.Sprintf("Privileged SUID/SGID executable located outside standard binary paths: %s", cleaned),
		Score:    score,
		Severity: report.SeverityAlert,
	}
}

// CheckWorldWritableInEtc checks for world-writable configuration files inside /etc.
func CheckWorldWritableInEtc(path string, mode uint32, cfg *config.Config) *HeuristicMatch {
	cleaned := filepath.Clean(path)
	if !strings.HasPrefix(cleaned, "/etc/") {
		return nil
	}

	isWorldWritable := (mode & unix.S_IWOTH) != 0
	if !isWorldWritable {
		return nil
	}

	score := config.DefaultScoreWorldWritableEtc
	if cfg != nil && cfg.Scan.ScoreWorldWritableEtc > 0 {
		score = cfg.Scan.ScoreWorldWritableEtc
	}

	return &HeuristicMatch{
		Name:     "Heuristic_World_Writable_In_Etc",
		Reason:   fmt.Sprintf("World-writable system configuration file discovered in /etc: %s", cleaned),
		Score:    score,
		Severity: report.SeverityWarning,
	}
}

var privateKeyHeaders = [][]byte{
	[]byte("-----BEGIN OPENSSH PRIVATE KEY-----"),
	[]byte("-----BEGIN RSA PRIVATE KEY-----"),
	[]byte("-----BEGIN EC PRIVATE KEY-----"),
	[]byte("-----BEGIN DSA PRIVATE KEY-----"),
	[]byte("-----BEGIN PRIVATE KEY-----"),
	[]byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
	[]byte("PuTTY-User-Key-File-"),
}

// IsPrivateKeyMaterial checks if the leading bytes contain known private key headers.
func IsPrivateKeyMaterial(data []byte) bool {
	head := data
	if len(head) > 2048 {
		head = head[:2048]
	}
	for _, hdr := range privateKeyHeaders {
		if bytes.Contains(head, hdr) {
			return true
		}
	}
	return false
}

// CheckSuspiciousPrivateKeyMaterial evaluates if a file contains private key material
// stored in a hidden or non-standard system directory.
func CheckSuspiciousPrivateKeyMaterial(path string, data []byte, pkgDB pkgdb.PackageDB, cfg *config.Config) *HeuristicMatch {
	if !IsPrivateKeyMaterial(data) {
		return nil
	}

	cleaned := filepath.Clean(path)

	// Standard legitimate key locations (standard system keys or standard user .ssh)
	if strings.HasPrefix(cleaned, "/etc/ssh/") ||
		strings.HasPrefix(cleaned, "/etc/ssl/") ||
		strings.HasPrefix(cleaned, "/etc/pki/") ||
		strings.HasPrefix(cleaned, "/etc/letsencrypt/") ||
		strings.HasPrefix(cleaned, "/etc/ipsec") ||
		strings.HasPrefix(cleaned, "/etc/openvpn/") ||
		strings.HasPrefix(cleaned, "/etc/wireguard/") ||
		strings.HasPrefix(cleaned, "/var/lib/puppet/") ||
		strings.HasPrefix(cleaned, "/var/lib/acme/") {
		dir := filepath.Dir(cleaned)
		if !strings.Contains(dir, "/.") {
			return nil
		}
	} else if strings.HasPrefix(cleaned, "/root/.ssh/") || (strings.HasPrefix(cleaned, "/home/") && strings.Contains(cleaned, "/.ssh/")) {
		dir := filepath.Dir(cleaned)
		base := filepath.Base(cleaned)
		if strings.HasSuffix(dir, "/.ssh") && !strings.HasPrefix(base, ".") {
			return nil
		}
	}

	// Skip package-owned files
	if pkgDB != nil && pkgDB.IsAvailable() {
		if _, ok := pkgDB.Owner(cleaned); ok {
			return nil
		}
	}

	// Flag if located in system directories (/usr, /lib, /etc, /var, /opt, /srv, /tmp, /dev) or in hidden paths
	isSuspiciousTree := strings.HasPrefix(cleaned, "/usr/") ||
		strings.HasPrefix(cleaned, "/lib") ||
		strings.HasPrefix(cleaned, "/etc/") ||
		strings.HasPrefix(cleaned, "/var/") ||
		strings.HasPrefix(cleaned, "/opt/") ||
		strings.HasPrefix(cleaned, "/srv/") ||
		strings.HasPrefix(cleaned, "/tmp/") ||
		strings.HasPrefix(cleaned, "/var/tmp/") ||
		strings.HasPrefix(cleaned, "/dev/shm/") ||
		strings.Contains(cleaned, "/.")

	if !isSuspiciousTree {
		return nil
	}

	score := config.DefaultScoreSuspiciousPrivateKey
	if cfg != nil && cfg.Scan.ScoreSuspiciousPrivateKey > 0 {
		score = cfg.Scan.ScoreSuspiciousPrivateKey
	}

	return &HeuristicMatch{
		Name:     "File_Suspicious_Private_Key_Location",
		Reason:   fmt.Sprintf("Private key material in suspicious location (%s)", cleaned),
		Score:    score,
		Severity: report.SeverityWarning,
	}
}

var (
	reRevShellInteractive = regexp.MustCompile(`(?i)(?:(?:/(?:usr/)?bin/)?(?:ba)?sh|dash|zsh|ksh|ash)\s+.*>/dev/(?:tcp|udp)/[^\s|;&]+|/dev/(?:tcp|udp)/[^\s|;&]+\s+(?:0>&1|>&0|>&2)|(?:exec\s+)?\d*<>/dev/(?:tcp|udp)/[^\s|;&]+|0<&\d+;\s*exec\s+\d+<>/dev/(?:tcp|udp)/|\bexec\s+>&?\s*/dev/(?:tcp|udp)/[^\s|;&]+`)
	reOpenSSLRevShell     = regexp.MustCompile(`(?i)openssl\s+s_client\s+.*-connect\s+[^\s|;&]+.*\|\s*(?:(?:/(?:usr/)?bin/)?(?:ba)?sh|dash|zsh|ksh)|openssl\s+s_client\s+.*-connect\s+.*<\s*/(?:tmp|var/tmp|dev/shm)/|mkfifo\s+\S+.*\|\s*openssl\s+s_client`)
	reSocatRevShell       = regexp.MustCompile(`(?i)socat\s+.*(?:exec|pty|system)\s*:\s*['"]?(?:(?:/(?:usr/)?bin/)?(?:ba)?sh|dash|zsh|ksh)|socat\s+(?:tcp(?:[46])?(?:-connect)?|openssl-connect):\S+.*(?:exec|pty|system)|socat\s+openssl-connect:\S+`)
	reProcHiding          = regexp.MustCompile(`(?i)mount\s+(?:-t\s+tmpfs\s+(?:-o\s+\S+\s+)?(?:tmpfs\s+)?|--bind\s+\S+\s+|-o\s+bind\s+\S+\s+)['"]?/proc/(?:\$\{[a-zA-Z0-9_]+\}|\$[a-zA-Z0-9_]+|\d+)`)
	reNetcatRevShell      = regexp.MustCompile(`(?i)(?:nc|ncat|netcat)(?:\.[a-z]+)?[ \t]+[^\n]*(?:-[a-z]*[ec][a-z]*|--(?:sh-)?exec)[ \t]+['"]?(?:(?:/(?:usr/)?bin/)?(?:ba)?sh|dash|zsh|ksh)|(?:mkfifo|mknod)[ \t]+[^\s;|]+[^\n]{0,120}(?:ba|da|z|k|a)?sh\b[^\n]{0,120}(?:nc|ncat|netcat)|(?:mkfifo|mknod)[ \t]+[^\s;|]+[^\n]{0,120}(?:nc|ncat|netcat)(?:\.[a-z]+)?[^\n]{0,120}(?:/(?:usr/)?bin/)?(?:ba|da|z|k|a)?sh\b|(?:nc|ncat|netcat)(?:\.[a-z]+)?[ \t]+\S+[ \t]+\d+[ \t]*\|[ \t]*(?:(?:/(?:usr/)?bin/)?(?:ba)?sh|dash|zsh|ksh)`)
	reInlineScriptRev     = regexp.MustCompile(`(?i)(?:python[23]?|perl|php|ruby|lua|node(?:js)?)\s+-[a-zA-Z0-9]*[cer]\s+[\s\S]*(?:socket\.(?:socket|connect)|use\s+Socket|fsockopen|TCPSocket|pty\.spawn|child_process|inet/tcp)|(?:import\s+(?:ssl,\s*)?socket[\s\S]*socket\.socket[\s\S]*\.connect\s*\(\s*\([\s\S]*,\s*\S+\s*\)[\s\S]*(?:os\.dup2|subprocess|pty\.spawn|send\(b?['"]\+))|awk\s+.*inet/tcp|(?:use\s+Socket[\s\S]{0,600}\bconnect\s*\([\s\S]{0,300}exec\s*\(\s*['"]?/(?:usr/)?bin/(?:ba)?sh)`)
	reWebshellGeneric     = regexp.MustCompile(`(?i)(?:eval|assert|passthru|shell_exec|system|popen|proc_open|create_function|pcntl_exec)\s*\(\s*(?:(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|pack)\s*\(\s*)*\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\[|call_user_func(?:_array)?\s*\(\s*['"]?(?:eval|assert|passthru|shell_exec|system|popen|proc_open)['"]?\s*,\s*.*\$_(?:POST|GET|REQUEST|COOKIE|SERVER)|(?:\$[a-zA-Z0-9_]+\s*=\s*(?:(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|stripslashes)\s*\(\s*)*\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\[[\s\S]{0,150}(?:eval|assert|passthru|shell_exec|system|popen|proc_open)\s*\(\s*\$[a-zA-Z0-9_]+)`)
	reWebshellTraits      = regexp.MustCompile(`(?i)\$password\s*=\s*['"][a-f0-9]{32}['"][\s\S]*(?:eval|system|passthru)|\$auth_pass\s*=[\s\S]*(?:eval|system|passthru)|(?:b374k|wso_version|c99shell|r57shell|weevely|alfa\s*team)[\s\S]*(?:eval|system|shell_exec|passthru)|\$_(?:POST|GET|REQUEST)\[['"](?:cmd|shell|exec|command|upload|action)['"]\][\s\S]{0,200}(?:move_uploaded_file|file_put_contents|fwrite)[\s\S]{0,200}(?:chmod|eval|system)`)
	reDownloadAndExec     = regexp.MustCompile(`(?i)(?:(?:busybox\s+)?(?:curl|wget|fetch|aria2c)(?:\s+--?[a-zA-Z0-9_=-]+(?:\s+[^\s|;&]+)?)*\s+https?://[^\s|;&]+(?:\s+--?[a-zA-Z0-9_=-]+(?:\s+[^\s|;&]+)?)*)\s*\|\s*(?:sudo\s+)?(?:(?:/(?:usr/)?bin/)?(?:ba)?sh|dash|zsh|ksh|ash|python[23]?|perl)(?:\s+-[a-zA-Z0-9_=-]+|\s+--)*`)
	rePowerShellEncoded   = regexp.MustCompile(`(?i)(?:pwsh|powershell)(?:\.exe)?\s+.*-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{10,}`)
	reCloudExfilTool      = regexp.MustCompile(`(?i)(?:rclone\s+(?:copy|copyto|sync|move|rcat)|mega-(?:put|cmd|export)|aws\s+s3\s+(?:cp|sync|mv)|(?:gsutil|gcloud\s+storage)\s+(?:cp|rsync)|azcopy\s+(?:copy|sync)|s5cmd\s+(?:cp|sync|cat))\s+.*(?:/etc/|/root/|/home/|\.tar(?:\.gz|\.bz2|\.xz)?|\.zip|\.7z|\.sql|\.kdbx|\.db)|curl\s+.*(?:-T|--upload-file|-F)\s+.*https?://(?:transfer\.sh|file\.io|bashupload\.com|catbox\.moe|0x0\.st)`)
	reLinkerHookDirect    = regexp.MustCompile(`(?i)/etc/ld\.so\.(?:audit|preload)|(?:Environment|ExecEnv)\s*=\s*['"]?.*LD_(?:AUDIT|PRELOAD)\s*=`)
	reLinkerHookValue     = regexp.MustCompile(`(?i)(LD_(?:AUDIT|PRELOAD|LIBRARY_PATH))\s*=\s*['"]?\s*([^\s'"]+)`)
	rePamExecHook         = regexp.MustCompile(`(?i)(?:pam_exec\.so|pam_script\.so)\s+.*(?:/(?:tmp|var/tmp|dev/shm|root|home)|\/\.[a-zA-Z0-9_]+|\.sh\b|\.py\b|\.pl\b|seteuid)`)
	reRansomwareScript    = regexp.MustCompile(`(?i)(?:from\s+cryptography\.fernet\s+import\s+Fernet|Crypto\.Cipher|AES\.new|ChaCha20|Fernet\()[\s\S]*(?:os\.walk|os\.scandir|rglob|glob\.glob|Path\.walk)[\s\S]*(?:\.encrypt\(|encrypt_file|os\.remove|\.locked|\.enc\b|ransom|RESCUE|DECRYPT|victim|TARGET_DIR)`)
	reDataExfiltration    = regexp.MustCompile(`(?i)(?:(?:socket\.(?:socket|create_connection)|requests\.(?:post|put)|urllib\.request\.(?:urlopen|Request))[\s\S]{0,1000}(?:os\.(?:walk|listdir|scandir)|iter_files|rglob|TARGET_DIR)[\s\S]{0,1000}(?:sendall|send\(|socket\.send|requests\.(?:post|put))|(?:os\.(?:walk|listdir|scandir)|iter_files|rglob|TARGET_DIR)[\s\S]{0,1000}(?:socket\.(?:socket|create_connection)|requests\.(?:post|put)|urllib\.request\.(?:urlopen|Request))[\s\S]{0,1000}(?:sendall|send\(|socket\.send|requests\.(?:post|put))|(?:def\s+exfil|exfil(?:_data)?\s*=|class\s+\w*stealer|stealer\s*=)[\s\S]{0,1000}(?:socket\.(?:socket|create_connection)|requests\.(?:post|put)|sendall|socket\.send)|(?:zlib\.compress|base64\.b64encode)[\s\S]{0,1000}(?:sendall|socket\.send))`)
	reExfilServer         = regexp.MustCompile(`(?i)socket\.socket[\s\S]*\.bind\s*\(\s*\([\s\S]*\.listen[\s\S]*\.accept[\s\S]*(?:zlib\.decompress|base64\.b64decode|exfil|stolen|victim|tree\.json|dump_payload)`)
)

// linkerVolatileDir reports paths inside volatile execution directories.
func linkerVolatileDir(p string) bool {
	switch {
	case p == "/tmp", strings.HasPrefix(p, "/tmp/"),
		p == "/dev/shm", strings.HasPrefix(p, "/dev/shm/"),
		p == "/var/tmp", strings.HasPrefix(p, "/var/tmp/"),
		strings.HasPrefix(p, "/run/user/"),
		strings.HasPrefix(p, "~/"), strings.HasPrefix(p, "$HOME"):
		return true
	}
	return false
}

// linkerTrustedDir reports whether a preload target lives inside the standard
// dynamic linker library directories (mirrors the process module classifier).
func linkerTrustedDir(p string) bool {
	switch {
	case p == "/lib", p == "/lib64", p == "/usr/lib", p == "/usr/lib64", p == "/usr/local/lib":
		return true
	case strings.HasPrefix(p, "/lib/"), strings.HasPrefix(p, "/lib64/"),
		strings.HasPrefix(p, "/usr/lib/"), strings.HasPrefix(p, "/usr/lib64/"),
		strings.HasPrefix(p, "/usr/local/lib/"):
		return true
	}
	return false
}

// linkerValueTokens splits a colon/space separated linker hook value list.
func linkerValueTokens(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' })
}

// linkerHookMatch evaluates dynamic linker hooks with value inspection, mirroring the
// runtime environment classifier in the process module. A hook is anomalous when:
//   - it configures the system-wide preload/audit files, or
//   - the referenced target is volatile, relative/non-absolute, or missing from disk
//     (LD_PRELOAD/LD_AUDIT libraries deleted after staging), or
//   - an LD_PRELOAD/LD_AUDIT library exists outside the standard linker directories.
//
// LD_LIBRARY_PATH values are held to volatile/referential checks only, matching the
// lower runtime expectation for development paths.
func linkerHookMatch(data []byte) bool {
	if reLinkerHookDirect.Match(data) {
		return true
	}
	for _, m := range reLinkerHookValue.FindAllSubmatch(data, -1) {
		hook := strings.ToUpper(string(m[1]))
		value := strings.Trim(string(m[2]), "'\"")
		if value == "" {
			continue
		}
		for _, raw := range linkerValueTokens(value) {
			p := filepath.Clean(raw)
			if p == "" || p == "." {
				continue
			}
			if !filepath.IsAbs(p) || linkerVolatileDir(p) {
				return true
			}
			if hook == "LD_LIBRARY_PATH" && p != "" {
				continue // runtime enrichment flags volatile dirs above; do not alert on sdk/dev dirs
			}
			if _, err := os.Stat(p); err != nil {
				if os.IsNotExist(err) {
					return true
				}
				continue // unreadable target: defer to runtime/evidence stage
			}
			if !linkerTrustedDir(p) {
				return true
			}
		}
	}
	return false
}

// isMediaOrArchiveExt returns true if the file extension belongs to known compressed
// media, image, audio, video, font, document, or archive formats.
func isMediaOrArchiveExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".tiff",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		".mp3", ".mp4", ".wav", ".ogg", ".avi", ".mkv", ".flac", ".m4a", ".aac",
		".zip", ".gz", ".tar", ".bz2", ".xz", ".7z", ".zst", ".deb", ".rpm", ".iso",
		".jar", ".apk", ".war", ".ear", ".whl", ".gem", ".nupkg", ".vsix",
		".db", ".sqlite", ".sqlite3", ".mdb", ".idx",
		".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx":
		return true
	}
	return false
}

// isCompiledSourceExt returns true if the file extension belongs to compiled
// programming languages (Go, Rust, C, C++) where source files outside volatile
// paths without shebangs or execute permissions must not be evaluated as scripts.
func isCompiledSourceExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".rs", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp":
		return true
	}
	return false
}

// isVolatileOrWebOrPersistencePath checks whether the inspected file path is located
// in a volatile temporary, shared memory, webroot, or system persistence directory.
func isVolatileOrWebOrPersistencePath(cleaned string, cfg *config.Config) bool {
	// Standard Linux volatile / tmp / dev / shared memory locations
	if strings.HasPrefix(cleaned, "/tmp/") || cleaned == "/tmp" ||
		strings.HasPrefix(cleaned, "/var/tmp/") || cleaned == "/var/tmp" ||
		strings.HasPrefix(cleaned, "/dev/shm/") || cleaned == "/dev/shm" ||
		strings.HasPrefix(cleaned, "/run/") || cleaned == "/run" ||
		strings.HasPrefix(cleaned, "/dev/") || cleaned == "/dev" {
		return true
	}

	// Web document roots
	if strings.HasPrefix(cleaned, "/var/www/") || cleaned == "/var/www" ||
		strings.HasPrefix(cleaned, "/srv/") || cleaned == "/srv" ||
		strings.HasPrefix(cleaned, "/usr/share/nginx/") ||
		strings.HasPrefix(cleaned, "/usr/share/apache2/") ||
		strings.HasPrefix(cleaned, "/opt/lampp/") {
		return true
	}

	// Persistence directories
	if strings.HasPrefix(cleaned, "/etc/") || cleaned == "/etc" ||
		strings.HasPrefix(cleaned, "/var/spool/cron/") || cleaned == "/var/spool/cron" ||
		strings.HasPrefix(cleaned, "/var/spool/at/") || cleaned == "/var/spool/at" {
		return true
	}

	// User config/data and third-party application paths
	if strings.HasPrefix(cleaned, "/opt/") || cleaned == "/opt" ||
		strings.HasPrefix(cleaned, "/usr/local/") || cleaned == "/usr/local" ||
		strings.HasPrefix(cleaned, "/home/") || cleaned == "/home" ||
		strings.HasPrefix(cleaned, "/root/") || cleaned == "/root" ||
		strings.Contains(cleaned, "/.config/") || strings.HasSuffix(cleaned, "/.config") ||
		strings.Contains(cleaned, "/.local/") || strings.HasSuffix(cleaned, "/.local") ||
		strings.Contains(cleaned, "/.") {
		return true
	}

	// Check configured temp directories if any
	if cfg != nil && len(cfg.Scan.TempDirs) > 0 {
		for _, td := range cfg.Scan.TempDirs {
			tdClean := filepath.Clean(td)
			if strings.HasPrefix(cleaned, tdClean+"/") || cleaned == tdClean {
				return true
			}
		}
	}

	return false
}

// isTextLikeness computes the ratio of printable ASCII and standard whitespace
// over the first 4KB of data. Plaintext scripts (Bash, Python, Perl, PHP, Ruby, etc.)
// have printable+whitespace ratios > 90%, whereas compressed media, archives, and compiled
// binaries exhibit entropy ratios around ~35-40%.
func isTextLikeness(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	checkLen := len(data)
	if checkLen > 4096 {
		checkLen = 4096
	}

	printableCount := 0
	for i := 0; i < checkLen; i++ {
		b := data[i]
		if (b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\n' || b == '\r' {
			printableCount++
		}
	}

	return float64(printableCount)/float64(checkLen) >= 0.85
}

// hasScriptAttackToken performs a fast byte-token prefilter using high-specificity
// multi-byte tokens (>= 7-8 bytes) to identify active script attack primitives.
// Short collision tokens (e.g. 3-byte sequences like "nc ", "wso", "c99", "r57") are
// deliberately excluded to prevent false fallthroughs on compressed binary data.
func hasScriptAttackToken(data []byte) bool {
	// Interactive & network socket redirection primitives
	if bytes.Contains(data, []byte("/dev/tcp/")) ||
		bytes.Contains(data, []byte("/dev/udp/")) ||
		bytes.Contains(data, []byte("s_client")) ||
		bytes.Contains(data, []byte("mkfifo ")) ||
		bytes.Contains(data, []byte("/bin/bash")) ||
		bytes.Contains(data, []byte("/bin/sh")) ||
		bytes.Contains(data, []byte("socat exec:")) ||
		bytes.Contains(data, []byte("socat tcp-connect")) ||
		bytes.Contains(data, []byte("netcat -e")) ||
		bytes.Contains(data, []byte("ncat -e")) {
		return true
	}

	// Python socket & shell primitives
	if bytes.Contains(data, []byte("socket.socket")) ||
		bytes.Contains(data, []byte("os.dup2(")) ||
		bytes.Contains(data, []byte("pty.spawn(")) ||
		bytes.Contains(data, []byte("subprocess.call")) ||
		bytes.Contains(data, []byte("subprocess.Popen")) ||
		bytes.Contains(data, []byte("socket.connect(")) {
		return true
	}

	// Dynamic evaluation & webshell backdoor superglobals
	if bytes.Contains(data, []byte("$_POST")) ||
		bytes.Contains(data, []byte("$_GET")) ||
		bytes.Contains(data, []byte("$_REQUEST")) ||
		bytes.Contains(data, []byte("eval(")) ||
		bytes.Contains(data, []byte("assert(")) ||
		bytes.Contains(data, []byte("base64_decode(")) ||
		bytes.Contains(data, []byte("shell_exec(")) ||
		bytes.Contains(data, []byte("passthru(")) ||
		bytes.Contains(data, []byte("fsockopen(")) ||
		bytes.Contains(data, []byte("child_process")) ||
		bytes.Contains(data, []byte("b374k")) ||
		bytes.Contains(data, []byte("weevely")) {
		return true
	}

	// Stealth droppers, lockers, hooks & exfil
	if bytes.Contains(data, []byte("curl -s")) ||
		bytes.Contains(data, []byte("curl -fsSL")) ||
		bytes.Contains(data, []byte("wget -q")) ||
		bytes.Contains(data, []byte(" | /bin/bash")) ||
		bytes.Contains(data, []byte(" | /bin/sh")) ||
		bytes.Contains(data, []byte(" | bash")) ||
		bytes.Contains(data, []byte(" | sh")) ||
		bytes.Contains(data, []byte("Fernet(")) ||
		bytes.Contains(data, []byte("cryptography.fernet")) ||
		bytes.Contains(data, []byte("ChaCha20")) ||
		bytes.Contains(data, []byte("pam_exec.so")) ||
		bytes.Contains(data, []byte("pam_script.so")) ||
		bytes.Contains(data, []byte("LD_PRELOAD=")) ||
		bytes.Contains(data, []byte("LD_AUDIT=")) ||
		bytes.Contains(data, []byte("powershell -enc")) ||
		bytes.Contains(data, []byte("powershell -EncodedCommand")) ||
		bytes.Contains(data, []byte("pwsh -enc")) ||
		bytes.Contains(data, []byte("pwsh -EncodedCommand")) ||
		bytes.Contains(data, []byte("rclone copy")) ||
		bytes.Contains(data, []byte("rclone sync")) ||
		bytes.Contains(data, []byte("transfer.sh")) ||
		bytes.Contains(data, []byte("/proc/net/tcp")) ||
		bytes.Contains(data, []byte("/proc/net/tcp6")) {
		return true
	}

	return false
}

// isScriptOrTextCandidate checks if the file has characteristics of an interpretable script,
// configuration file, or text payload rather than a binary asset (image, media, archive, database, compiled binary).
//   - Files with shebang are always inspected.
//   - Media / archive files outside volatile/web paths are rejected immediately by extension without token scanning.
//   - Text-like files (printable ASCII + whitespace >= 85% in first 4KB) are always inspected, catching
//     shebang-less Python, Bash, Perl, PHP, Ruby, etc.
//   - Binary files outside volatile/web paths are skipped.
//
// isScriptOrTextCandidate checks if the file has characteristics of an interpretable script,
// configuration file, or text payload rather than a binary asset (image, media, archive, database, compiled binary).
// - Files with shebang are always inspected.
// - Files with any execute bit (+x) that carry script attack primitives are always inspected regardless of text-likeness.
// - Media / archive files outside volatile/web/user-app paths are rejected immediately by extension without token scanning.
// - Text-like files (printable ASCII + whitespace >= 85% in first 4KB) are always inspected.
// - Files inside volatile/web/user-app/persistence paths that contain active script attack tokens are inspected even if non-text.
func isScriptOrTextCandidate(path string, data []byte, cfg *config.Config, modeOpt ...os.FileMode) bool {
	if len(data) == 0 || IsELF(data) || bytes.HasPrefix(data, []byte("!<arch>\n")) {
		return false
	}

	// Non-ELF binary container formats must never reach the text heuristics:
	// PE images (MZ), Mach-O (32/64/fat), and Java class files start with
	// enough printable bytes that a .NET DLL can otherwise parse as "text"
	// and trip script signatures on embedded resource strings.
	if isBinaryContainer(data) {
		return false
	}

	// 1. Always inspect files with shebang
	if len(data) >= 2 && data[0] == '#' && data[1] == '!' {
		return true
	}

	// Determine execute bit (+x)
	isExec := false
	if len(modeOpt) > 0 {
		isExec = (modeOpt[0] & 0111) != 0
	} else if fi, err := os.Stat(path); err == nil {
		isExec = (fi.Mode() & 0111) != 0
	}

	// 2. Always inspect executable files carrying active attack tokens regardless of text-likeness.
	// Bash and shells strip NUL bytes during script execution, so an executable script padded
	// with NUL bytes (>15%) must never evade inspection.
	if isExec && hasScriptAttackToken(data) {
		return true
	}

	cleaned := filepath.Clean(path)
	inVolatileOrWeb := isVolatileOrWebOrPersistencePath(cleaned, cfg)

	// 3. Fast rejection of known static media/archive assets outside volatile/web paths
	if !inVolatileOrWeb && isMediaOrArchiveExt(cleaned) {
		return false
	}

	// 3b. Rejection of compiled language source files outside volatile/web paths without shebang or execute bit
	if !inVolatileOrWeb && !isExec && isCompiledSourceExt(cleaned) {
		return false
	}

	// 4. Fast text-likeness ratio: printable ASCII + whitespace >= 85% in first 4KB.
	// Closes shebang-less script bypasses (Python socket shells, Bash, Perl, PHP).
	if isTextLikeness(data) {
		return true
	}

	// 5. For non-text or binary-like files: only inspect if inside volatile, web, or persistence
	// paths AND carrying high-specificity attack tokens (e.g. dropped script inside .dat/.bin, or embedded payload).
	if inVolatileOrWeb && hasScriptAttackToken(data) {
		return true
	}

	return false
}

// CheckAllSuspiciousScriptContent evaluates file bytes for all matching malicious script patterns,
// including interactive/encrypted reverse shells, netcat/socat listeners, procfs manipulation,
// webshells, droppers, ransomware encryptors, and data exfiltration routines.
// Files larger than 2MB are evaluated in sliding overlapping chunks (1MB window, 64KB overlap)
// to prevent middle-of-file evasion attacks while maintaining strictly bounded memory usage.
func CheckAllSuspiciousScriptContent(path string, data []byte, pkgDB pkgdb.PackageDB, cfg *config.Config, modeOpt ...os.FileMode) []*HeuristicMatch {
	if !isScriptOrTextCandidate(path, data, cfg, modeOpt...) {
		return nil
	}

	cleaned := filepath.Clean(path)

	// Documentation metadata (.dist-info, .egg-info, markdown, rst) contains benign example setup commands
	isDoc := strings.Contains(cleaned, ".dist-info/") || strings.Contains(cleaned, ".egg-info/") ||
		strings.HasSuffix(cleaned, ".md") || strings.HasSuffix(cleaned, ".rst") || strings.HasSuffix(cleaned, ".txt")
	isTest := strings.Contains(cleaned, "/test/") || strings.Contains(cleaned, "/tests/") ||
		strings.HasPrefix(filepath.Base(cleaned), "test_") || strings.Contains(filepath.Base(cleaned), "_test.")

	// Check if path is in temporary or volatile execution directories (/tmp, /var/tmp, /dev/shm, /run)
	isInTemp := strings.HasPrefix(cleaned, "/tmp/") || strings.HasPrefix(cleaned, "/var/tmp/") ||
		strings.HasPrefix(cleaned, "/dev/shm/") || strings.HasPrefix(cleaned, "/run/") ||
		cleaned == "/tmp" || cleaned == "/var/tmp" || cleaned == "/dev/shm"
	if cfg != nil && len(cfg.Scan.TempDirs) > 0 {
		for _, td := range cfg.Scan.TempDirs {
			tdClean := filepath.Clean(td)
			if cleaned == tdClean || strings.HasPrefix(cleaned, tdClean+string(filepath.Separator)) {
				isInTemp = true
				break
			}
		}
	}

	if len(data) <= 2*1024*1024 {
		return evaluateScriptChunk(cleaned, data, isDoc, isTest, isInTemp, cfg)
	}

	// Sliding overlapping chunk analysis for large files (>2MB) to prevent middle-of-file evasion
	const chunkSize = 1024 * 1024
	const overlap = 64 * 1024
	const step = chunkSize - overlap
	const maxScanBytes = 16 * 1024 * 1024

	wasTruncated := true
	var chunks [][]byte

	if len(data) <= maxScanBytes {
		for start := 0; start < len(data); start += step {
			end := start + chunkSize
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[start:end])
			if end == len(data) {
				break
			}
		}
	} else {
		wasTruncated = true
		for start := 0; start < maxScanBytes; start += step {
			end := start + chunkSize
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[start:end])
			if end >= maxScanBytes {
				break
			}
		}
		// Also inspect the final 1MB tail
		tailStart := len(data) - chunkSize
		if tailStart < 0 {
			tailStart = 0
		}
		chunks = append(chunks, data[tailStart:])
	}

	var allMatches []*HeuristicMatch
	seen := make(map[string]bool)

	for _, chunk := range chunks {
		cMatches := evaluateScriptChunk(cleaned, chunk, isDoc, isTest, isInTemp, cfg)
		for _, m := range cMatches {
			if !seen[m.Name] {
				seen[m.Name] = true
				if wasTruncated {
					m.Truncated = true
				}
				allMatches = append(allMatches, m)
			}
		}
	}

	return allMatches
}

func evaluateScriptChunk(cleaned string, data []byte, isDoc, isTest, isInTemp bool, cfg *config.Config) []*HeuristicMatch {
	matches := evaluateScriptChunkRaw(cleaned, data, isDoc, isTest, isInTemp, cfg)

	// Anti-evasion: if potential shell quoting/concatenation evasion is present, evaluate dequoted stream
	if len(data) <= 1024*1024 {
		if dequoted := tryShellDequote(data); dequoted != nil {
			deqMatches := evaluateScriptChunkRaw(cleaned, dequoted, isDoc, isTest, isInTemp, cfg)
			for _, dm := range deqMatches {
				exists := false
				for _, m := range matches {
					if m.Name == dm.Name {
						exists = true
						break
					}
				}
				if !exists {
					dm.Reason += " (detected via shell de-quoting anti-evasion)"
					matches = append(matches, dm)
				}
			}
		}
	}

	return matches
}

var reFrameworkReferences = regexp.MustCompile(`(?i)meterpreter > |use exploit/multi/handler|windows/x64/meterpreter/reverse_tcp`)

func evaluateScriptChunkRaw(cleaned string, data []byte, isDoc, isTest, isInTemp bool, cfg *config.Config) []*HeuristicMatch {
	var matches []*HeuristicMatch
	// Payload builders and framework documentation are dual-use. Keep the
	// native counterpart consistent with the embedded contextual YARA rule.
	if bytes.Contains(data, []byte("msfvenom -p linux/")) || reFrameworkReferences.Match(data) {
		matches = append(matches, &HeuristicMatch{Name: "Linux_Malware_Botnet_Framework_Strings",
			Reason: "Offensive framework reference; independent execution or persistence evidence is required",
			Score:  60, Severity: report.SeverityWarning})
	}

	// If documentation metadata outside volatile temp directories, suppress non-critical text examples.
	// Documentation files (.md/.rst/.txt, dist-info) are a live staging channel for droppers, webshells,
	// exfil tooling, and linker hooks — those families are critical signals and always fire here. Pure
	// docs that do trip them remain verdict-safe via the doc_metadata context profile (DetermineVerdict),
	// so visibility is gained without escalating benign install documentation.
	if isDoc && !isInTemp {
		hasCriticalSignal := (bytes.Contains(data, []byte("/proc/")) && reProcHiding.Match(data)) ||
			((bytes.Contains(data, []byte("s_client")) || bytes.Contains(data, []byte("mkfifo"))) && reOpenSSLRevShell.Match(data)) ||
			((bytes.Contains(data, []byte("/dev/tcp")) || bytes.Contains(data, []byte("/dev/udp"))) && reRevShellInteractive.Match(data)) ||
			((bytes.Contains(data, []byte("nc")) || bytes.Contains(data, []byte("netcat")) || bytes.Contains(data, []byte("ncat"))) && reNetcatRevShell.Match(data)) ||
			(bytes.Contains(data, []byte("socat")) && reSocatRevShell.Match(data)) ||
			((bytes.Contains(data, []byte("socket")) || bytes.Contains(data, []byte("os.dup2")) || bytes.Contains(data, []byte("pty.spawn"))) && reInlineScriptRev.Match(data)) ||
			((bytes.Contains(data, []byte("Fernet")) || bytes.Contains(data, []byte("fernet")) || bytes.Contains(data, []byte("Cipher")) || bytes.Contains(data, []byte("cipher")) || bytes.Contains(data, []byte("AES")) || bytes.Contains(data, []byte("ChaCha20"))) && reRansomwareScript.Match(data)) ||
			((bytes.Contains(data, []byte("pwsh")) || bytes.Contains(data, []byte("powershell"))) && rePowerShellEncoded.Match(data)) ||
			((bytes.Contains(data, []byte("pam_exec")) || bytes.Contains(data, []byte("pam_script"))) && rePamExecHook.Match(data)) ||
			((bytes.Contains(data, []byte("curl")) || bytes.Contains(data, []byte("wget")) || bytes.Contains(data, []byte("fetch")) || bytes.Contains(data, []byte("aria2c"))) && reDownloadAndExec.Match(data)) ||
			(bytes.Contains(data, []byte("$_")) && reWebshellGeneric.Match(data)) ||
			((bytes.Contains(data, []byte("password")) || bytes.Contains(data, []byte("pass")) || bytes.Contains(data, []byte("shell")) || bytes.Contains(data, []byte("b374k")) || bytes.Contains(data, []byte("wso")) || bytes.Contains(data, []byte("c99")) || bytes.Contains(data, []byte("r57")) || bytes.Contains(data, []byte("weevely")) || bytes.Contains(data, []byte("alfa")) || bytes.Contains(data, []byte("$_"))) && reWebshellTraits.Match(data)) ||
			((bytes.Contains(data, []byte("bind")) || bytes.Contains(data, []byte("listen"))) && reExfilServer.Match(data)) ||
			((bytes.Contains(data, []byte("rclone")) || bytes.Contains(data, []byte("mega")) || bytes.Contains(data, []byte("s3")) || bytes.Contains(data, []byte("gsutil")) || bytes.Contains(data, []byte("gcloud")) || bytes.Contains(data, []byte("azcopy")) || bytes.Contains(data, []byte("s5cmd")) || bytes.Contains(data, []byte("transfer.sh")) || bytes.Contains(data, []byte("file.io")) || bytes.Contains(data, []byte("bashupload")) || bytes.Contains(data, []byte("catbox")) || bytes.Contains(data, []byte("0x0.st"))) && reCloudExfilTool.Match(data)) ||
			((bytes.Contains(data, []byte("LD_")) || bytes.Contains(data, []byte("ld.so"))) && linkerHookMatch(data))

		if !hasCriticalSignal {
			return matches
		}
	}

	// If unit test file, mock server listeners are benign test fixtures
	if isTest && (bytes.Contains(data, []byte("bind")) || bytes.Contains(data, []byte("listen"))) && reExfilServer.Match(data) {
		hasRealThreat := ((bytes.Contains(data, []byte("/dev/tcp")) || bytes.Contains(data, []byte("/dev/udp"))) && reRevShellInteractive.Match(data)) ||
			((bytes.Contains(data, []byte("Fernet")) || bytes.Contains(data, []byte("fernet")) || bytes.Contains(data, []byte("Cipher")) || bytes.Contains(data, []byte("cipher")) || bytes.Contains(data, []byte("AES")) || bytes.Contains(data, []byte("ChaCha20"))) && reRansomwareScript.Match(data))
		if !hasRealThreat {
			return matches
		}
	}

	// 1. Process hiding via procfs mount manipulation
	if bytes.Contains(data, []byte("/proc/")) && reProcHiding.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Process_Hiding_Procfs",
			Reason:   fmt.Sprintf("Stealth process hiding via procfs tmpfs/bind mount manipulation in %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 2. Encrypted OpenSSL reverse shell
	if (bytes.Contains(data, []byte("s_client")) || bytes.Contains(data, []byte("mkfifo"))) && reOpenSSLRevShell.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_OpenSSL_Reverse_Shell",
			Reason:   fmt.Sprintf("Encrypted OpenSSL interactive reverse shell payload in %s", filepath.Base(cleaned)),
			Score:    95,
			Severity: report.SeverityAlert,
		})
	}

	// 3. Interactive bash/sh /dev/tcp or /dev/udp reverse shell
	if (bytes.Contains(data, []byte("/dev/tcp")) || bytes.Contains(data, []byte("/dev/udp"))) && reRevShellInteractive.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Reverse_Shell_Interactive",
			Reason:   fmt.Sprintf("Interactive reverse shell command payload (/dev/tcp redirection) in script %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 4. Netcat reverse shell
	if (bytes.Contains(data, []byte("nc")) || bytes.Contains(data, []byte("netcat")) || bytes.Contains(data, []byte("ncat"))) && reNetcatRevShell.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Netcat_Reverse_Shell",
			Reason:   fmt.Sprintf("Netcat interactive reverse shell payload in script %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 5. Socat reverse shell (including openssl-connect)
	if bytes.Contains(data, []byte("socat")) && reSocatRevShell.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Socat_Reverse_Shell",
			Reason:   fmt.Sprintf("Socat interactive reverse shell payload in script %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 6. Inline interpreter reverse shell (Python, Perl, PHP, Ruby, Lua, Node)
	if (bytes.Contains(data, []byte("socket")) || bytes.Contains(data, []byte("Socket")) || bytes.Contains(data, []byte("tcp")) || bytes.Contains(data, []byte("fsockopen")) || bytes.Contains(data, []byte("pty")) || bytes.Contains(data, []byte("child_process"))) && reInlineScriptRev.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Reverse_Shell_Inline",
			Reason:   fmt.Sprintf("Inline interpreter network reverse shell payload in script %s", filepath.Base(cleaned)),
			Score:    85,
			Severity: report.SeverityAlert,
		})
	}

	// 7. Generic PHP webshell / backdoor evaluation
	if bytes.Contains(data, []byte("$_")) && reWebshellGeneric.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Webshell_PHP_Generic_Backdoor",
			Reason:   fmt.Sprintf("Dynamic evaluation webshell backdoor payload in %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 8. Webshell behavioral traits (login hash + eval, upload/file manager execution)
	if (bytes.Contains(data, []byte("password")) || bytes.Contains(data, []byte("pass")) || bytes.Contains(data, []byte("shell")) || bytes.Contains(data, []byte("b374k")) || bytes.Contains(data, []byte("wso")) || bytes.Contains(data, []byte("c99")) || bytes.Contains(data, []byte("r57")) || bytes.Contains(data, []byte("weevely")) || bytes.Contains(data, []byte("alfa")) || bytes.Contains(data, []byte("$_"))) && reWebshellTraits.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Webshell_Traits",
			Reason:   fmt.Sprintf("Webshell behavioral traits and command interface in %s", filepath.Base(cleaned)),
			Score:    70,
			Severity: report.SeverityWarning,
		})
	}

	// 9. Download and execute dropper (curl/wget | sh)
	if (bytes.Contains(data, []byte("curl")) || bytes.Contains(data, []byte("wget")) || bytes.Contains(data, []byte("fetch")) || bytes.Contains(data, []byte("aria2c"))) && reDownloadAndExec.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Download_And_Execute",
			Reason:   fmt.Sprintf("Remote download-and-pipe execution payload (curl/wget | sh) in script %s", filepath.Base(cleaned)),
			Score:    65,
			Severity: report.SeverityWarning,
		})
	}

	// 10. Python / Script Ransomware Encryptor
	if (bytes.Contains(data, []byte("Fernet")) || bytes.Contains(data, []byte("fernet")) || bytes.Contains(data, []byte("Cipher")) || bytes.Contains(data, []byte("cipher")) || bytes.Contains(data, []byte("AES")) || bytes.Contains(data, []byte("ChaCha20"))) && reRansomwareScript.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Python_Ransomware_Encryptor",
			Reason:   fmt.Sprintf("Automated file encryption and ransomware locker routine in script %s", filepath.Base(cleaned)),
			Score:    95,
			Severity: report.SeverityAlert,
		})
	}

	// 11. Data Exfiltration Stealer
	if !isDoc && (!isTest || isInTemp) && (bytes.Contains(data, []byte("send")) || bytes.Contains(data, []byte("post")) || bytes.Contains(data, []byte("exfil")) || bytes.Contains(data, []byte("stealer")) || bytes.Contains(data, []byte("b64encode"))) && reDataExfiltration.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Data_Exfiltration_Stealer",
			Reason:   fmt.Sprintf("Automated filesystem harvesting and network exfiltration routine in script %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 12. C2 Data Exfiltration Collection Server
	if (bytes.Contains(data, []byte("bind")) || bytes.Contains(data, []byte("listen"))) && reExfilServer.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_C2_Exfiltration_Server",
			Reason:   fmt.Sprintf("Command-and-control exfiltration listener and data collection server in script %s", filepath.Base(cleaned)),
			Score:    75,
			Severity: report.SeverityWarning,
		})
	}

	// 13. Encoded PowerShell command execution
	if (bytes.Contains(data, []byte("pwsh")) || bytes.Contains(data, []byte("powershell"))) && rePowerShellEncoded.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_PowerShell_Encoded_Execution",
			Reason:   fmt.Sprintf("Encoded PowerShell payload execution (-EncodedCommand) in %s", filepath.Base(cleaned)),
			Score:    85,
			Severity: report.SeverityAlert,
		})
	}

	// 14. Pluggable Authentication Module (PAM) execution hook
	if (bytes.Contains(data, []byte("pam_exec")) || bytes.Contains(data, []byte("pam_script"))) && rePamExecHook.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Persistence_PAM_Exec_Suspicious",
			Reason:   fmt.Sprintf("Pluggable Authentication Module (PAM) execution hook targeting volatile/unprivileged path in %s", filepath.Base(cleaned)),
			Score:    90,
			Severity: report.SeverityAlert,
		})
	}

	// 15. Dynamic linker hijack — value-inspected (volatile/relative/missing library targets, ld.so preload/audit config)
	if (bytes.Contains(data, []byte("LD_")) || bytes.Contains(data, []byte("ld.so"))) && linkerHookMatch(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Persistence_Linker_Audit_Hijack",
			Reason:   fmt.Sprintf("Dynamic linker intercept hook referencing a volatile or relative library path, or ld.so preload/audit configuration, in %s", filepath.Base(cleaned)),
			Score:    85,
			Severity: report.SeverityAlert,
		})
	}

	// 16. Automated cloud exfiltration tool
	if (bytes.Contains(data, []byte("rclone")) || bytes.Contains(data, []byte("mega")) || bytes.Contains(data, []byte("s3")) || bytes.Contains(data, []byte("gsutil")) || bytes.Contains(data, []byte("gcloud")) || bytes.Contains(data, []byte("azcopy")) || bytes.Contains(data, []byte("s5cmd")) || bytes.Contains(data, []byte("transfer.sh")) || bytes.Contains(data, []byte("file.io")) || bytes.Contains(data, []byte("bashupload")) || bytes.Contains(data, []byte("catbox")) || bytes.Contains(data, []byte("0x0.st"))) && reCloudExfilTool.Match(data) {
		matches = append(matches, &HeuristicMatch{
			Name:     "Script_Cloud_Exfiltration_Tool",
			Reason:   fmt.Sprintf("Automated cloud exfiltration staging/transfer command in %s", filepath.Base(cleaned)),
			Score:    80,
			Severity: report.SeverityWarning,
		})
	}

	return matches
}

// heuristicMatchOffset re-locates the first match of a named script heuristic
// within data, for matched-line snippet capture on the finding path. It runs
// only when a finding has already been produced, so the extra regex pass is
// negligible. Returns -1 when the rule has no positional pattern or does not
// re-match (e.g. linker hijack decided by value inspection, not one regex).
func heuristicMatchOffset(name string, data []byte) int {
	var re *regexp.Regexp
	switch name {
	case "Script_Process_Hiding_Procfs":
		re = reProcHiding
	case "Script_OpenSSL_Reverse_Shell":
		re = reOpenSSLRevShell
	case "Script_Reverse_Shell_Interactive":
		re = reRevShellInteractive
	case "Script_Netcat_Reverse_Shell":
		re = reNetcatRevShell
	case "Script_Socat_Reverse_Shell":
		re = reSocatRevShell
	case "Script_Reverse_Shell_Inline":
		re = reInlineScriptRev
	case "Webshell_PHP_Generic_Backdoor":
		re = reWebshellGeneric
	case "Script_Webshell_Traits":
		re = reWebshellTraits
	case "Script_Download_And_Execute":
		re = reDownloadAndExec
	case "Script_Python_Ransomware_Encryptor":
		re = reRansomwareScript
	case "Script_Data_Exfiltration_Stealer":
		re = reDataExfiltration
	case "Script_C2_Exfiltration_Server":
		re = reExfilServer
	case "Script_PowerShell_Encoded_Execution":
		re = rePowerShellEncoded
	case "Persistence_PAM_Exec_Suspicious":
		re = rePamExecHook
	case "Script_Cloud_Exfiltration_Tool":
		re = reCloudExfilTool
	case "Persistence_Linker_Audit_Hijack":
		if loc := reLinkerHookDirect.FindIndex(data); loc != nil {
			return loc[0]
		}
		if loc := reLinkerHookValue.FindIndex(data); loc != nil {
			return loc[0]
		}
		return -1
	default:
		return -1
	}
	loc := re.FindIndex(data)
	if loc == nil {
		return -1
	}
	return loc[0]
}

// CheckSuspiciousScriptContent evaluates file bytes for malicious script patterns,
// returning the highest-scoring heuristic match for backward compatibility.
func CheckSuspiciousScriptContent(path string, data []byte, pkgDB pkgdb.PackageDB, cfg *config.Config) *HeuristicMatch {
	matches := CheckAllSuspiciousScriptContent(path, data, pkgDB, cfg)
	if len(matches) == 0 {
		return nil
	}
	best := matches[0]
	for _, m := range matches[1:] {
		if m.Score > best.Score {
			best = m
		}
	}
	return best
}

// CheckTrojanedPackageBinary checks whether a file in standard system directories
// has a checksum mismatch against the package manager database. MD5 digests
// (dpkg, older RPM) are verified first; when the package records only SHA-256
// file digests (rpm >= 4.15 default on Fedora/RHEL 9+), actualSHA256 is used.
func CheckTrojanedPackageBinary(path string, actualMD5 string, actualSHA256 string, pkgDB pkgdb.PackageDB, cfg *config.Config) *HeuristicMatch {
	if pkgDB == nil || (actualMD5 == "" && actualSHA256 == "") {
		return nil
	}
	cleaned := filepath.Clean(path)
	systemDirs := []string{
		"/bin",
		"/sbin",
		"/usr/bin",
		"/usr/sbin",
		"/usr/lib",
		"/usr/lib64",
		"/usr/libexec",
		"/lib",
		"/lib64",
		"/lib32",
		"/boot",
		// Package data/scripts under /usr/share are digest-verified too — reachable
		// via the pkgdb lazy per-package digest fallback (no resident cost).
		// /etc is intentionally absent: admin-edited conffiles would false-alert.
		"/usr/share",
	}
	inSystemDir := false
	for _, sysDir := range systemDirs {
		if strings.HasPrefix(cleaned, sysDir+"/") || cleaned == sysDir {
			inSystemDir = true
			break
		}
	}
	if !inSystemDir {
		return nil
	}

	match, expectedMD5, hasDigest := pkgDB.VerifyDigest(cleaned, actualMD5)
	if hasDigest && !match {
		score := config.DefaultScoreTrojanedPackageBinary
		if cfg != nil && cfg.Scan.ScoreTrojanedPackageBinary > 0 {
			score = cfg.Scan.ScoreTrojanedPackageBinary
		}
		return &HeuristicMatch{
			Name:     "Trojaned_Package_Binary_Modified",
			Reason:   fmt.Sprintf("System binary MD5 mismatch against package database (expected: %s, actual: %s)", expectedMD5, actualMD5),
			Score:    score,
			Severity: report.SeverityAlert,
		}
	}
	if hasDigest {
		return nil // MD5 digest recorded and matched; SHA-256 not consulted
	}

	// No MD5 digest recorded for this file: try SHA-256 (rpm >= 4.15 default
	// on Fedora/RHEL 9+).
	matchSHA, expectedSHA, hasSHA := pkgDB.VerifyDigestSHA256(cleaned, actualSHA256)
	if hasSHA && !matchSHA {
		score := config.DefaultScoreTrojanedPackageBinary
		if cfg != nil && cfg.Scan.ScoreTrojanedPackageBinary > 0 {
			score = cfg.Scan.ScoreTrojanedPackageBinary
		}
		return &HeuristicMatch{
			Name:     "Trojaned_Package_Binary_Modified",
			Reason:   fmt.Sprintf("System binary SHA-256 mismatch against package database (expected: %s, actual: %s)", expectedSHA, actualSHA256),
			Score:    score,
			Severity: report.SeverityAlert,
		}
	}
	return nil
}
