package scanner

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"aether/internal/config"
	"aether/internal/pkgdb"
	"aether/internal/report"
)

// Linux file capability xattr (security.capability) decoding constants per
// include/uapi/linux/capability.h. Format verified empirically against
// setcap'd system binaries: a v2 xattr is 20 bytes — magic_etc u32 followed by
// two {permitted, inheritable} u32 pairs; the effective flag lives in bit 0 of
// magic_etc (VFS_CAP_FLAGS_EFFECTIVE). v1 stores an explicit effective u32
// (16 bytes total); v3 adds a 4-byte namespaced rootid (24 bytes total).
const (
	vfsCapFlagsEffective = 0x00000001
	vfsCapRevision1      = 0x00
	vfsCapRevision2      = 0x02
	vfsCapRevision3      = 0x04

	securityCapabilityXattr = "security.capability"
	maxCapabilityXattrSize  = 128 // real v1/v2/v3 xattrs are 16/20/24 bytes; larger is malformed
)

// Capability bit positions (linux/cred.h). Dangerous bits on an unowned
// executable are immediate privilege-escalation primitives: kernel module
// tampering, raw device/IO access, arbitrary process memory access, full
// filesystem override, identity change, device node creation, and eBPF
// program loading.
const (
	capDACOverride   = 1
	capDACReadSearch = 2
	capSetGID        = 6
	capSetUID        = 7
	capSysModule     = 16
	capSysRawIO      = 17
	capSysPtrace     = 19
	capSysAdmin      = 21
	capMknod         = 27
	capBPF           = 39
)

var dangerousFileCaps = []uint{
	capDACOverride,
	capDACReadSearch,
	capSetGID,
	capSetUID,
	capSysModule,
	capSysRawIO,
	capSysPtrace,
	capSysAdmin,
	capMknod,
	capBPF,
}

var dangerousFileCapNames = map[uint]string{
	capDACOverride:   "cap_dac_override",
	capDACReadSearch: "cap_dac_read_search",
	capSetGID:        "cap_setgid",
	capSetUID:        "cap_setuid",
	capSysModule:     "cap_sys_module",
	capSysRawIO:      "cap_sys_rawio",
	capSysPtrace:     "cap_sys_ptrace",
	capSysAdmin:      "cap_sys_admin",
	capMknod:         "cap_mknod",
	capBPF:           "cap_bpf",
}

// decodeFileCapability parses the raw security.capability xattr bytes and
// returns the permitted capability set and whether the effective flag is set.
// ok is false for malformed or unsupported revision data.
func decodeFileCapability(x []byte) (permitted uint64, effective bool, ok bool) {
	if len(x) < 4 {
		return 0, false, false
	}
	magic := binary.LittleEndian.Uint32(x[0:4])
	switch magic >> 24 {
	case vfsCapRevision1:
		// v1: magic_etc + one {permitted, inheritable, effective} u32 triple (16 bytes)
		if len(x) < 16 {
			return 0, false, false
		}
		permitted = uint64(binary.LittleEndian.Uint32(x[4:8]))
		effective = binary.LittleEndian.Uint32(x[12:16]) != 0
		return permitted, effective, true
	case vfsCapRevision2:
		// v2: magic_etc + two {permitted, inheritable} u32 pairs (20 bytes)
		if len(x) < 20 {
			return 0, false, false
		}
		permitted = uint64(binary.LittleEndian.Uint32(x[4:8])) | uint64(binary.LittleEndian.Uint32(x[12:16]))<<32
		effective = magic&vfsCapFlagsEffective != 0
		return permitted, effective, true
	case vfsCapRevision3:
		// v3: v2 layout plus a 4-byte namespaced rootid (24 bytes)
		if len(x) < 24 {
			return 0, false, false
		}
		permitted = uint64(binary.LittleEndian.Uint32(x[4:8])) | uint64(binary.LittleEndian.Uint32(x[12:16]))<<32
		effective = magic&vfsCapFlagsEffective != 0
		return permitted, effective, true
	}
	return 0, false, false
}

// hasDangerousFileCaps reports whether the capability set contains an
// escalation-relevant bit from the dangerous set.
func hasDangerousFileCaps(caps uint64) bool {
	for _, bit := range dangerousFileCaps {
		if caps&(1<<bit) != 0 {
			return true
		}
	}
	return false
}

// dangerousFileCapList renders the dangerous capabilities present in the set
// as a comma-separated name list for the finding reason.
func dangerousFileCapList(caps uint64) string {
	var names []string
	for _, bit := range dangerousFileCaps {
		if caps&(1<<bit) != 0 {
			names = append(names, dangerousFileCapNames[bit])
		}
	}
	return strings.Join(names, ", ")
}

// fileCapVolatileDir reports whether the path lives inside a volatile
// execution directory (/tmp, /var/tmp, /dev/shm, /run) or an operator-configured
// temporary directory.
func fileCapVolatileDir(path string, cfg *config.Config) bool {
	cleaned := filepath.Clean(path)
	volatilePrefixes := []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/"}
	for _, p := range volatilePrefixes {
		if strings.HasPrefix(cleaned, p) {
			return true
		}
	}
	if cfg != nil {
		for _, td := range cfg.Scan.TempDirs {
			tdClean := filepath.Clean(td)
			if cleaned == tdClean || strings.HasPrefix(cleaned, tdClean+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

// parentWorldWritable reports whether the file's parent directory is
// world-writable (any user can swap the file for a trojan of their own).
// Lstat is used so a symlinked parent is not followed.
func parentWorldWritable(path string) bool {
	parent := filepath.Dir(filepath.Clean(path))
	if parent == "/" || parent == "." {
		return false
	}
	var st unix.Stat_t
	if err := unix.Lstat(parent, &st); err != nil {
		return false
	}
	return st.Mode&unix.S_IWOTH != 0
}

// CheckFileCapabilities inspects the security.capability xattr of an
// executable file. File capabilities are the modern successor to SUID drops
// (setcap bypasses mode-bit heuristics entirely), so they are evaluated with
// the same escalation matrix:
//   - package-managed executables are exempt (ping/dumpcap ship cap_net_raw legitimately),
//   - an executable in a volatile or world-writable directory is an ALERT,
//   - dangerous capability bits (cap_sys_admin, cap_sys_ptrace, cap_bpf, ...) on an
//     unowned executable are a WARNING,
//   - any other file capability on an unowned executable is a NOTICE.
//
// The xattr is read via Fgetxattr on the already-open safeopen file descriptor,
// so O_NOFOLLOW symlink semantics are inherited and no additional open occurs.
func CheckFileCapabilities(virtPath string, f *os.File, mode uint32, pkgDB pkgdb.PackageDB, cfg *config.Config) *HeuristicMatch {
	if f == nil || mode&0111 == 0 {
		return nil
	}

	buf := make([]byte, maxCapabilityXattrSize)
	n, err := unix.Fgetxattr(int(f.Fd()), securityCapabilityXattr, buf)
	if err != nil || n <= 0 {
		// ENODATA (no capability set), EOPNOTSUPP (filesystem without xattrs), etc.
		return nil
	}
	permitted, effective, ok := decodeFileCapability(buf[:n])
	if !ok {
		return nil
	}

	if pkgDB != nil {
		if _, owned := pkgDB.Owner(filepath.Clean(virtPath)); owned {
			return nil
		}
	}

	if fileCapVolatileDir(virtPath, cfg) || parentWorldWritable(virtPath) {
		score := config.DefaultScoreFileCapVolatile
		if cfg != nil && cfg.Scan.ScoreFileCapVolatile > 0 {
			score = cfg.Scan.ScoreFileCapVolatile
		}
		return &HeuristicMatch{
			Name:     "Heuristic_File_Capability_Volatile",
			Reason:   fmt.Sprintf("Executable file capability (setcap) granted in a volatile or world-writable directory (%s)", filepath.Clean(virtPath)),
			Score:    score,
			Severity: report.SeverityAlert,
		}
	}

	if effective && hasDangerousFileCaps(permitted) {
		score := config.DefaultScoreFileCapDangerous
		if cfg != nil && cfg.Scan.ScoreFileCapDangerous > 0 {
			score = cfg.Scan.ScoreFileCapDangerous
		}
		return &HeuristicMatch{
			Name:     "Heuristic_File_Capability_Dangerous",
			Reason:   fmt.Sprintf("Unowned executable carries dangerous file capabilities (%s) without package ownership", dangerousFileCapList(permitted)),
			Score:    score,
			Severity: report.SeverityWarning,
		}
	}

	score := config.DefaultScoreFileCapPresent
	if cfg != nil && cfg.Scan.ScoreFileCapPresent > 0 {
		score = cfg.Scan.ScoreFileCapPresent
	}
	return &HeuristicMatch{
		Name:     "Heuristic_File_Capability_Present",
		Reason:   fmt.Sprintf("Unowned executable carries a file capability (setcap) outside package management (effective: %v)", effective),
		Score:    score,
		Severity: report.SeverityNotice,
	}
}
