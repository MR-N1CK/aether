package process

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"aether/internal/config"
	"aether/internal/report"
)

// Unix-domain socket IPC versus network reverse shells.
//
// The reverse-shell detector flags an interactive process whose standard
// I/O is redirected to a socket. On real hosts a large share of such
// redirections are NOT network connections: terminals, session managers and
// agent harnesses pass stdio over Unix-domain socketpairs, and every one of
// those sockets is listed in /proc/net/unix. A genuine reverse shell must
// use an INET socket, which never appears there.
//
// The check therefore resolves each socket:[inode] stdio target against the
// Unix socket table. When every redirected descriptor resolves to a
// Unix-domain socket the signal is downgraded to a NOTICE-class local-IPC
// observation. When the table cannot be read (offline mounts, permission
// gaps) the set is nil and the detector fails closed: the original ALERT
// stands. Missing resolution must never silence a possible reverse shell.

// socketInode extracts the numeric inode from a procfs link target of the
// form "socket:[12345]", returning ok=false for anything else (pipes, ptys,
// regular files).
func socketInode(target string) (uint64, bool) {
	if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
		return 0, false
	}
	inner := target[len("socket:[") : len(target)-1]
	inode, err := strconv.ParseUint(inner, 10, 64)
	if err != nil {
		return 0, false
	}
	return inode, true
}

// LoadUnixSocketInodes parses the Unix-domain socket table for the given
// procfs root ("" means the live /proc). A nil map with a nil error means
// the table listed no sockets; an error means the table was unreadable and
// callers must fail closed.
func LoadUnixSocketInodes(procRoot string) (map[uint64]struct{}, error) {
	base := "/proc"
	if procRoot != "" {
		base = procRoot
	}
	data, err := os.ReadFile(filepath.Join(base, "net", "unix"))
	if err != nil {
		return nil, err
	}
	inodes := make(map[uint64]struct{})
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == 0 || line == "" {
			continue // header
		}
		fields := strings.Fields(line)
		// Columns: Num RefCount Protocol Flags Type St Inode [Path]
		if len(fields) < 7 {
			continue
		}
		inode, err := strconv.ParseUint(fields[6], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		inodes[inode] = struct{}{}
	}
	return inodes, nil
}

// stdioSocketsAreLocalIPC reports whether every socket-backed descriptor in
// targets resolves to a Unix-domain socket. unixInodes == nil fails closed.
func stdioSocketsAreLocalIPC(targets []string, unixInodes map[uint64]struct{}) bool {
	if unixInodes == nil {
		return false
	}
	sawSocket := false
	for _, t := range targets {
		if !strings.HasPrefix(t, "socket:[") {
			continue // ptys, pipes and files are not sockets at all
		}
		sawSocket = true
		inode, ok := socketInode(t)
		if !ok {
			return false
		}
		if _, isUnix := unixInodes[inode]; !isUnix {
			return false // INET socket: genuine network redirection
		}
	}
	return sawSocket
}

// maybeDowngradeLocalIPC rewrites a reverse-shell signal into a NOTICE-class
// local-IPC observation when every redirected descriptor is a Unix-domain
// socket. The returned signal is the caller's to use; nil means "no
// downgrade" only when the input was nil.
func maybeDowngradeLocalIPC(sig *ProcessSignal, info *ProcessInfo, unixInodes map[uint64]struct{}) *ProcessSignal {
	if sig == nil {
		return nil
	}
	targets := []string{info.StdinTarget, info.StdoutTarget}
	if !stdioSocketsAreLocalIPC(targets, unixInodes) {
		return sig // unchanged: INET redirection or unresolvable table
	}
	var redirected []string
	for _, t := range targets {
		if strings.HasPrefix(t, "socket:[") {
			redirected = append(redirected, t)
		}
	}
	return &ProcessSignal{
		RuleName: "Process_Local_IPC_Socket_Stdio",
		Reason: fmt.Sprintf("Interactive process %s (PID %d) standard I/O on Unix-domain socket(s) (%s) — local IPC, not a network reverse shell",
			info.Comm, info.PID, strings.Join(redirected, ", ")),
		Score:       config.DefaultScoreLocalIPCStdio,
		Severity:    report.SeverityNotice,
		IsPathBased: false,
		IsStrong:    false,
	}
}
