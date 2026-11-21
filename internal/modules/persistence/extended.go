package persistence

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aether/internal/config"
	"aether/internal/ioc"
	"aether/internal/pkgdb"
	"aether/internal/report"
	"aether/internal/safeopen"
)

// Extended persistence vectors: root-equivalent on-demand triggers and
// boot/network tampering that classic cron/systemd/SSH sweeps miss. All
// checks reuse the shared signal pipeline (CheckSuspiciousCommand,
// ConsolidateSignals) and package grounding for ownership exemptions.

// securityVendorDomains are commonly blackholed in /etc/hosts by tampering
// implants to blind EDR/AV update channels.
var securityVendorDomains = []string{
	"crowdstrike.com", "sentinelone.com", "sophos.com", "clamav.net",
	"kaspersky.com", "mcafee.com", "symantec.com", "norton.com",
	"bitdefender.com", "eset.com", "trendmicro.com", "malwarebytes.com",
	"paloaltonetworks.com", "trellix.com", "elastic.co",
}

// isVolatilePath reports whether a virtual path sits in a volatile directory.
func isVolatilePath(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") ||
		strings.HasPrefix(p, "/dev/shm/") || strings.HasPrefix(p, "/run/")
}

// pathOwnerIsPkg resolves whether a virtual path belongs to a package.
func pathOwnerIsPkg(pkgDB pkgdb.PackageDB, virtPath string) bool {
	if pkgDB == nil {
		return false
	}
	_, owned := pkgDB.Owner(filepath.Clean(virtPath))
	return owned
}

// resolveUnder re-roots a virtual path under the module root (cold-mount safe).
func resolveUnder(rootFS, virtPath string) (string, bool, error) {
	hostPath, _, isSymlink, err := safeopen.ResolveUnderRoot(rootFS, filepath.Clean(virtPath))
	return hostPath, isSymlink, err
}

// scanLines runs fn over each non-empty, non-comment line of data.
func scanLines(data []byte, fn func(lineNum int, line string)) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		fn(lineNum, line)
	}
}

// checkExecLine feeds an exec-style line through the shared command analyzer.
func checkExecLine(virtPath, line string, lineNum int, cfg *config.Config, rootFS string, pkgDB pkgdb.PackageDB) []*PersistenceSignal {
	return CheckSuspiciousCommand(line, lineNum, cfg, rootFS, true, pkgDB)
}

// fileUnowned reports whether the target file exists and is not package-owned.
func fileUnowned(rootFS, virtPath string, pkgDB pkgdb.PackageDB) bool {
	if pathOwnerIsPkg(pkgDB, virtPath) {
		return false
	}
	hostPath, _, _, err := safeopen.ResolveUnderRoot(rootFS, filepath.Clean(virtPath))
	if err != nil {
		return false
	}
	if _, statErr := os.Stat(hostPath); statErr != nil {
		return false
	}
	return true
}

// CheckExtendedOnDemandHooks inspects D-Bus activation, polkit rules,
// NetworkManager dispatcher, and DHCP hook persistence — root-equivalent
// on-demand triggers with no long-running process to spot.
func CheckExtendedOnDemandHooks(ctx context.Context, rootFS string, cfg *config.Config, pkgDB pkgdb.PackageDB, iocEngine ioc.Engine, cov *CheckCoverage) ([]report.Finding, error) {
	var findings []report.Finding

	scanScriptDir := func(dir string, ruleName string, score int, sev report.Severity, covName string) {
		hostDir, _, err := resolveUnder(rootFS, dir)
		if err != nil {
			return
		}
		entries, err := os.ReadDir(hostDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			virtFile := filepath.Join(dir, e.Name())
			cov.Inspected++
			data, _, err := SafeReadRegularFile(rootFS, virtFile, 512*1024)
			if err != nil {
				cov.RecordUnreadable(virtFile, err)
				continue
			}
			var signals []*PersistenceSignal
			if fileUnowned(rootFS, virtFile, pkgDB) {
				signals = append(signals, &PersistenceSignal{
					Class:      ClassUnowned,
					RuleName:   ruleName,
					Reason:     fmt.Sprintf("%s is not owned by any package: %s", covName, virtFile),
					Score:      score,
					Severity:   sev,
					LineNumber: 0,
				})
			}
			isScript := !strings.HasSuffix(virtFile, ".conf") && !strings.HasSuffix(virtFile, ".policy")
			if isScript {
				scanLines(data, func(lineNum int, line string) {
					signals = append(signals, checkExecLine(virtFile, line, lineNum, cfg, rootFS, pkgDB)...)
				})
			}
			if f := ConsolidateSignals(signals, virtFile, map[string]any{"file": virtFile}); f != nil {
				findings = append(findings, *f)
			}
		}
	}

	// D-Bus system/session activation services (Exec= lines run as root on demand)
	for _, dir := range []string{
		"/usr/share/dbus-1/system-services",
		"/usr/share/dbus-1/services",
		"/etc/dbus-1/system.d",
		"/etc/dbus-1/session.d",
	} {
		scanScriptDir(dir, "Persistence_DBUS_Unowned_Service", 55, report.SeverityWarning, "D-Bus activation file")
	}
	// D-Bus service files' Exec= lines get command analysis even when owned.
	for _, dir := range []string{"/usr/share/dbus-1/system-services", "/usr/share/dbus-1/services"} {
		hostDir, _, err := resolveUnder(rootFS, dir)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(hostDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			virtFile := filepath.Join(dir, e.Name())
			data, _, err := SafeReadRegularFile(rootFS, virtFile, 256*1024)
			if err != nil {
				continue
			}
			var signals []*PersistenceSignal
			scanLines(data, func(lineNum int, line string) {
				if strings.HasPrefix(line, "Exec=") || strings.HasPrefix(line, "User=") {
					signals = append(signals, checkExecLine(virtFile, line, lineNum, cfg, rootFS, pkgDB)...)
				}
			})
			if f := ConsolidateSignals(signals, virtFile, map[string]any{"file": virtFile}); f != nil {
				findings = append(findings, *f)
			}
		}
	}

	// polkit rules: JavaScript with polkit.spawn is a root-equivalent trigger
	for _, dir := range []string{"/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"} {
		hostDir, _, err := resolveUnder(rootFS, dir)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(hostDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".rules") {
				continue
			}
			virtFile := filepath.Join(dir, e.Name())
			cov.Inspected++
			data, _, err := SafeReadRegularFile(rootFS, virtFile, 512*1024)
			if err != nil {
				cov.RecordUnreadable(virtFile, err)
				continue
			}
			var signals []*PersistenceSignal
			if fileUnowned(rootFS, virtFile, pkgDB) {
				signals = append(signals, &PersistenceSignal{
					Class:      ClassUnowned,
					RuleName:   "Persistence_Polkit_Unowned_Rule",
					Reason:     fmt.Sprintf("polkit rules file is not owned by any package: %s", virtFile),
					Score:      45,
					Severity:   report.SeverityNotice,
					LineNumber: 0,
				})
			}
			scanLines(data, func(lineNum int, line string) {
				lower := strings.ToLower(line)
				if strings.Contains(lower, "polkit.spawn") || strings.Contains(lower, "polkit.exec") {
					if isVolatilePath(strings.TrimSpace(line)) || strings.Contains(lower, "/tmp/") || strings.Contains(lower, "/dev/shm/") {
						signals = append(signals, &PersistenceSignal{
							Class:      ClassExecFromTemp,
							RuleName:   "Persistence_Polkit_Volatile_Spawn",
							Reason:     fmt.Sprintf("polkit rule spawns a volatile-path helper (root-equivalent trigger): %s", strings.TrimSpace(line)),
							Score:      85,
							Severity:   report.SeverityAlert,
							LineNumber: lineNum,
							Snippet:    RedactSnippet(line),
						})
					} else {
						signals = append(signals, &PersistenceSignal{
							Class:      ClassUnowned,
							RuleName:   "Persistence_Polkit_Spawn_Rule",
							Reason:     fmt.Sprintf("polkit rule invokes an external helper process: %s", strings.TrimSpace(line)),
							Score:      60,
							Severity:   report.SeverityWarning,
							LineNumber: lineNum,
							Snippet:    RedactSnippet(line),
						})
					}
				}
			})
			if f := ConsolidateSignals(signals, virtFile, map[string]any{"file": virtFile}); f != nil {
				findings = append(findings, *f)
			}
		}
	}

	// NetworkManager dispatcher + DHCP exit hooks: scripts run as root on
	// network events
	scanScriptDir("/etc/NetworkManager/dispatcher.d", "Persistence_NM_Dispatcher_Unowned_Script", 60, report.SeverityWarning, "NetworkManager dispatcher script")
	scanScriptDir("/etc/dhcp/dhclient-enter-hooks.d", "Persistence_DHCP_Hook_Unowned_Script", 60, report.SeverityWarning, "DHCP client hook script")
	scanScriptDir("/etc/dhcp/dhclient-exit-hooks.d", "Persistence_DHCP_Hook_Unowned_Script", 60, report.SeverityWarning, "DHCP client hook script")

	return findings, nil
}

// CheckBootChain inspects GRUB kernel-commandline backdoors, unowned boot
// scripts, and initramfs hook persistence — the earliest code a tampered
// host runs, before any on-disk scanner service starts.
func CheckBootChain(ctx context.Context, rootFS string, cfg *config.Config, pkgDB pkgdb.PackageDB, iocEngine ioc.Engine, cov *CheckCoverage) ([]report.Finding, error) {
	var findings []report.Finding

	// /etc/default/grub: init=/rd.break=/rdinit= injection
	data, _, err := SafeReadRegularFile(rootFS, "/etc/default/grub", 256*1024)
	if err == nil {
		cov.Inspected++
		var signals []*PersistenceSignal
		scanLines(data, func(lineNum int, line string) {
			if !strings.HasPrefix(line, "GRUB_CMDLINE_LINUX") {
				return
			}
			for _, field := range strings.Fields(line) {
				switch {
				case strings.HasPrefix(field, "init="):
					target := strings.TrimPrefix(field, "init=")
					if target != "" && !strings.HasPrefix(target, "/usr/") && !strings.HasPrefix(target, "/lib/") && target != "/bin/sh" && target != "/sbin/init" {
						signals = append(signals, &PersistenceSignal{
							Class:      ClassExecFromTemp,
							RuleName:   "Persistence_GRUB_CMDLINE_Init",
							Reason:     fmt.Sprintf("GRUB kernel commandline redirects PID 1 to a non-standard init: %s", field),
							Score:      90,
							Severity:   report.SeverityAlert,
							LineNumber: lineNum,
							Snippet:    RedactSnippet(line),
						})
					}
				case field == "rd.break" || strings.HasPrefix(field, "rd.break=") || strings.HasPrefix(field, "rdinit="):
					signals = append(signals, &PersistenceSignal{
						Class:      ClassExecFromTemp,
						RuleName:   "Persistence_GRUB_CMDLINE_Init",
						Reason:     fmt.Sprintf("GRUB kernel commandline drops into a pre-boot shell (%s) — classic persistence or anti-forensics vector", field),
						Score:      85,
						Severity:   report.SeverityAlert,
						LineNumber: lineNum,
						Snippet:    RedactSnippet(line),
					})
				}
			}
		})
		if f := ConsolidateSignals(signals, "/etc/default/grub", map[string]any{"file": "/etc/default/grub"}); f != nil {
			findings = append(findings, *f)
		}
	} else {
		cov.Missing++
	}

	// /etc/grub.d + initramfs hook trees: unowned scripts
	scanBootScriptDir := func(dir string, ruleName string, desc string) {
		hostDir, _, err := resolveUnder(rootFS, dir)
		if err != nil {
			return
		}
		entries, err := os.ReadDir(hostDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			virtFile := filepath.Join(dir, e.Name())
			cov.Inspected++
			if !fileUnowned(rootFS, virtFile, pkgDB) {
				continue
			}
			var signals []*PersistenceSignal
			signals = append(signals, &PersistenceSignal{
				Class:      ClassUnowned,
				RuleName:   ruleName,
				Reason:     fmt.Sprintf("%s is not owned by any package: %s", desc, virtFile),
				Score:      55,
				Severity:   report.SeverityWarning,
				LineNumber: 0,
			})
			if d, _, err := SafeReadRegularFile(rootFS, virtFile, 512*1024); err == nil {
				scanLines(d, func(lineNum int, line string) {
					signals = append(signals, checkExecLine(virtFile, line, lineNum, cfg, rootFS, pkgDB)...)
				})
			}
			if f := ConsolidateSignals(signals, virtFile, map[string]any{"file": virtFile}); f != nil {
				findings = append(findings, *f)
			}
		}
	}
	scanBootScriptDir("/etc/grub.d", "Persistence_GRUB_Unowned_Script", "GRUB boot script")
	for _, dir := range []string{
		"/etc/initramfs-tools/hooks",
		"/etc/initramfs-tools/scripts/init-bottom",
		"/etc/initramfs-tools/scripts/init-top",
		"/etc/initcpio/hooks",
		"/etc/initcpio/install",
	} {
		scanBootScriptDir(dir, "Persistence_InitRAMFS_Unowned_Hook", "initramfs hook script")
	}

	return findings, nil
}

// CheckNetworkTamper inspects hosts-file security-vendor blackholing and
// exotic NSS module sources — silent DNS/identity redirection.
func CheckNetworkTamper(ctx context.Context, rootFS string, cfg *config.Config, pkgDB pkgdb.PackageDB, iocEngine ioc.Engine, cov *CheckCoverage) ([]report.Finding, error) {
	var findings []report.Finding

	// /etc/hosts: blackholed security vendor domains
	data, _, err := SafeReadRegularFile(rootFS, "/etc/hosts", 512*1024)
	if err == nil {
		cov.Inspected++
		var signals []*PersistenceSignal
		scanLines(data, func(lineNum int, line string) {
			lower := strings.ToLower(line)
			if !strings.HasPrefix(lower, "0.0.0.0") && !strings.HasPrefix(lower, "127.0.0.1") && !strings.HasPrefix(lower, "::1") {
				return
			}
			for _, vendor := range securityVendorDomains {
				if strings.Contains(lower, vendor) {
					signals = append(signals, &PersistenceSignal{
						Class:      ClassObfuscation,
						RuleName:   "Persistence_Hosts_Security_Vendor_Block",
						Reason:     fmt.Sprintf("/etc/hosts blackholes a security vendor domain (%s) — blinds update/telemetry channels", vendor),
						Score:      85,
						Severity:   report.SeverityAlert,
						LineNumber: lineNum,
						Snippet:    RedactSnippet(line),
					})
					break
				}
			}
		})
		if f := ConsolidateSignals(signals, "/etc/hosts", map[string]any{"file": "/etc/hosts"}); f != nil {
			findings = append(findings, *f)
		}
	} else {
		cov.Missing++
	}

	// /etc/nsswitch.conf: exotic identity sources
	data, _, err = SafeReadRegularFile(rootFS, "/etc/nsswitch.conf", 256*1024)
	if err == nil {
		cov.Inspected++
		standard := map[string]bool{
			"files": true, "systemd": true, "compat": true, "db": true,
			"dns": true, "nis": true, "nisplus": true, "ldap": true,
			"sss": true, "winbind": true, "myhostname": true, "mymachines": true,
			"resolve": true, "mdns4_minimal": true, "mdns6_minimal": true,
			"mdns4": true, "mdns6": true, "mdns_minimal": true, "files+": true,
		}
		var signals []*PersistenceSignal
		scanLines(data, func(lineNum int, line string) {
			for _, db := range []string{"passwd", "group", "shadow", "gshadow"} {
				if strings.HasPrefix(line, db+":") {
					for _, field := range strings.Fields(strings.TrimPrefix(line, db+":")) {
						mod := strings.TrimPrefix(field, "[")
						if standard[mod] || strings.HasPrefix(field, "[") || strings.HasPrefix(field, "NOTFOUND=") || strings.HasPrefix(field, "SUCCESS=") || strings.HasPrefix(field, "UNAVAIL=") || strings.HasPrefix(field, "TRYAGAIN=") {
							continue
						}
						signals = append(signals, &PersistenceSignal{
							Class:      ClassObfuscation,
							RuleName:   "Persistence_NSSwitch_Exotic_Module",
							Reason:     fmt.Sprintf("nsswitch.conf resolves %s identity through a non-standard source %q — identity spoofing vector", db, field),
							Score:      65,
							Severity:   report.SeverityWarning,
							LineNumber: lineNum,
							Snippet:    RedactSnippet(line),
						})
					}
				}
			}
		})
		if f := ConsolidateSignals(signals, "/etc/nsswitch.conf", map[string]any{"file": "/etc/nsswitch.conf"}); f != nil {
			findings = append(findings, *f)
		}
	} else {
		cov.Missing++
	}

	return findings, nil
}

// CheckFirewallPersistence inspects persisted firewall rule files —
// redirection backdoors live here and survive reboots.
func CheckFirewallPersistence(ctx context.Context, rootFS string, cfg *config.Config, pkgDB pkgdb.PackageDB, iocEngine ioc.Engine, cov *CheckCoverage) ([]report.Finding, error) {
	var findings []report.Finding

	files := []string{
		"/etc/iptables/rules.v4", "/etc/iptables/rules.v6",
		"/etc/nftables.conf", "/etc/ufw/user.rules", "/etc/ufw/user6.rules",
	}
	hostUfw, _, err := resolveUnder(rootFS, "/etc/ufw")
	if err == nil {
		if entries, derr := os.ReadDir(hostUfw); derr == nil {
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".rules") {
					files = append(files, filepath.Join("/etc/ufw", e.Name()))
				}
			}
		}
	}

	for _, virtFile := range files {
		cov.Inspected++
		data, _, err := SafeReadRegularFile(rootFS, virtFile, 1024*1024)
		if err != nil {
			cov.Missing++
			continue
		}
		var signals []*PersistenceSignal
		if fileUnowned(rootFS, virtFile, pkgDB) {
			signals = append(signals, &PersistenceSignal{
				Class:      ClassUnowned,
				RuleName:   "Persistence_Firewall_Unowned_Config",
				Reason:     fmt.Sprintf("persisted firewall rules file is not owned by any package: %s", virtFile),
				Score:      55,
				Severity:   report.SeverityWarning,
				LineNumber: 0,
			})
		}
		scanLines(data, func(lineNum int, line string) {
			signals = append(signals, checkExecLine(virtFile, line, lineNum, cfg, rootFS, pkgDB)...)
		})
		if f := ConsolidateSignals(signals, virtFile, map[string]any{"file": virtFile}); f != nil {
			findings = append(findings, *f)
		}
	}

	return findings, nil
}

// CheckSSHExtras inspects per-user ~/.ssh/config ProxyCommand backdoors and
// ~/.ssh/rc auto-execution — invoked on every SSH session without any
// authorized_keys footprint.
func CheckSSHExtras(ctx context.Context, rootFS string, cfg *config.Config, pkgDB pkgdb.PackageDB, iocEngine ioc.Engine, cov *CheckCoverage) ([]report.Finding, error) {
	var findings []report.Finding

	var userHomes []string
	for _, u := range parsePasswd(rootFS, cov) {
		if isDummyHome(u.Home) {
			continue
		}
		userHomes = append(userHomes, u.Home)
	}
	for _, home := range userHomes {
		// ~/.ssh/config: ProxyCommand runs an arbitrary command per connection
		cfgPath := filepath.Join(home, ".ssh", "config")
		cov.Inspected++
		if data, _, err := SafeReadRegularFile(rootFS, cfgPath, 512*1024); err == nil {
			var signals []*PersistenceSignal
			scanLines(data, func(lineNum int, line string) {
				if strings.HasPrefix(line, "ProxyCommand") || strings.HasPrefix(line, "proxycommand") || strings.HasPrefix(line, "ProxyJump") {
					signals = append(signals, checkExecLine(cfgPath, line, lineNum, cfg, rootFS, pkgDB)...)
				}
			})
			if f := ConsolidateSignals(signals, cfgPath, map[string]any{"file": cfgPath}); f != nil {
				findings = append(findings, *f)
			}
		} else {
			cov.Missing++
		}

		// ~/.ssh/rc: executed by sshd for every interactive session
		rcPath := filepath.Join(home, ".ssh", "rc")
		cov.Inspected++
		if data, _, err := SafeReadRegularFile(rootFS, rcPath, 256*1024); err == nil {
			var signals []*PersistenceSignal
			if fileUnowned(rootFS, rcPath, pkgDB) {
				signals = append(signals, &PersistenceSignal{
					Class:      ClassUnowned,
					RuleName:   "Persistence_SSH_RC_Exec",
					Reason:     fmt.Sprintf("~/.ssh/rc auto-executes on every SSH session and is not package-owned: %s", rcPath),
					Score:      60,
					Severity:   report.SeverityWarning,
					LineNumber: 0,
				})
			}
			scanLines(data, func(lineNum int, line string) {
				signals = append(signals, checkExecLine(rcPath, line, lineNum, cfg, rootFS, pkgDB)...)
			})
			if f := ConsolidateSignals(signals, rcPath, map[string]any{"file": rcPath}); f != nil {
				findings = append(findings, *f)
			}
		} else {
			cov.Missing++
		}
	}

	return findings, nil
}
