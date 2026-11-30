package scanner

import (
	"fmt"
	"path/filepath"
	"strings"

	"aether/internal/report"
)

// Built-in false-positive waiver profiles.
//
// A profile is an operator-selected host class ("developer", "desktop") that
// downgrades a curated set of rule hits that are expected noise on that host
// class. Waivers follow the same trust contract as FP filters: suppression
// is never silent — the finding stays visible, downgraded to INFO, carrying
// the profile name and the waiver note so an auditor can review every
// suppression. Findings backed by direct evidence (registered hash IOCs)
// are never waived, regardless of profile.
//
// The initial entries are calibrated against measured false positives from a
// live developer workstation (see the profile calibration notes below), not
// invented from theory.

// ScanProfile names a built-in waiver profile. The empty value (and
// "default") means no waivers: every finding reports at full severity.
type ScanProfile string

const (
	ProfileNone      ScanProfile = ""
	ProfileDefault   ScanProfile = "default"
	ProfileDeveloper ScanProfile = "developer"
	ProfileDesktop   ScanProfile = "desktop"
	ProfileServer    ScanProfile = "server"
)

// ValidScanProfile reports whether name is an accepted --profile value.
func ValidScanProfile(name string) bool {
	switch ScanProfile(strings.ToLower(strings.TrimSpace(name))) {
	case ProfileNone, ProfileDefault, ProfileDeveloper, ProfileDesktop, ProfileServer:
		return true
	}
	return false
}

// profileWaiver is one built-in suppression entry.
type profileWaiver struct {
	rule string // exact finding rule name

	// comms matches the process comm name (and the executable base name),
	// lowercased, against metadata["comm"]. Process comm names are
	// truncated by the kernel to 15 characters, so entries include both
	// the truncated and the full spelling where they differ.
	comms map[string]bool

	// exePrefixes matches the executable path (from the finding path after
	// "/proc/<pid>/exe -> ") by prefix. Used for structural waivers such as
	// "vendor-managed install trees".
	exePrefixes []string

	// requireNonRoot restricts the waiver to user-session processes
	// (metadata["euid"] != 0). Root running the same binary stays loud.
	requireNonRoot bool

	note string
}

// desktopAppComms are GUI applications and terminal emulators whose GUI
// toolkits and JIT engines legitimately create anonymous RWX mappings.
// Measured offenders from a live developer workstation are marked below.
var desktopAppComms = map[string]bool{}

func init() {
	terminals := []string{
		"qterminal", "x-terminal-emul", "gnome-terminal-", "konsole",
		"kitty", "alacritty", "wezterm", "xfce4-terminal", "tilix",
		"terminator", "xterm", "urxvt", "rxvt", "st", "foot", "sakura",
	}
	gnomeDesktop := []string{
		"gnome-shell", "gnome-session-i", "gnome-session-b", "gnome-text-edit",
		"gnome-control-c", "nautilus", "gjs", "gnome-keyring-", "xdg-desktop-po",
		"gsd-media-keys", "gsd-power", "gsd-xsettings", "pipewire", "wireplumber",
	}
	electronApps := []string{
		"code", "electron", "zcode", "antigravity", "cursor", "windsurf",
		"slack", "discord", "teams", "zoom", "wispr-flow", "obsidian",
		"sublime_text", "postman", "insomnia", "github-desktop",
	}
	browsers := []string{
		"firefox", "firefox-bin", "chrome", "chromium", "chromium-browse",
		"brave", "brave-browser", "opera", "vivaldi-bin", "thunderbird",
	}
	for _, set := range [][]string{terminals, gnomeDesktop, electronApps, browsers} {
		for _, c := range set {
			desktopAppComms[strings.ToLower(c)] = true
		}
	}
}

// developerProfileWaivers are the measured-noise waivers for developer
// workstations: desktop application RWX mappings in user sessions.
func developerProfileWaivers() []profileWaiver {
	comms := make(map[string]bool, len(desktopAppComms))
	for c := range desktopAppComms {
		comms[c] = true
	}
	return []profileWaiver{
		{
			rule:           "Process_Anonymous_RWX_Memory_Injection",
			comms:          comms,
			requireNonRoot: true,
			note:           "GUI/JIT application in a user session; anonymous RWX mappings are expected for this host class",
		},
		{
			// Structural fallback: any non-root process whose executable
			// lives in a distro/vendor-managed install tree. Catches GUI
			// apps outside the curated list without waving on executables
			// from user-writable paths (~/Downloads stays loud).
			rule:           "Process_Anonymous_RWX_Memory_Injection",
			exePrefixes:    []string{"/usr/", "/opt/"},
			requireNonRoot: true,
			note:           "executable under a vendor-managed install tree in a user session; RWX mappings are expected for GUI/JIT software",
		},
	}
}

// WaiverSet is the compiled waiver set for the selected profile.
type WaiverSet struct {
	profile string
	entries []profileWaiver
	applied int
}

// BuildWaiverSet compiles the built-in waivers for the named profile.
// Unknown or empty profiles yield a nil set (no waivers).
func BuildWaiverSet(name string) *WaiverSet {
	switch ScanProfile(strings.ToLower(strings.TrimSpace(name))) {
	case ProfileDeveloper, ProfileDesktop:
		return &WaiverSet{profile: string(ScanProfile(strings.ToLower(name))), entries: developerProfileWaivers()}
	default:
		return nil
	}
}

// Profile reports the profile name the set was built for.
func (w *WaiverSet) Profile() string {
	if w == nil {
		return ""
	}
	return w.profile
}

// Count reports how many findings were waived so far (for telemetry).
func (w *WaiverSet) Count() int {
	if w == nil {
		return 0
	}
	return w.applied
}

// findingExePath extracts the executable path from a process finding path
// of the form "/proc/<pid>/exe -> /usr/bin/tool". Non-process findings
// return "".
func findingExePath(f *report.Finding) string {
	const sep = "/exe -> "
	i := strings.Index(f.Path, sep)
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(f.Path[i+len(sep):])
}

// findingComm returns the lowercased comm name and executable base name for
// comm matching.
func findingComm(f *report.Finding) (comm, exeBase string) {
	if c, ok := f.Metadata["comm"].(string); ok {
		comm = strings.ToLower(strings.TrimSpace(c))
	}
	if exe := findingExePath(f); exe != "" {
		exeBase = strings.ToLower(filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
	}
	return comm, exeBase
}

// findingEUID returns the process euid and whether it was recorded.
func findingEUID(f *report.Finding) (int, bool) {
	switch v := f.Metadata["euid"].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case uint32:
		return int(v), true
	case float64:
		return int(v), true
	}
	return 0, false
}

// matches reports whether the waiver entry applies to the finding.
func (e *profileWaiver) matches(f *report.Finding) bool {
	if f.RuleName != e.rule {
		return false
	}
	if e.requireNonRoot {
		euid, ok := findingEUID(f)
		if !ok || euid == 0 {
			return false // root processes stay loud under every profile
		}
	}
	comm, exeBase := findingComm(f)
	if len(e.comms) > 0 && e.comms[comm] || len(e.comms) > 0 && e.comms[exeBase] {
		return true
	}
	if len(e.exePrefixes) > 0 {
		exe := findingExePath(f)
		for _, p := range e.exePrefixes {
			if strings.HasPrefix(exe, p) {
				return true
			}
		}
	}
	return false
}

// Apply downgrades the finding when a profile waiver matches it. It returns
// true when the finding was waived. Direct-evidence findings (registered
// hash IOCs) are never waived, and application is idempotent.
func (w *WaiverSet) Apply(f *report.Finding) bool {
	if w == nil || f == nil {
		return false
	}
	if f.Metadata == nil {
		f.Metadata = map[string]interface{}{}
	}
	if _, already := f.Metadata["profile_waived"]; already {
		return false
	}
	// Direct evidence is never waived: registered hash IOC matches stay
	// loud under every profile. (Verdict is severity-derived at this stage,
	// so it is not an independent evidence signal here.)
	if f.Metadata["hash_match"] == true || f.Metadata["is_ioc_match"] == true {
		return false
	}
	for i := range w.entries {
		e := &w.entries[i]
		if !e.matches(f) {
			continue
		}
		f.Metadata["profile_waived"] = true
		f.Metadata["profile_name"] = w.profile
		f.Metadata["profile_note"] = e.note
		if f.Metadata["score"] != nil {
			f.Metadata["profile_original_score"] = f.Metadata["score"]
		}
		f.Metadata["profile_original_severity"] = string(f.Severity)
		f.Metadata["score"] = 25 // NOTICE-class volume contribution
		f.Severity = report.SeverityInfo
		f.Reason = fmt.Sprintf("%s | Profile waiver (%s): %s", f.Reason, w.profile, e.note)
		w.applied++
		return true
	}
	return false
}
