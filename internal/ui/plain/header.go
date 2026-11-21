package plain

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"aether/internal/report"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"aether/internal/events"
	"aether/internal/ui/theme"
)

// RenderScanHeader prints a modern, structured system and scan profile box.
func RenderScanHeader(w io.Writer, ev events.ScanStarted, th *theme.Theme) {
	if th == nil {
		th = theme.NewTheme(theme.DetectNoColor())
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "unknown-host"
	}
	if runewidth.StringWidth(host) > 15 {
		host = runewidth.Truncate(host, 15, "…")
	}

	privStr := fmt.Sprintf("non-root (uid=%d)", os.Geteuid())
	if os.Geteuid() == 0 {
		privStr = "root (uid=0) - FULL PRIVILEGES"
	}

	// Header cells have fixed budgets; truncate rune-safely so multi-byte
	// hostnames/paths never split mid-rune (mojibake) and the 75-column
	// border silhouette stays intact.
	targetStr := strings.Join(ev.Paths, ", ")
	if runewidth.StringWidth(targetStr) > 25 {
		targetStr = runewidth.Truncate(targetStr, 25, "…")
	}

	bName := ev.BinaryName
	if bName == "" {
		bName = "aether"
	}
	verStr := ev.Version
	if verStr == "" {
		verStr = "0.1.0-dev"
	}
	if runewidth.StringWidth(verStr) > 15 {
		verStr = runewidth.Truncate(verStr, 15, "…")
	}

	if th.NoColor {
		fmt.Fprintf(w, "+-------------------------------------------------------------------------+\n")
		fmt.Fprintf(w, "| AETHER - Linux Threat Hunt & Defensive Security Scanner                 |\n")
		fmt.Fprintf(w, "| Version: %-12s Mode: %-10s Target: %-24s |\n", verStr, ev.Mode, targetStr)
		fmt.Fprintf(w, "| Host: %-15s OS: %-13s CPUs: %-3d Workers: %-12d |\n", host, runtime.GOOS+"/"+runtime.GOARCH, runtime.NumCPU(), ev.Threads)
		fmt.Fprintf(w, "| Privs: %-42s Threads: %-12d |\n", privStr, ev.Threads)
		fmt.Fprintf(w, "+-------------------------------------------------------------------------+\n\n")
		return
	}

	// Rich Lipgloss Box Header
	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color(report.PaletteAccentHex))

	subStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color(report.PaletteTextFaintHex))

	keyStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color(report.PaletteAccentHex)).
		Bold(true)

	valStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color(report.PaletteTextHiHex))

	modeLabel := strings.ToUpper(ev.Mode) + " HUNT"
	if ev.Mode == "full" {
		modeLabel = "FULL REAL-WORLD AUDIT"
	}
	badgeMode := lipgloss.NewStyle().
		Background(lipgloss.Color(report.PaletteNoticeDimHex)).
		Foreground(lipgloss.Color(report.PaletteTextHiHex)).
		Padding(0, 1).
		Bold(true).
		Render(modeLabel)

	headerBanner := fmt.Sprintf("%s  %s  %s",
		titleStyle.Render("A E T H E R"),
		subStyle.Render("::  Linux Threat Hunter  ::  v"+verStr),
		badgeMode,
	)

	row1 := fmt.Sprintf("%s %-20s  %s %-20s  %s %d cores",
		keyStyle.Render("Host:"), valStyle.Render(host),
		keyStyle.Render("Kernel:"), valStyle.Render(runtime.GOARCH),
		keyStyle.Render("CPU:"), runtime.NumCPU(),
	)

	row2 := fmt.Sprintf("%s %-20s  %s %-20s  %s %s",
		keyStyle.Render("Target:"), valStyle.Render(targetStr),
		keyStyle.Render("Threads:"), valStyle.Render(fmt.Sprintf("%d workers", ev.Threads)),
		keyStyle.Render("Privs:"), valStyle.Render(privStr),
	)

	boxContent := fmt.Sprintf("%s\n\n%s\n%s", headerBanner, row1, row2)

	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color(report.PaletteAccentHex)).
		Padding(0, 2).
		MarginBottom(1).
		Render(boxContent)

	fmt.Fprintln(w, card)
}
