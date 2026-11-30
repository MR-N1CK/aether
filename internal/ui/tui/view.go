package tui

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"aether/internal/events"
	"aether/internal/report"
	"aether/internal/ui/plain"
	"aether/internal/ui/theme"
	"aether/internal/yara"
)

var asciiLogo = []string{
	` █████╗ ███████╗████████╗██╗  ██╗███████╗██████╗ `,
	`██╔══██╗██╔════╝╚══██╔══╝██║  ██║██╔════╝██╔══██╗`,
	`███████║█████╗     ██║   ███████║█████╗  ██████╔╝`,
	`██╔══██║██╔══╝     ██║   ██╔══██║██╔══╝  ██╔══██╗`,
	`██║  ██║███████╗   ██║   ██║  ██║███████╗██║  ██║`,
	`╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝`,
}

// View computes the full terminal UI representation for the current frame.
func (m Model) View() string {
	if m.width > 0 && m.height > 0 {
		if m.width < theme.MinTermWidth || m.height < theme.MinTermHeight {
			return m.renderTooSmall()
		}
	}

	var baseView string
	switch m.state {
	case stateSplash:
		return m.renderSplash()
	case stateDetail:
		baseView = m.renderDetailModal()
	case stateFinished:
		baseView = m.renderFinished()
	case stateDashboard:
		fallthrough
	default:
		baseView = m.renderDashboard()
	}

	// Floating overlays composite on top of the frame instead of replacing it:
	// the palette, quit confirmation, and toasts all preserve scan context.
	if m.showPalette {
		return overlayCenter(baseView, m.renderCommandPalette())
	}
	if m.confirmQuit {
		return overlayCenter(baseView, m.renderQuitConfirm())
	}

	if m.toastMessage != "" && time.Now().Before(m.toastUntil) {
		baseView = overlayBottomRight(baseView, m.renderToast())
	}

	return baseView
}

func (m Model) renderTooSmall() string {
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(theme.ColorAlert).
		Padding(1, 2).
		Align(lipgloss.Center).
		Render(fmt.Sprintf(
			"TERMINAL TOO SMALL\n\nCurrent Size: %dx%d\nRequired Minimum: %dx%d\n\nPlease expand your terminal window.",
			m.width, m.height, theme.MinTermWidth, theme.MinTermHeight,
		))

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) renderSplash() string {
	var b strings.Builder
	b.WriteString("\n\n")

	// Determine styling based on animation phase
	var logoStyle lipgloss.Style
	if m.theme.NoColor {
		logoStyle = lipgloss.NewStyle().Bold(true)
	} else if m.splashFrame <= 6 {
		// Phase 1: Deep Navy wipe
		logoStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#0E7490")).Bold(true)
	} else if m.splashFrame <= 12 {
		// Phase 2: Bright Cyan
		logoStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#22D3EE")).Bold(true)
	} else {
		// Phase 3: Crisp Platinum White / Azure Glow
		logoStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFFFFF")).Bold(true)
	}

	linesToShow := len(asciiLogo)
	if m.splashFrame <= 6 {
		ratio := float64(m.splashFrame) / 6.0
		linesToShow = int(ratio * float64(len(asciiLogo)))
		if linesToShow < 1 {
			linesToShow = 1
		}
	}

	for i, line := range asciiLogo {
		if i < linesToShow {
			b.WriteString(logoStyle.Render(line) + "\n")
		} else {
			b.WriteString("\n")
		}
	}
	b.WriteString("\n")

	// Typewriter tagline during Phase 2 and 3
	fullTagline := "LINUX-NATIVE DEFENSIVE THREAT HUNTING ENGINE"
	if m.splashFrame >= 6 {
		var tagline string
		if m.splashFrame < 13 {
			typedLen := int(float64(m.splashFrame-6) / 6.0 * float64(len(fullTagline)))
			if typedLen > len(fullTagline) {
				typedLen = len(fullTagline)
			}
			tagline = fullTagline[:typedLen] + "█"
		} else {
			tagline = fullTagline
		}
		sub := m.theme.BrandTagline.Render(tagline)
		b.WriteString(sub + "\n\n")

		// High-precision fractional sub-block progress track
		trackWidth := 46
		ratio := float64(m.splashFrame) / float64(m.maxSplash)
		bar := m.theme.RenderGradientBar(trackWidth, ratio, m.theme.FindingTimestamp, theme.AuroraRamp...)
		b.WriteString(bar + "\n\n")

		hint := m.theme.FindingTimestamp.Render("Press any key to enter command center...")
		b.WriteString(hint + "\n")
	}

	content := b.String()
	w := m.width
	if w <= 0 {
		w = 80
	}
	h := m.height
	if h <= 0 {
		h = 24
	}

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, content)
}

func (m Model) renderDashboard() string {
	var b strings.Builder
	cardWidth := m.width - 4
	if cardWidth < 68 {
		cardWidth = 68
	}

	// 1. Permanent Brand Header — each major band is separated by a full
	// blank line so the layout reads as distinct instruments, not a wall.
	b.WriteString(m.renderBrandHeader(cardWidth, m.spinner.View()+" SCANNING IN PROGRESS...") + "\n\n")

	// 2. Telemetry HUD: Tab Bar & Progress Bar
	tabBar := m.renderTabBar(cardWidth)
	statText := fmt.Sprintf("Files Inspected: %s", m.formatNumber(int64(m.smoothFilesScanned)))
	if m.filesPerSec > 0 {
		spark := m.renderSparkline(m.velocitySamples)
		statText += fmt.Sprintf("      Velocity: %.0f files/sec [%s]", m.filesPerSec, spark)
		// Honest ETA: the walker reports how many regular files it has
		// discovered so far; the estimate covers only that discovered work
		// and is labeled with ≈ (DESIGN.md truthfulness contract).
		if !m.scanFinished && m.discoveredFiles > m.filesScanned {
			remaining := m.discoveredFiles - m.filesScanned
			etaSec := time.Duration(float64(remaining)/m.filesPerSec) * time.Second
			statText += fmt.Sprintf("      ETA ≈ %s (%s discovered)", m.formatDuration(etaSec), m.formatNumber(m.discoveredFiles))
		}
	}

	barWidth := cardWidth - lipgloss.Width(statText) - 10
	if barWidth > 15 {
		gauge := m.renderProgressBar(barWidth)
		statText = fmt.Sprintf("%s   %s", gauge, statText)
	}

	// Worst-finding pin: the peak-severity detection stays visible in the
	// telemetry band for the whole scan.
	pinLine := ""
	if m.worstFinding != nil {
		pin := fmt.Sprintf("PEAK %s  %s", m.theme.SeverityBadge(m.worstFinding.Severity), m.worstFinding.RuleName)
		p := runewidth.Truncate(m.worstFinding.Path, 44, "…")
		pinLine = "\n" + m.theme.FindingTimestamp.Render(pin+"  "+p)
	}

	instrument := m.renderInstrumentLine(cardWidth - 4)
	telemetryContent := instrument + "\n" + tabBar + "\n\n" + statText + pinLine
	telemetryCard := m.theme.CardBox.Width(cardWidth)
	// Border cycle: while scanning, the telemetry card border breathes through
	// the Aurora ramp (slow, one stop per ~0.5s) — the deck feels alive without
	// stealing attention from findings.
	if !m.scanFinished && !m.noAnim && !m.theme.NoColor && !m.theme.ASCII {
		rampPos := (float64(m.animFrame%40) / 40.0)
		c := theme.BlendColor(theme.ColorVoidHex, theme.AuroraRamp[1], rampPos)
		telemetryCard = telemetryCard.BorderForeground(c)
	}
	b.WriteString(telemetryCard.Width(cardWidth).Render(telemetryContent) + "\n\n")

	// 3. Center Section: Adaptive Flight Deck vs Compact Stacked
	if cardWidth >= theme.TierStandard { // >= 120 cols: Flight Deck 3-pane layout
		matrixWidth := 36
		feedWidth := cardWidth - matrixWidth - 2
		if feedWidth < 70 {
			feedWidth = 70
			matrixWidth = cardWidth - feedWidth - 2
		}

		maxRows := 6
		if m.height > 28 {
			maxRows = 8
		}
		if m.height > 34 {
			maxRows = 12
		}

		feedInner, _ := m.renderFeedInner(feedWidth, maxRows, true)
		// The pane holding the operator's attention carries the luminous border:
		// a selected finding focuses the feed; otherwise the live module matrix.
		feedStyle := m.theme.FlightDeckRightPane
		if m.SelectedFinding() != nil {
			feedStyle = m.theme.FlightDeckRightPaneActive
		}
		feedBox := feedStyle.Width(feedWidth).Render(feedInner)

		feedHeight := lipgloss.Height(feedBox)
		matrixBox := m.renderModuleMatrixPane(matrixWidth, feedHeight)

		centerSplit := lipgloss.JoinHorizontal(lipgloss.Top, matrixBox, "  ", feedBox)
		b.WriteString(centerSplit + "\n\n")

		// 4. Bottom Forensic Inspector Dock
		inspectorDock := m.renderInspectorDock(m.SelectedFinding(), cardWidth)
		b.WriteString(inspectorDock + "\n\n")
	} else {
		// Compact / Narrow Stacked Layout (< 120 cols)
		var modRow strings.Builder
		modRow.WriteString(m.theme.SectionHeader.Render("Active Modules: ") + " ")
		if len(m.moduleOrder) == 0 {
			if yara.IsCompiledIn() {
				modRow.WriteString(m.spinner.View() + " Initializing detection modules & YARA-X rules...")
			} else {
				modRow.WriteString(m.spinner.View() + " Initializing detection modules & embedded signatures (pure-Go fallback)...")
			}
		} else {
			for i, name := range m.moduleOrder {
				mod := m.activeModules[name]
				if i > 0 {
					modRow.WriteString("  │  ")
				}
				if mod.Running {
					modRow.WriteString(fmt.Sprintf("%s %s (%d hits)", m.spinner.View(), name, mod.Findings))
				} else if mod.Finished {
					if mod.Status == "NOT IMPLEMENTED" {
						modRow.WriteString(m.theme.BadgeInfo.Render(fmt.Sprintf("%s %s", m.theme.IconSkip(), name)))
					} else if mod.Err != nil || mod.Status == "FAILED" {
						modRow.WriteString(m.theme.BadgeAlert.Render(fmt.Sprintf("%s %s", m.theme.IconCross(), name)))
					} else {
						modRow.WriteString(m.theme.BadgeNotice.Render(fmt.Sprintf("%s %s (%d)", m.theme.IconCheck(), name, mod.Findings)))
					}
				} else {
					modRow.WriteString(fmt.Sprintf("○ %s", name))
				}
			}
		}
		b.WriteString(m.theme.CardBox.Width(cardWidth).Render(modRow.String()) + "\n\n")

		// Findings Feed Table
		findingsView := m.renderFindingsFeed(cardWidth)
		b.WriteString(findingsView + "\n\n")
	}

	// 5. Status / Keybinding Footer
	sortLabel := "severity"
	if m.sortBy == sortByArrival {
		sortLabel = "arrival"
	}
	footerText := fmt.Sprintf("%s Tabs   %s Nav   %s Dossier   %s Filter   %s Sort:%s   %s Yank   %s Shortcuts   %s Quit",
		m.theme.KeyCap.Render("[1-5]"),
		m.theme.KeyCap.Render("[j/k]"),
		m.theme.KeyCap.Render("[Enter]"),
		m.theme.KeyCap.Render("[/]"),
		m.theme.KeyCap.Render("[s]"),
		sortLabel,
		m.theme.KeyCap.Render("[p/y/c]"),
		m.theme.KeyCap.Render("[? ]"),
		m.theme.KeyCap.Render("[q]"),
	)
	if m.isFiltering {
		footerText = m.renderFilterEditor() + "  (Press [Enter] to apply, [Esc] to cancel)"
	} else if m.filterQuery != "" {
		footerText = fmt.Sprintf("Filter: %s (%s Clear)   %s Nav   %s Dossier   %s Yank Cmd",
			m.formatFilterSummary(),
			m.theme.KeyHint.Render("[Esc]"),
			m.theme.KeyHint.Render("[j/k]"),
			m.theme.KeyHint.Render("[Enter]"),
			m.theme.KeyHint.Render("[c]"),
		)
	}
	b.WriteString(m.theme.StatusBar.Width(cardWidth).Render(footerText))

	return m.theme.AppContainer.Render(b.String())
}

// renderTabBar renders the interactive 1-5 filter tabs.
func (m Model) renderTabBar(width int) string {
	labels := m.tabLabels()

	alertPulse := !m.noAnim && time.Since(m.lastAlertAt) < 1500*time.Millisecond
	var tabItems []string
	for i, label := range labels {
		if i == 1 && alertPulse && (m.animFrame/4)%2 == 0 {
			// New ALERT-class finding: draw the eye with a brief rose flash
			// on the THREATS tab, decaying after 1.5s.
			tabItems = append(tabItems, m.theme.BadgeAlert.Render(label))
		} else if m.dashboardTab == i {
			tabItems = append(tabItems, m.theme.TabBadgeActive.Render(label))
		} else {
			tabItems = append(tabItems, m.theme.TabBadgeInactive.Render(label))
		}
	}

	return strings.Join(tabItems, " ")
}

// tabLabels builds the plain-text category tab labels. Shared by the tab bar
// renderer and mouse hit-testing so click ranges can never drift from what is
// drawn on screen.
func (m Model) tabLabels() []string {
	alerts, warns, notes, live := 0, 0, 0, 0
	for _, f := range m.findings {
		if f.Module != "filesystem" && f.Module != "" {
			live++
		}
		switch report.CanonicalSeverity(f.Severity) {
		case report.SeverityAlert:
			alerts++
		case report.SeverityWarning:
			warns++
		case report.SeverityNotice:
			notes++
		}
	}

	return []string{
		fmt.Sprintf("1: ALL (%d)", len(m.findings)),
		fmt.Sprintf("2: THREATS (%d)", alerts),
		fmt.Sprintf("3: ANOMALIES (%d)", warns),
		fmt.Sprintf("4: NOTICES (%d)", notes),
		fmt.Sprintf("5: LIVE HOST (%d)", live),
	}
}

// Dashboard geometry constants shared by the renderer and mouse hit-testing.
// They mirror the fixed vertical rhythm of renderDashboard:
// brand banner -> blank band -> telemetry card -> blank band -> center area.
const (
	brandBannerHeight = 4                                       // 2 content lines + top/bottom border
	blankBandHeight   = 2                                       // "\n\n" band between major dashboard sections
	telemetryTabY     = brandBannerHeight + blankBandHeight + 1 // border top, then first content line
	telemetryX0       = 3                                       // AppContainer padding (1) + CardBox border (1) + padding (1)
	feedHeaderLines   = 5                                       // section header, blank, table header, separator, blank
	feedRowStride     = 2                                       // finding row + trailing blank line
	feedPaneInsetY    = 2                                       // FlightDeckRightPane border top + vertical padding top
)

// dashFeedGeom describes the clickable geometry of the dashboard findings
// feed for the current terminal size and layout tier. The row window mirrors
// renderFeedInner: start follows the selection so the selected row is visible.
type dashFeedGeom struct {
	firstRowY  int   // absolute terminal line of the first visible finding row
	rowStride  int   // terminal lines per row (row + blank separator)
	start      int   // window start index into the current finding list
	visible    int   // visible row count (window + list bounded)
	feedMaxX   int   // rightmost clickable column, -1 = full width
	inspectorY int   // first terminal line of the inspector dock, -1 when absent
	rowY       []int // absolute Y of each visible row (accounts for expanded rows)
	rowEndY    []int // exclusive end Y of each visible row (rowY + span)
}

func (m Model) dashFeedGeom() dashFeedGeom {
	list := m.currentList()

	// Telemetry card content: instrument line + tab bar + blank + stats
	// line, plus the peak-finding pin line while a scan is running.
	contentH := 4
	if m.worstFinding != nil {
		contentH++
	}
	topAfterTelemetry := brandBannerHeight + blankBandHeight + (contentH + 2) + blankBandHeight

	cardWidth := m.width - 4
	if cardWidth < 68 {
		cardWidth = 68
	}

	g := dashFeedGeom{rowStride: feedRowStride, feedMaxX: -1, inspectorY: -1}

	if cardWidth >= theme.TierStandard {
		// Flight deck (>= 120 cols): feed pane sits directly below telemetry.
		maxVisible := 6
		if m.height > 28 {
			maxVisible = 8
		}
		if m.height > 34 {
			maxVisible = 12
		}
		g.firstRowY = topAfterTelemetry + feedPaneInsetY + feedHeaderLines
		g.start, g.visible = feedWindow(m.selectedIndex, maxVisible, len(list))

		// Row positions account for expanded rows' extra wrapped lines so the
		// mouse map stays in lockstep with the rendered feed.
		feedWidth := cardWidth - 36 - 2
		if feedWidth < 70 {
			feedWidth = 70
		}
		g.rowY = make([]int, 0, maxVisible)
		g.rowEndY = make([]int, 0, maxVisible)
		y := g.firstRowY
		for i := 0; i < g.visible; i++ {
			g.rowY = append(g.rowY, y)
			span := feedRowStride
			idx := g.start + i
			if idx < len(list) {
				span += m.expandedRowExtraLines(list[idx], feedWidth, true)
			}
			g.rowEndY = append(g.rowEndY, y+span)
			y += span
		}

		// Inspector dock: below the feed box (2 border + 2 vertical padding +
		// header + one stride per visible row) plus the blank band, shifted by
		// whatever extra lines expanded rows added.
		g.inspectorY = topAfterTelemetry + 4 + feedHeaderLines + (y - g.firstRowY) + blankBandHeight
		return g
	}

	// Stacked layout (< 120 cols): the module status card above the feed
	// wraps to a content-dependent height, so absolute row coordinates are
	// not reliably predictable. Row and inspector clicks stay disabled;
	// navigation falls back to keys and the mouse wheel. Tab clicks are
	// unaffected (the tab row sits above all wrapping content).
	maxVisible := 5
	if m.height > 26 {
		maxVisible = 7
	}
	g.firstRowY = -1
	g.start, g.visible = feedWindow(m.selectedIndex, maxVisible, len(list))

	// Split-pane mode narrows the feed to the left 62% of the card; clicks in
	// the preview pane are not row clicks.
	sel := m.SelectedFinding()
	if sel != nil && cardWidth >= splitPaneMinWidth {
		feedWidth := cardWidth * 62 / 100
		if feedWidth-6 >= compactMinInnerWidth {
			g.feedMaxX = telemetryX0 + feedWidth - 1
		}
	}
	return g
}

// feedWindow returns the feed row window [start, start+visible) for the given
// selection, mirroring the scroll logic in renderFeedInner.
func feedWindow(selectedIndex, maxVisible, listLen int) (start, visible int) {
	if listLen <= 0 {
		return 0, 0
	}
	start = 0
	if selectedIndex >= maxVisible {
		start = selectedIndex - maxVisible + 1
	}
	if start > listLen-1 {
		start = listLen - 1
		if start < 0 {
			start = 0
		}
	}
	visible = listLen - start
	if visible > maxVisible {
		visible = maxVisible
	}
	return start, visible
}

// tabHitX maps a click column to a tab index (0-4) on the tab row, or -1.
func (m Model) tabHitX(x int) int {
	cursor := telemetryX0
	for i, label := range m.tabLabels() {
		w := runewidth.StringWidth(label)
		if x >= cursor && x < cursor+w {
			return i
		}
		cursor += w + 1 // single space separator
	}
	return -1
}

// moduleMeter renders a fixed-width Aurora mini-meter for a triage module:
// a sweeping comet while running, a full bar when finished, an empty dim
// track while pending. Degrades to bracket ticks under --no-anim / ASCII /
// NO_COLOR. This turns the pipeline pane into an instrument cluster — every
// module's state is readable at a glance without reading a single word.
func (m Model) moduleMeter(width int, mod *ModuleStatus) string {
	var frac float64
	running := false
	switch {
	case mod != nil && mod.Finished:
		frac = 1.0
	case mod != nil && mod.Running:
		running = true
		frac = m.segmentFill(1)
	}
	if m.theme.ASCII || m.theme.NoColor {
		filled := int(frac * float64(width))
		if filled > width {
			filled = width
		}
		var b strings.Builder
		for i := 0; i < width; i++ {
			switch {
			case i < filled:
				b.WriteByte('=')
			case running && i == filled:
				b.WriteByte('>')
			default:
				b.WriteByte('.')
			}
		}
		return b.String()
	}
	return m.theme.RenderGradientBar(width, frac, m.theme.ModuleRowPending, theme.AuroraRamp...)
}

// renderModuleMatrixPane renders the execution pipeline matrix for the left pane of the Flight Deck.
func (m Model) renderModuleMatrixPane(width, height int) string {
	var b strings.Builder
	title := fmt.Sprintf("%s EXECUTION PIPELINE", theme.GlyphBrand)
	b.WriteString(m.theme.SectionHeader.Render(title) + "\n\n")

	if len(m.moduleOrder) == 0 {
		msg := "Initializing modules..."
		if yara.IsCompiledIn() {
			msg = "Loading YARA-X rules..."
		} else {
			msg = "Loading embedded signatures..."
		}
		b.WriteString(m.theme.ModuleRowPending.Render(m.spinner.View()+" "+msg) + "\n")
	} else {
		innerWidth := width - 4
		if innerWidth < 20 {
			innerWidth = 20
		}
		// Row budget: icon(1) + space + name + space + meter(6) + space + hits(4)
		nameColWidth := innerWidth - 14
		if nameColWidth < 8 {
			nameColWidth = 8
		}
		const meterWidth = 6

		for _, name := range m.moduleOrder {
			mod := m.activeModules[name]
			var icon, hitsStr string
			var rowStyle lipgloss.Style

			if mod.Running {
				icon = m.spinner.View()
				rowStyle = m.theme.ModuleRowRunning
				hitsStr = fmt.Sprintf("%2dh", mod.Findings)
			} else if mod.Finished {
				if mod.Status == "NOT IMPLEMENTED" {
					icon = m.theme.IconSkip()
					rowStyle = m.theme.ModuleRowPending
				} else if mod.Err != nil || mod.Status == "FAILED" {
					icon = m.theme.IconCross()
					rowStyle = m.theme.BadgeAlert
				} else {
					icon = theme.GlyphCheck
					rowStyle = m.theme.ModuleRowDone
				}
				hitsStr = fmt.Sprintf("%2dh", mod.Findings)
			} else {
				icon = theme.GlyphUnselected
				rowStyle = m.theme.ModuleRowPending
				hitsStr = " -- "
			}

			truncName := runewidth.Truncate(name, nameColWidth, "…")
			namePad := nameColWidth - runewidth.StringWidth(truncName)
			if namePad > 0 {
				truncName += strings.Repeat(" ", namePad)
			}

			line := fmt.Sprintf("%s %s %s %s",
				icon,
				rowStyle.Render(truncName),
				m.moduleMeter(meterWidth, mod),
				m.theme.PillNeutral.Render(hitsStr),
			)
			b.WriteString(line + "\n")
		}
	}

	content := b.String()
	box := m.theme.FlightDeckLeftPane
	if m.SelectedFinding() == nil {
		// No selection yet: the live module matrix is the attention point.
		box = m.theme.FlightDeckLeftPaneActive
	}
	box = box.Width(width)
	if height > 0 {
		box = box.Height(height)
	}
	return box.Render(content)
}

// renderInspectorDock renders the bottom forensic inspector dock with detailed provenance and runbook.
func (m Model) renderInspectorDock(sel *report.Finding, width int) string {
	var b strings.Builder

	if sel == nil {
		// The dock must never claim a verdict the scan has not reached yet:
		// before every module has finished, the honest state is "in progress".
		msg := fmt.Sprintf("%s SYSTEM BASELINE SECURE — No malicious implants or anomalies detected. Monitoring host integrity...", theme.GlyphClean)
		msgStyle := m.theme.StatValueSafe
		if !m.allModulesFinished() {
			msg = fmt.Sprintf("%s AWAITING TELEMETRY — triage modules are sweeping; the baseline is assessed when the scan completes.", theme.GlyphKernel)
			msgStyle = m.theme.SubSectionHeader
		}
		if m.filterQuery != "" {
			msg = fmt.Sprintf("◈ Filter active: %s — No finding selected in filtered feed.", m.filterQuery)
			msgStyle = m.theme.SubSectionHeader
		}
		b.WriteString(m.theme.InspectorTitle.Render(fmt.Sprintf("%s FORENSIC INSPECTOR DOCK", theme.GlyphBrand)) + "\n")
		b.WriteString(msgStyle.Render(msg))
		return m.theme.InspectorBox.Width(width).Render(b.String())
	}

	report.PopulateFindingDetails(sel)

	// Line 1: Header with Glyph, Severity Badge, Title, Score Meter, and Rule Name
	score := findingScore(*sel)
	if score <= 0 {
		switch report.CanonicalSeverity(sel.Severity) {
		case report.SeverityAlert:
			score = 90
		case report.SeverityWarning:
			score = 70
		case report.SeverityNotice:
			score = 35
		default:
			score = 10
		}
	}
	scoreMeter := m.theme.RenderThreatScoreMeter(score, 10)
	header := fmt.Sprintf("%s FORENSIC DOCK: %s %s  %s  •  Rule: %s",
		theme.GlyphBrand,
		m.theme.SeverityBadge(sel.Severity),
		m.theme.InspectorTitle.Render(sel.Title),
		scoreMeter,
		sel.RuleName,
	)
	b.WriteString(header + "\n\n")

	// Line 2: Target Path & Provenance Metadata
	targetLine := fmt.Sprintf("Target: %s", m.theme.InspectorTarget.Render(sel.Path))
	var metaParts []string
	if sel.Module != "" {
		metaParts = append(metaParts, fmt.Sprintf("Module: %s", sel.Module))
	}
	if sel.EvidenceRecord != nil {
		metaParts = append(metaParts, fmt.Sprintf("Evidence: %s", sel.EvidenceRecord.EvidenceStrength))
	}
	if sel.Confidence != "" {
		metaParts = append(metaParts, fmt.Sprintf("Confidence: %s", sel.Confidence))
	}
	if len(metaParts) > 0 {
		targetLine += "      " + m.theme.FindingTimestamp.Render(strings.Join(metaParts, "   •   "))
	}
	b.WriteString(targetLine + "\n\n")

	// Line 3: Hashes (SHA-256 or MD5)
	sha256 := sel.Hashes["SHA256"]
	if sha256 == "" {
		sha256 = sel.Hashes["MD5"]
	}
	if sha256 != "" {
		b.WriteString(fmt.Sprintf("Digest: %s\n\n", m.theme.InspectorHash.Render("SHA-256: "+sha256)))
	}

	// Line 4: Actionable Containment Command & Hotkeys
	cmd := ""
	for _, step := range sel.Remediation {
		if strings.Contains(step, "`") {
			start := strings.Index(step, "`")
			end := strings.LastIndex(step, "`")
			if end > start {
				cmd = step[start+1 : end]
				break
			}
		}
	}
	if cmd == "" && len(sel.Remediation) > 0 {
		cmd = sel.Remediation[0]
	}

	if cmd != "" {
		cmdBox := m.theme.InspectorCmd.Render("RUNBOOK [c]: " + cmd)
		b.WriteString(cmdBox + "  " + m.theme.FindingTimestamp.Render("[Enter: Full Dossier  p: Path  y/h: Hash  c: Cmd]"))
	} else if len(sel.MITRE) > 0 {
		mitreText := fmt.Sprintf("MITRE: %s %s (%s)", sel.MITRE[0].Tactic, sel.MITRE[0].Technique, sel.MITRE[0].TechniqueName)
		b.WriteString(m.theme.BadgeNotice.Render(mitreText) + "  " + m.theme.FindingTimestamp.Render("[Enter: Full Dossier  p: Path  y/h: Hash]"))
	} else {
		b.WriteString(m.theme.FindingTimestamp.Render("Press [Enter] for full threat dossier  •  [p] Yank path  •  [y/h] Yank hash"))
	}

	return m.theme.InspectorBox.Width(width).Render(b.String())
}

func (m Model) renderBrandHeader(width int, statusText string) string {
	brandPrefix := "✦ "
	if m.theme.ASCII {
		brandPrefix = "* "
	}
	gradientLogo := m.theme.RenderGradientText(brandPrefix+"A E T H E R", theme.AuroraRamp[0], theme.AuroraRamp[1], theme.AuroraRamp[2])
	title := gradientLogo + "  " + m.theme.BrandTagline.Render(":: DEFENSIVE LINUX THREAT HUNTING ENGINE")

	// Dynamic radar telemetry indicator during active scanning
	if !m.scanFinished && !m.noAnim && !m.theme.ASCII && !m.theme.NoColor {
		radarGlyphs := []string{"◐", "◓", "◑", "◒"}
		radarGlyph := radarGlyphs[(m.animFrame/6)%len(radarGlyphs)]
		statusText = m.theme.ActiveRail.Render(radarGlyph+" ") + statusText
	}

	targetPath := "Root Filesystem (/)"
	if len(m.paths) > 0 {
		targetPath = strings.Join(m.paths, ", ")
		if len(targetPath) > 35 {
			targetPath = "..." + targetPath[len(targetPath)-32:]
		}
	}

	yaraBadge := "[SIG: PURE-GO]"
	if yara.IsCompiledIn() {
		yaraBadge = "[SIG: YARA-X]"
	}

	infoRow := fmt.Sprintf("Host: %s  │  Target: %s  │  Elapsed: %s  │  Workers: %d  │  %s  │  %s",
		m.hostname, targetPath, m.formatDuration(m.elapsed), m.threads, yaraBadge, statusText)

	content := fmt.Sprintf("%s\n%s", title, m.theme.FindingTimestamp.Render(infoRow))
	return m.theme.BrandBannerBox.Width(width).Render(content)
}

func (m Model) renderRiskGauge(width int, alerts, warnings int) string {
	gaugeWidth := width - 42
	if gaugeWidth < 10 {
		gaugeWidth = 10
	}
	if gaugeWidth > 35 {
		gaugeWidth = 35
	}

	percent := 0
	label := "[CLEAN & SECURE]"
	var fillStyle lipgloss.Style

	if alerts > 0 {
		percent = 100
		hasDirect := false
		for _, f := range m.findings {
			if f.Severity == report.SeverityAlert || f.Severity == report.SeverityCritical {
				if (f.EvidenceRecord != nil && f.EvidenceRecord.EvidenceStrength == report.StrengthDirect) ||
					f.Verdict == report.VerdictMalicious ||
					f.Confidence == report.ConfidenceHigh {
					hasDirect = true
					break
				}
			}
		}
		if hasDirect {
			label = "[DIRECT COMPROMISE]"
		} else {
			label = "[CORROBORATED ANOMALY]"
		}
		fillStyle = m.theme.StatValueAlert
	} else if warnings > 0 {
		if warnings > 2 {
			percent = 75
			label = "[CORROBORATED ANOMALY]"
		} else {
			percent = 50
			label = "[CONTEXTUAL SUSPICION]"
		}
		fillStyle = m.theme.StatValueWarn
	} else {
		noticeCount := 0
		for _, f := range m.findings {
			if f.Severity == report.SeverityNotice || f.Severity == report.SeverityLow {
				noticeCount++
			}
		}
		if noticeCount > 0 {
			percent = 25
			label = "[AUDIT NOTICE]"
			fillStyle = m.theme.StatValueNotice
		} else {
			percent = 0
			label = "[CLEAN & SECURE]"
			fillStyle = m.theme.StatValueSafe
		}
	}

	// Command Deck verdict moment: the gauge fills over 600ms with an
	// ease-out-quart curve when the finished screen first renders (DESIGN.md
	// motion-draw). Static under --noAnim.
	gaugeRatio := 1.0
	if m.scanFinished && !m.noAnim && !m.finishedAt.IsZero() {
		since := time.Since(m.finishedAt).Seconds()
		const dur = 0.6
		t := since / dur
		if t > 1 {
			t = 1
		}
		if t < 0 {
			t = 0
		}
		// easeOutQuart: 1 - (1-t)^4
		gaugeRatio = 1 - (1-t)*(1-t)*(1-t)*(1-t)
	}
	filled := int(float64(percent) * gaugeRatio * float64(gaugeWidth) / 100)
	empty := gaugeWidth - filled
	if empty < 0 {
		empty = 0
	}

	filledChar := "█"
	emptyChar := "░"
	if m.theme.ASCII {
		filledChar = "#"
		emptyChar = "-"
	}

	bar := fillStyle.Render(strings.Repeat(filledChar, filled)) + m.theme.FindingTimestamp.Render(strings.Repeat(emptyChar, empty))
	return fmt.Sprintf("Threat Level: [%s] %s", bar, fillStyle.Render(label))
}

func (m Model) renderSparkline(samples []float64) string {
	if len(samples) == 0 {
		return "      "
	}
	blocks := []rune{' ', '▂', '▃', '▄', '▅', '▆', '▇', '█'}
	colors := []string{
		"#1E293B", "#0E7490", "#0284C7", "#0099CC",
		"#0EA5E9", "#38BDF8", "#7DD3FC", "#F0FDFF",
	}
	max := 1.0
	for _, v := range samples {
		if v > max {
			max = v
		}
	}
	var b strings.Builder
	for _, v := range samples {
		idx := int((v / max) * 7)
		if idx < 0 {
			idx = 0
		} else if idx > 7 {
			idx = 7
		}
		if m.theme.NoColor || m.theme.ASCII {
			b.WriteRune(blocks[idx])
		} else {
			b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(colors[idx])).Render(string(blocks[idx])))
		}
	}
	return b.String()
}

// brailleBase is the Unicode braille pattern blank (U+2800); dot bits set the
// raised dots per the standard 2x4 cell layout.
const brailleBase = 0x2800

// brailleDots maps cell-local (col,row) -> bit index:
// row0: 0x01 0x10, row1: 0x02 0x20, row2: 0x04 0x40, row3: 0x08 0x80.
var brailleDots = [8]uint16{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}

// donutGeometry: braille ring rendered on a 10x4 cell canvas (20x16 dot grid).
// Terminal cells are ~1:2, braille dots within a cell are ~2:4 wide:tall, so
// dots are display-square and pure circular math in dot-space renders round.
const (
	donutCellsX = 10
	donutCellsY = 4
	donutROuter = 7.4
	donutRInner = 4.2
)

// donutMinSpan guarantees any nonzero severity bucket keeps a visible sliver
// of the ring (parity with the old floor-of-one-segment behavior).
const donutMinSpan = 0.03

// brailleRune assembles a braille character from 8 raised-dot booleans.
func brailleRune(dots [8]bool) rune {
	var v uint16
	for i, on := range dots {
		if on {
			v |= brailleDots[i]
		}
	}
	return rune(brailleBase + int(v))
}

// renderDonutChart draws the severity distribution as a braille-resolution
// ring segmented clockwise from 12 o'clock (alerts -> warnings -> notices ->
// safe), with the sentinel glyph in the hole. Degenerates to a labeled text
// summary under NoColor / ASCII — never a bare placeholder token.
func (m Model) renderDonutChart(alerts, warnings, notices, safe int) string {
	if m.theme.NoColor || m.theme.ASCII {
		return fmt.Sprintf("[RISK  ALERT:%d  WARN:%d  NOTICE:%d  OK:%d]", alerts, warnings, notices, safe)
	}

	total := alerts + warnings + notices + safe
	if total <= 0 {
		total = 1
		safe = 1
	}

	// Normalized spans with a minimum visible sliver for nonzero buckets;
	// excess width is taken from the largest span to keep the ring closed.
	spans := []float64{0, 0, 0, 0}
	weights := []int{alerts, warnings, notices, safe}
	largest := 3
	for i, w := range weights {
		spans[i] = float64(w) / float64(total)
		if spans[i] > spans[largest] {
			largest = i
		}
	}
	excess := 0.0
	for i := range spans {
		if weights[i] > 0 && spans[i] < donutMinSpan {
			excess += donutMinSpan - spans[i]
			spans[i] = donutMinSpan
		}
	}
	if excess > 0 && spans[largest] > excess && largest != -1 {
		spans[largest] -= excess
	}

	sevStyles := []lipgloss.Style{
		m.theme.StatValueAlert,
		m.theme.StatValueWarn,
		m.theme.StatValueNotice,
		m.theme.StatValueSafe,
	}

	// severity fraction boundaries (cumulative, 0 = 12 o'clock, clockwise)
	bounds := make([]float64, 4)
	acc := 0.0
	for i := range spans {
		acc += spans[i]
		bounds[i] = acc
	}
	sevAt := func(frac float64) int {
		for i := 0; i < 3; i++ {
			if frac < bounds[i] {
				return i
			}
		}
		return 3
	}

	cx := float64(donutCellsX)     // dot-space center X (20/2)
	cy := float64(donutCellsY * 2) // dot-space center Y (16/2)

	type cellInfo struct {
		sev int
		on  [8]bool
	}
	grid := make([][]cellInfo, donutCellsY)
	for cy2 := range grid {
		grid[cy2] = make([]cellInfo, donutCellsX)
	}

	for row := 0; row < donutCellsY; row++ {
		for col := 0; col < donutCellsX; col++ {
			var counts [4]int
			for dot := 0; dot < 8; dot++ {
				dx := float64(col*2 + dot%2 + 1) // dot center in dot-space
				dy := float64(row*4 + dot/2 + 1)
				relX := dx - cx
				relY := dy - cy
				r := relX*relX + relY*relY
				if r > donutROuter*donutROuter || r < donutRInner*donutRInner {
					continue
				}
				// angle from 12 o'clock, clockwise: atan2(x, -y)
				frac := (math.Atan2(relX, -relY)/(2*math.Pi) + 1) / 2
				frac -= math.Floor(frac)
				sev := sevAt(frac)
				grid[row][col].on[dot] = true
				grid[row][col].sev = sev
				counts[sev]++
			}
			// dominant severity wins mixed cells
			if grid[row][col].on != [8]bool{} {
				best, bestN := 3, 0
				for sev, n := range counts {
					if n > bestN {
						best, bestN = sev, n
					}
				}
				grid[row][col].sev = best
			}
		}
	}

	centerChar := "✓"
	centerStyle := m.theme.StatValueSafe
	if alerts > 0 {
		centerChar = "!"
		centerStyle = m.theme.StatValueAlert
	} else if warnings > 0 {
		centerChar = "?"
		centerStyle = m.theme.StatValueWarn
	} else if notices > 0 {
		centerChar = "*"
		centerStyle = m.theme.StatValueNotice
	}
	centerCol, centerRow := donutCellsX/2, donutCellsY/2

	var rows []string
	for row := 0; row < donutCellsY; row++ {
		var b strings.Builder
		for col := 0; col < donutCellsX; col++ {
			if row == centerRow && col == centerCol {
				b.WriteString(centerStyle.Render(centerChar))
				continue
			}
			cell := grid[row][col]
			if cell.on == [8]bool{} {
				b.WriteString(" ")
				continue
			}
			b.WriteString(sevStyles[cell.sev].Render(string(brailleRune(cell.on))))
		}
		rows = append(rows, b.String())
	}
	return strings.Join(rows, "\n")
}

func (m Model) renderExecutiveSummaryMatrix(width int, alerts, warnings, notices, infos int, filesScanned int64) string {
	cleanFiles := filesScanned - int64(alerts) - int64(warnings)
	if cleanFiles < 0 {
		cleanFiles = 0
	}

	donut := m.renderDonutChart(alerts, warnings, notices, int(cleanFiles))
	border := lipgloss.RoundedBorder()
	if m.theme.ASCII {
		border = theme.ASCIIBorder
	}

	donutBox := lipgloss.NewStyle().
		Border(border).
		BorderForeground(theme.ColorBorderLit).
		Background(theme.ColorSurface).
		Padding(0, 1).
		Align(lipgloss.Center).
		Render(fmt.Sprintf("%s\n%s", m.theme.KeyHint.Render("DISTRIBUTION"), donut))

	colWidth := (width - 18) / 3
	if colWidth < 18 {
		colWidth = 18
	}

	maliciousBox := lipgloss.NewStyle().
		Border(border).
		BorderForeground(theme.ColorAlert).
		Background(theme.ColorSurface).
		Padding(0, 1).
		Width(colWidth)

	suspiciousBox := lipgloss.NewStyle().
		Border(border).
		BorderForeground(theme.ColorWarning).
		Background(theme.ColorSurface).
		Padding(0, 1).
		Width(colWidth)

	safeBox := lipgloss.NewStyle().
		Border(border).
		BorderForeground(theme.ColorNotice).
		Background(theme.ColorSurface).
		Padding(0, 1).
		Width(colWidth)

	malText := fmt.Sprintf("%s\n%s\n%s",
		m.theme.StatValueAlert.Render(fmt.Sprintf("%s MALICIOUS (%d)", m.theme.IconAlert(), alerts)),
		m.theme.FindingRowNormal.Render(fmt.Sprintf("%d Confirmed Threat(s)", alerts)),
		m.theme.FindingTimestamp.Render("Backdoors & Implants"),
	)
	if alerts == 0 {
		malText = fmt.Sprintf("%s\n%s\n%s",
			m.theme.StatValueAlert.Render(fmt.Sprintf("%s MALICIOUS (0)", m.theme.IconAlert())),
			m.theme.FindingTimestamp.Render("0 Active Threats"),
			m.theme.FindingTimestamp.Render("No Backdoors Found"),
		)
	}

	suspText := fmt.Sprintf("%s\n%s\n%s",
		m.theme.StatValueWarn.Render(fmt.Sprintf("%s SUSPICIOUS (%d)", m.theme.IconWarn(), warnings+notices)),
		m.theme.FindingRowNormal.Render(fmt.Sprintf("%d Warn / %d Notice", warnings, notices)),
		m.theme.FindingTimestamp.Render("Anomalies / Autostarts"),
	)

	safeText := fmt.Sprintf("%s\n%s\n%s",
		m.theme.StatValueSafe.Render(fmt.Sprintf("%s SAFE ASSETS (%s)", m.theme.IconClean(), m.formatNumber(cleanFiles))),
		m.theme.FindingRowNormal.Render(fmt.Sprintf("%s Files Verified Clean", m.formatNumber(cleanFiles))),
		m.theme.FindingTimestamp.Render("Baseline Intact"),
	)

	cols := lipgloss.JoinHorizontal(lipgloss.Top,
		donutBox, " ",
		maliciousBox.Render(malText), " ",
		suspiciousBox.Render(suspText), " ",
		safeBox.Render(safeText),
	)

	return cols
}

func formatPathCol(p string, width int) string {
	w := runewidth.StringWidth(p)
	if w <= width {
		return p + strings.Repeat(" ", width-w)
	}
	if width <= 12 {
		return runewidth.Truncate(p, width, "…")
	}
	base := filepath.Base(p)
	baseW := runewidth.StringWidth(base)
	if baseW+8 <= width {
		prefixW := width - baseW - 5
		if prefixW < 3 {
			prefixW = 3
		}
		prefix := runewidth.Truncate(p, prefixW, "")
		res := fmt.Sprintf("%s.../%s", prefix, base)
		pad := width - runewidth.StringWidth(res)
		if pad > 0 {
			res += strings.Repeat(" ", pad)
		}
		return res
	}
	tailLen := width - 3
	tail := ""
	if tailLen > 0 && len(p) >= tailLen {
		tail = p[len(p)-tailLen:]
	}
	res := "..." + tail
	pad := width - runewidth.StringWidth(res)
	if pad > 0 {
		res += strings.Repeat(" ", pad)
	}
	return res
}

// splitPaneMinWidth is the total width at which the findings feed and threat
// preview attempt a side-by-side split instead of stacked sections.
const splitPaneMinWidth = 110

// Feed table floors: how much room the path and reason columns need before
// rows wrap and break the table grid. The compact variant is used by the
// split-pane layout, where the feed shares width with the preview.
const (
	feedTableFixedOverhead = 40
	compactMinInnerWidth   = feedTableFixedOverhead + 12 + 10 // 62

	// feedFlashFrames is the decay length of the stagger reveal wash, in
	// 60 FPS frames (~170ms) — DESIGN.md list stagger, capped so a large
	// batch still reads as one wave rather than a slow cascade.
	feedFlashFrames = 10
	// feedStaggerMaxRows caps how many rows of a batch get offset births;
	// rows beyond the cap share the last offset so the wave stays fast.
	feedStaggerMaxRows  = 12
	normalMinInnerWidth = feedTableFixedOverhead + 18 + 14 // 72
)

func (m Model) renderFindingsFeed(width int) string {
	sel := m.SelectedFinding()

	// Decide whether the wide side-by-side layout fits: the feed pane must
	// hold the compact table without wrapping.
	splitPane := false
	feedWidth, previewWidth := 0, 0
	if sel != nil && width >= splitPaneMinWidth {
		feedWidth = width * 62 / 100
		if feedWidth-6 >= compactMinInnerWidth {
			previewWidth = width - feedWidth
			splitPane = true
		}
	}

	maxVisible := 5
	if m.height > 26 {
		maxVisible = 7
	}
	if splitPane && m.height > 30 {
		// The split pane reclaims the vertical space the stacked preview
		// used to consume, so show more feed rows when the window allows.
		maxVisible = 10
	}

	feedInner, _ := m.renderFeedInner(width, maxVisible, false)

	if !splitPane {
		feedBox := m.theme.CardBox.Width(width).Render(feedInner)
		if sel == nil {
			return feedBox
		}
		previewInner, _ := m.previewContent(sel, width)
		previewBox := m.theme.CardActive.Width(width).Render(previewInner)
		return feedBox + "\n" + previewBox
	}

	narrowInner, _ := m.renderFeedInner(feedWidth, maxVisible, true)
	previewInner, _ := m.previewContent(sel, previewWidth)

	// Measure the true rendered height of each pane's content (including any
	// wrapped lines) so the bordered boxes bottom-align regardless of wrap
	// behavior inside either pane.
	feedMeasure := lipgloss.NewStyle().Width(feedWidth).Render(narrowInner)
	previewMeasure := lipgloss.NewStyle().Width(previewWidth).Render(previewInner)
	paneHeight := lipgloss.Height(feedMeasure)
	if h := lipgloss.Height(previewMeasure); h > paneHeight {
		paneHeight = h
	}

	feedBox := m.theme.CardBox.Width(feedWidth).Height(paneHeight).Render(narrowInner)
	previewBox := m.theme.CardActive.Width(previewWidth).Height(paneHeight).Render(previewInner)
	return lipgloss.JoinHorizontal(lipgloss.Top, feedBox, previewBox)
}

// renderInstrumentLine renders the Command Deck instrument line: scan phase,
// converging threat score, and the severity heat strip — the operator reads
// "how bad, how fast" without opening a single dossier.
func (m Model) renderInstrumentLine(width int) string {
	phase := m.scanPhaseLabel()
	phaseStyle := m.theme.SubSectionHeader
	switch phase {
	case "VERDICT":
		phaseStyle = m.theme.StatValueAlert
	case "CORRELATING":
		phaseStyle = m.theme.StatValueWarn
	}

	score := m.threatScore()
	meter := m.theme.RenderThreatScoreMeter(score, 8)
	scoreStyle := m.theme.StatValueNotice
	if score >= 85 {
		scoreStyle = m.theme.StatValueAlert
	} else if score >= 50 {
		scoreStyle = m.theme.StatValueWarn
	}

	phasePart := phaseStyle.Render("PHASE " + phase)
	scorePart := fmt.Sprintf("SCORE %s %d", meter, score)

	heatWidth := width - lipgloss.Width(phasePart) - lipgloss.Width(scorePart) - 16
	var heatPart string
	if heatWidth >= 12 {
		heatPart = "HEAT " + m.renderHeatStrip(min(24, heatWidth))
	}

	line := fmt.Sprintf("%s  %s  %s", phasePart, scoreStyle.Render(scorePart), heatPart)
	return runewidth.Truncate(line, width, "…")
}

// renderHeatStrip renders per-second finding density as severity-colored
// cells (rose=alert, amber=warning, sky=notice, dim=quiet). Degrades to a
// textual count under NoColor/ASCII.
func (m Model) renderHeatStrip(cells int) string {
	if m.theme.NoColor || m.theme.ASCII {
		alerts, warns := 0, 0
		for _, b := range m.heatBuckets {
			alerts += b.alerts
			warns += b.warnings
		}
		return fmt.Sprintf("[A:%d W:%d]", alerts, warns)
	}
	buckets := m.heatBuckets
	if len(buckets) > cells {
		buckets = buckets[len(buckets)-cells:]
	}
	var b strings.Builder
	for i := 0; i < cells; i++ {
		var bucket heatBucket
		if i < cells-len(buckets) {
			b.WriteString(m.theme.Divider.Render("·"))
			continue
		}
		bucket = buckets[i-(cells-len(buckets))]
		switch {
		case bucket.alerts > 0:
			b.WriteString(m.theme.StatValueAlert.Render("▪"))
		case bucket.warnings > 0:
			b.WriteString(m.theme.StatValueWarn.Render("▪"))
		case bucket.notices > 0:
			b.WriteString(m.theme.StatValueNotice.Render("▪"))
		default:
			b.WriteString(m.theme.Divider.Render("·"))
		}
	}
	return b.String()
}

// allModulesFinished reports whether every registered triage module has
// completed. Before that, no surface may claim a final verdict.
func (m Model) allModulesFinished() bool {
	if len(m.moduleOrder) == 0 {
		return false
	}
	for _, name := range m.moduleOrder {
		if mod, ok := m.activeModules[name]; !ok || !mod.Finished {
			return false
		}
	}
	return true
}

// renderCoverageChips renders the DESIGN.md §5 empty-state coverage chips: one
// pill per triage module with its live state (done clean / sweeping / pending /
// failed / skipped). Returns "" before any module telemetry has arrived.
func (m Model) renderCoverageChips() string {
	if len(m.moduleOrder) == 0 {
		return ""
	}
	var chips []string
	for _, name := range m.moduleOrder {
		mod, ok := m.activeModules[name]
		if !ok {
			continue
		}
		switch {
		case mod.Status == "NOT IMPLEMENTED":
			chips = append(chips, m.theme.PillInfo.Render(m.theme.IconSkip()+" "+name))
		case mod.Err != nil || mod.Status == "FAILED":
			chips = append(chips, m.theme.PillAlert.Render(m.theme.IconCross()+" "+name))
		case mod.Finished:
			chips = append(chips, m.theme.PillNotice.Render(m.theme.IconCheck()+" "+name))
		case mod.Running:
			chips = append(chips, m.theme.PillNeutral.Render(m.spinner.View()+" "+name))
		default:
			chips = append(chips, m.theme.PillNeutral.Render("○ "+name))
		}
	}
	if len(chips) == 0 {
		return ""
	}
	return "  " + strings.Join(chips, " ")
}

// expandedRowExtraLines returns how many terminal lines an expanded feed row
// adds beyond the standard stride (0 when not expanded). Mirrors the wrap
// logic in renderFeedInner — compact-pane column floors when compact — so the
// mouse geometry stays in lockstep with the rendered feed.
func (m Model) expandedRowExtraLines(f report.Finding, feedWidth int, compact bool) int {
	if m.expandedKey == "" || m.expandedKey != feedRowKey(f) {
		return 0
	}
	innerWidth := feedWidth - 3 // pane border + vertical padding
	if innerWidth < 64 {
		innerWidth = 64
	}
	availForPathReason := innerWidth - feedTableFixedOverhead
	if availForPathReason < 24 {
		availForPathReason = 24
	}
	minPath, minReason := 18, 14
	if compact {
		minPath, minReason = 12, 10
	}
	pathWidth := availForPathReason * 42 / 100
	if pathWidth < minPath {
		pathWidth = minPath
	}
	reasonWidth := availForPathReason - pathWidth
	if reasonWidth < minReason {
		reasonWidth = minReason
	}
	lines := plain.WrapWords(f.Reason, reasonWidth)
	if len(lines) > 4 {
		return 4
	}
	return len(lines)
}

// renderFeedInner renders the findings feed content (section header, table
// header, and the visible row window) and reports its rendered line count.
// In compact mode (split-pane layout) the path and reason column floors
// shrink so the full table still fits inside the narrower feed pane.
func (m Model) renderFeedInner(width, maxVisible int, compact bool) (string, int) {
	list := m.currentList()

	var b strings.Builder
	header := fmt.Sprintf("Findings Feed (%d total", len(m.findings))
	if m.filterQuery != "" {
		header += fmt.Sprintf(", %d matched filter %q", len(list), m.filterQuery)
	} else {
		switch m.sortBy {
		case sortBySeverity:
			header += " · worst-first"
		case sortByArrival:
			header += " · arrival order"
		}
	}
	header += "):"
	b.WriteString(m.theme.SectionHeader.Render(header) + "\n\n")

	if len(list) == 0 {
		if m.filterQuery != "" {
			b.WriteString(m.theme.StatValueSafe.Render(fmt.Sprintf("  No findings match filter %q. Press [Esc] to clear the query.", m.filterQuery)) + "\n")
		} else {
			b.WriteString(m.theme.StatValueSafe.Render("  ✓ No security indicators or anomalies detected. All inspected files verified clean.") + "\n")
			// Coverage chips (DESIGN.md §5): what has been checked so far, with
			// honest per-module state — empty does not mean "unchecked".
			if chips := m.renderCoverageChips(); chips != "" {
				b.WriteString(chips + "\n")
			}
		}
		return b.String(), strings.Count(b.String(), "\n")
	}

	// Calculate inner usable width inside CardBox (accounting for borders and padding)
	innerWidth := width - 6
	if innerWidth < 64 {
		innerWidth = 64
	}

	// Dynamic column layout
	// prefix: 2 | badge: 9 | space: 1 | ts: 8 | div1: 3 | mod: 11 | div2: 3 | div3: 3 = 40 runes
	fixedOverhead := feedTableFixedOverhead
	availForPathReason := innerWidth - fixedOverhead
	if availForPathReason < 24 {
		availForPathReason = 24
	}

	// Column floors adapt to the layout: the split-pane feed pane is compact
	// (path 12 / reason 10), the full-width stacked layout gets roomier ones.
	minPath, minReason := 18, 14
	if compact {
		minPath, minReason = 12, 10
	}

	pathWidth := availForPathReason * 42 / 100
	if pathWidth < minPath {
		pathWidth = minPath
	}
	reasonWidth := availForPathReason - pathWidth
	if reasonWidth < minReason {
		reasonWidth = minReason
	}

	// Table Column Header row
	div := m.theme.Divider.Render("│")
	tblHeader := fmt.Sprintf("  %s %s %s %-11s %s %-*s %s %-*s",
		m.theme.TableHead.Render("SEVERITY "),
		m.theme.TableHead.Render("  TIME  "),
		div,
		m.theme.TableHead.Render("MODULE"),
		div,
		pathWidth, m.theme.TableHead.Render(runewidth.Truncate("TARGET PATH", pathWidth, "…")),
		div,
		reasonWidth, m.theme.TableHead.Render(runewidth.Truncate("OBSERVED EVIDENCE / DETAILS", reasonWidth, "…")),
	)
	b.WriteString(tblHeader + "\n")
	sepLine := strings.Repeat("─", innerWidth)
	b.WriteString(m.theme.Divider.Render(sepLine) + "\n\n")

	// Vertical window is computed by the caller (stacked vs split-pane layouts
	// expose different amounts of vertical room for the feed).
	start := 0
	if m.selectedIndex >= maxVisible {
		start = m.selectedIndex - maxVisible + 1
	}
	end := start + maxVisible
	if end > len(list) {
		end = len(list)
	}

	for i := start; i < end; i++ {
		f := list[i]
		badge := m.theme.SeverityBadge(f.Severity)
		ts := f.Timestamp.Format("15:04:05")
		prefix := "  "
		rowPulse := false
		if i == m.selectedIndex {
			// 200ms bright pulse on the active rail right after a selection
			// move (DESIGN.md motion-fast); settles back to the lit rail.
			rowPulse = !m.noAnim && !m.lastSelectMove.IsZero() && time.Since(m.lastSelectMove) < 200*time.Millisecond
			railStyle := m.theme.ActiveRail
			if rowPulse {
				railStyle = lipgloss.NewStyle().Foreground(theme.ColorTextPrim).Bold(true)
			}
			if m.theme.ASCII {
				prefix = railStyle.Render("> ")
			} else {
				prefix = railStyle.Render(theme.GlyphActiveRail + " ")
			}
		}
		pathStr := formatPathCol(f.Path, pathWidth)
		reasonStr := runewidth.Truncate(f.Reason, reasonWidth, "…")
		reasonPad := reasonWidth - runewidth.StringWidth(reasonStr)
		if reasonPad > 0 {
			reasonStr += strings.Repeat(" ", reasonPad)
		}

		line := fmt.Sprintf("%s%s %s %s %-11s %s %s %s %s",
			prefix,
			badge,
			m.theme.FindingTimestamp.Render(ts),
			div,
			m.theme.FindingModule.Render(runewidth.Truncate(f.Module, 11, "")),
			div,
			m.theme.FindingPath.Render(pathStr),
			div,
			m.theme.FindingReason.Render(reasonStr),
		)

		// One blank line between finding rows: each finding reads as its own
		// record instead of a compressed table wall. The 200ms selection pulse
		// spotlights the whole row (bold) before settling to the lit rail.
		if i == m.selectedIndex {
			rowStyle := m.theme.FindingRowSelected
			if rowPulse && !m.theme.NoColor && !m.theme.ASCII {
				rowStyle = rowStyle.Copy().Bold(true)
			}
			b.WriteString(rowStyle.Render(line) + "\n")
		} else {
			rowStyle := m.theme.FindingRowNormal
			// Stagger flash (DESIGN.md list stagger): rows born from a batch
			// arrival carry a decaying highlight wash — row i lights up i
			// frames after row i-1, producing a fast top-to-bottom wave. Purely
			// a background overlay, so geometry and mouse hit-testing are
			// unchanged; frozen under --no-anim/ASCII/NO_COLOR.
			if birth, ok := m.rowBirth[feedRowKey(f)]; ok && !m.noAnim && !m.theme.NoColor && !m.theme.ASCII {
				if age := m.animFrame - birth; age >= 0 && age < feedFlashFrames {
					t := float64(age) / float64(feedFlashFrames)
					rowStyle = rowStyle.Copy().Background(lipgloss.Color(theme.BlendColor(string(theme.ColorOverlay), string(theme.ColorSurface), t)))
				}
			}
			b.WriteString(rowStyle.Render(line) + "\n")
		}

		// Expanded detail: [x] toggles a wrapped reason preview inline.
		if m.expandedKey != "" && m.expandedKey == feedRowKey(f) && f.Reason != "" {
			wrapped := plain.WrapWords(f.Reason, reasonWidth)
			if len(wrapped) > 4 {
				wrapped = wrapped[:4]
			}
			for _, wl := range wrapped {
				b.WriteString("      " + m.theme.FindingReason.Render(runewidth.Truncate(wl, reasonWidth, "")) + "\n")
			}
		}
		b.WriteString("\n")
	}

	return b.String(), strings.Count(b.String(), "\n")
}

// previewContent renders the live quick-preview body for the selected finding
// and reports its rendered line count.
func (m Model) previewContent(sel *report.Finding, width int) (string, int) {
	report.PopulateFindingDetails(sel)

	textWidth := width - 20
	if textWidth < 12 {
		textWidth = 12
	}

	var p strings.Builder
	pTitle := fmt.Sprintf("%s THREAT PREVIEW  •  %s  %s", theme.GlyphBrand, m.theme.SeverityBadge(sel.Severity), m.theme.BrandTitle.Render(sel.Title))
	p.WriteString(pTitle + "\n")

	p.WriteString(fmt.Sprintf("  %s %s\n",
		m.theme.ModalFieldKey.Render("Target File: "),
		m.theme.FindingPath.Render(sel.Path),
	))

	var metaTokens []string
	if score := findingScore(*sel); score > 0 {
		metaTokens = append(metaTokens, fmt.Sprintf("Score: %d/100", score))
	}
	if len(sel.MITRE) > 0 {
		metaTokens = append(metaTokens, fmt.Sprintf("MITRE: %s", sel.MITRE[0].Technique))
	}
	if sel.ConfidenceRationale != "" {
		metaTokens = append(metaTokens, sel.ConfidenceRationale)
	}
	if len(metaTokens) > 0 {
		p.WriteString(fmt.Sprintf("  %s %s\n",
			m.theme.ModalFieldKey.Render("Attributes:  "),
			m.theme.KeyHint.Render(runewidth.Truncate(strings.Join(metaTokens, "  │  "), textWidth, "…")),
		))
	}

	if sel.Why != "" {
		whyText := runewidth.Truncate(sel.Why, textWidth, "…")
		p.WriteString(fmt.Sprintf("  %s %s\n",
			m.theme.ModalFieldKey.Render("Assessment:  "),
			m.theme.FindingRowNormal.Render(whyText),
		))
	}
	if len(sel.Remediation) > 0 {
		remText := runewidth.Truncate(sel.Remediation[0], textWidth, "…")
		p.WriteString(fmt.Sprintf("  %s %s\n",
			m.theme.ModalFieldKey.Render("Containment: "),
			m.theme.FindingReason.Render(remText),
		))
	}
	p.WriteString("  " + m.theme.ModalFieldKey.Render("Actions:     ") +
		m.theme.KeyHint.Render("[Enter]") + m.theme.FindingReason.Render(" Dossier  •  ") +
		m.theme.KeyHint.Render("[y]") + m.theme.FindingReason.Render(" Path  •  ") +
		m.theme.KeyHint.Render("[h]") + m.theme.FindingReason.Render(" Hash  •  ") +
		m.theme.KeyHint.Render("[r]") + m.theme.FindingReason.Render(" Runbook  •  ") +
		m.theme.KeyHint.Render("[n/N]") + m.theme.FindingReason.Render(" Alert  •  ") +
		m.theme.KeyHint.Render("[?]") + m.theme.FindingReason.Render(" Shortcuts"))

	return p.String(), strings.Count(p.String(), "\n")
}

func (m Model) renderDetailModal() string {
	f := m.SelectedFinding()
	if f == nil {
		return m.renderDashboard()
	}

	report.PopulateFindingDetails(f)

	modalWidth := 78
	if m.width > 86 {
		modalWidth = m.width - 8
	}
	if modalWidth > 100 {
		modalWidth = 100
	}

	var b strings.Builder
	badge := m.theme.SeverityBadge(f.Severity)
	title := fmt.Sprintf("%s FORENSIC THREAT DOSSIER :: %s %s", theme.GlyphBrand, badge, f.Title)
	b.WriteString(m.theme.ModalHeader.Render(title) + "\n\n")

	// Render Tab Navigation Bar
	tabTitles := []string{"[1] Assessment", "[2] Artifact", "[3] Hex Inspector", "[4] MITRE ATT&CK", "[5] Remediation"}
	var tabsRow strings.Builder
	for i, tTitle := range tabTitles {
		if i == m.activeTab {
			tabsRow.WriteString(m.theme.TabActive.Render(" "+tTitle+" ") + "  ")
		} else {
			tabsRow.WriteString(m.theme.TabInactive.Render(" "+tTitle+" ") + "  ")
		}
	}
	b.WriteString(tabsRow.String() + "\n\n")

	// Render Active Tab Content into buffer for scrollable viewport
	var content strings.Builder
	switch m.activeTab {
	case 0: // Assessment
		content.WriteString(m.theme.SubSectionHeader.Render("EXECUTIVE THREAT ASSESSMENT & REASONING") + "\n")
		content.WriteString(fmt.Sprintf("%s %s\n", m.theme.ModalFieldKey.Render("Detection Rule:"), f.RuleName))
		content.WriteString(fmt.Sprintf("%s %s\n", m.theme.ModalFieldKey.Render("Security Module:"), f.Module))
		content.WriteString(fmt.Sprintf("%s %s  │  %s %s (Confidence: %s)\n",
			m.theme.ModalFieldKey.Render("Alert Severity:"), f.Severity,
			m.theme.ModalFieldKey.Render("Verdict:"), f.Verdict, f.Confidence))
		if f.ConfidenceRationale != "" {
			content.WriteString(fmt.Sprintf("%s %s\n", m.theme.ModalFieldKey.Render("Rationale:     "), f.ConfidenceRationale))
		}
		if f.EvidenceRecord != nil && len(f.EvidenceRecord.ContributingDetectors) > 0 {
			content.WriteString(fmt.Sprintf("%s %s\n", m.theme.ModalFieldKey.Render("Corroboration: "), strings.Join(f.EvidenceRecord.ContributingDetectors, ", ")))
		}
		if f.Why != "" {
			content.WriteString(fmt.Sprintf("\n%s\n%s\n", m.theme.ModalFieldKey.Render("Why This Pattern Is Dangerous:"), f.Why))
		}

	case 1: // Artifact Details
		content.WriteString(m.theme.SubSectionHeader.Render("FORENSIC ARTIFACT & HOST EVIDENCE") + "\n")
		content.WriteString(fmt.Sprintf("%s %s\n", m.theme.ModalFieldKey.Render("Target File Path:"), f.Path))
		content.WriteString(fmt.Sprintf("%s %s\n", m.theme.ModalFieldKey.Render("Detection Time:  "), f.Timestamp.Format(time.RFC3339)))
		if f.EvidenceRecord != nil {
			content.WriteString(fmt.Sprintf("%s %s  │  %s %s\n",
				m.theme.ModalFieldKey.Render("Package Status:  "), f.EvidenceRecord.PackageStatus,
				m.theme.ModalFieldKey.Render("Context Profile:"), f.EvidenceRecord.ContextProfile))
		}
		if f.Evidence != "" {
			content.WriteString(fmt.Sprintf("\n%s\n  %s\n", m.theme.ModalFieldKey.Render("Matched Evidence:"), f.Evidence))
		}
		if f.Snippet != nil && len(f.Snippet.Lines) > 0 {
			content.WriteString(fmt.Sprintf("\n%s\n", m.theme.SubSectionHeader.Render("SOURCE CODE CONTEXT & MATCH LINE:")))
			for _, sl := range f.Snippet.Lines {
				lineIndicator := "  "
				lineNo := fmt.Sprintf("%4d │ ", sl.Number)
				if sl.IsMatch {
					lineIndicator = "▶ "
					content.WriteString(fmt.Sprintf("  %s%s%s\n",
						m.theme.BadgeAlert.Render(lineIndicator),
						m.theme.ModalFieldKey.Render(lineNo),
						m.theme.FindingRowSelected.Render(sl.Text)))
				} else {
					content.WriteString(fmt.Sprintf("  %s%s%s\n",
						lineIndicator,
						m.theme.FindingTimestamp.Render(lineNo),
						sl.Text))
				}
			}
		}
		if len(f.Hashes) > 0 {
			content.WriteString(fmt.Sprintf("\n%s\n", m.theme.ModalFieldKey.Render("Cryptographic Hashes:")))
			for k, v := range f.Hashes {
				content.WriteString(fmt.Sprintf("  • %-8s %s\n", k+":", v))
			}
		}

	case 2: // Hex & Byte Inspector
		content.WriteString(m.theme.SubSectionHeader.Render("RAW FORENSIC PAYLOAD BYTE DUMP (HEX / ASCII)") + "\n")
		var rawBytes []byte
		if f.EvidenceRecord != nil && f.EvidenceRecord.LineContent != "" {
			rawBytes = []byte(f.EvidenceRecord.LineContent)
		} else if f.Evidence != "" {
			rawBytes = []byte(f.Evidence)
		} else if f.Snippet != nil && len(f.Snippet.Lines) > 0 {
			var sb strings.Builder
			for _, l := range f.Snippet.Lines {
				sb.WriteString(l.Text + "\n")
			}
			rawBytes = []byte(sb.String())
		}
		if len(rawBytes) == 0 {
			content.WriteString(fmt.Sprintf("  Target Path: %s\n", f.Path))
			if len(f.Hashes) > 0 {
				content.WriteString(fmt.Sprintf("  SHA-256:     %s\n", f.Hashes["SHA256"]))
			}
			content.WriteString("  No in-memory raw payload bytes captured for this structural finding.\n")
		} else {
			content.WriteString(fmt.Sprintf("  Payload Size: %d bytes  │  Target: %s\n\n", len(rawBytes), runewidth.Truncate(f.Path, 50, "…")))
			content.WriteString(formatHexDump(rawBytes, 512))
		}

	case 3: // MITRE ATT&CK
		content.WriteString(m.theme.SubSectionHeader.Render("MITRE ATT&CK FRAMEWORK CLASSIFICATION") + "\n")
		if len(f.MITRE) == 0 {
			content.WriteString("  No MITRE ATT&CK techniques mapped to this finding.\n")
		} else {
			for _, mit := range f.MITRE {
				content.WriteString(fmt.Sprintf("  • %s %s :: %s\n",
					m.theme.KeyHint.Render("["+mit.Technique+"]"),
					m.theme.ModalFieldKey.Render(mit.Tactic),
					mit.TechniqueName))
			}
		}

	case 4: // Remediation Plan
		content.WriteString(m.theme.SubSectionHeader.Render("RECOMMENDED CONTAINMENT & REMEDIATION PLAN") + "\n")
		if len(f.Remediation) == 0 {
			content.WriteString("  No specific remediation steps required for this finding.\n")
		} else {
			for idx, step := range f.Remediation {
				content.WriteString(fmt.Sprintf("  %d. %s\n", idx+1, step))
			}
		}
	}

	// Viewport window calculation
	lines := strings.Split(content.String(), "\n")
	maxVisible := m.height - 12
	if maxVisible < 5 {
		maxVisible = 5
	}

	scrollY := m.modalScrollY
	if scrollY > len(lines)-maxVisible {
		scrollY = len(lines) - maxVisible
	}
	if scrollY < 0 {
		scrollY = 0
	}

	visibleEnd := scrollY + maxVisible
	if visibleEnd > len(lines) {
		visibleEnd = len(lines)
	}

	for i := scrollY; i < visibleEnd; i++ {
		b.WriteString(lines[i] + "\n")
	}

	if len(lines) > maxVisible {
		scrollIndicator := fmt.Sprintf("▲ [Scroll: Line %d-%d of %d  •  Use j/k, PgUp/PgDn, g/G] ▼",
			scrollY+1, visibleEnd, len(lines))
		b.WriteString(m.theme.KeyHint.Render(scrollIndicator) + "\n")
	} else {
		b.WriteString("\n")
	}

	footer := fmt.Sprintf("%s Tab   %s Scroll   %s Path   %s Hash   %s Cmd   %s Close",
		m.theme.KeyCap.Render("[Tab/1-5]"),
		m.theme.KeyCap.Render("[j/k]"),
		m.theme.KeyCap.Render("[p]"),
		m.theme.KeyCap.Render("[y/h]"),
		m.theme.KeyCap.Render("[c]"),
		m.theme.KeyCap.Render("[Esc]"),
	)
	b.WriteString(m.theme.FindingTimestamp.Render(footer))

	// Focus ramp: for the first ~160ms after opening, the dossier carries
	// the luminous rail border before settling to the standard overlay
	// border — a perceptible landing transition instead of an instant snap.
	modal := m.theme.ModalBox.Width(modalWidth)
	if !m.noAnim && time.Since(m.detailOpenedAt) < 160*time.Millisecond {
		modal = modal.BorderForeground(theme.ColorBorderLit)
	}
	box := modal.Render(b.String())

	// Landing slide: the dossier eases in from the right over 300ms
	// (motion-base), pairing the existing 160ms border ramp with a
	// positional transition so the modal "arrives" instead of snapping.
	if !m.noAnim && time.Since(m.detailOpenedAt) < 300*time.Millisecond {
		progress := float64(time.Since(m.detailOpenedAt)) / float64(300*time.Millisecond)
		if progress < 0 {
			progress = 0
		}
		if progress > 1 {
			progress = 1
		}
		pad := int(float64(3) * (1 - progress)) // 3 -> 0 columns
		if pad > 0 {
			box = lipgloss.NewStyle().MarginLeft(pad).Render(box)
		}
	}

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// renderQuitConfirm renders the guarded-quit confirmation shown while a scan
// is still in flight and [q] was pressed.
func (m Model) renderQuitConfirm() string {
	w := 64
	if m.width > 80 {
		w = m.width - 20
	}
	if w > 72 {
		w = 72
	}

	var b strings.Builder
	b.WriteString(m.theme.ModalHeader.Render("◆  SCAN IN PROGRESS — ABORT?") + "\n\n")
	b.WriteString(m.theme.FindingRowNormal.Render("Quitting now stops all detection modules mid-flight.") + "\n")
	b.WriteString(m.theme.FindingRowNormal.Render("Findings gathered so far stay on screen but no final") + "\n")
	b.WriteString(m.theme.FindingRowNormal.Render("report is written.") + "\n\n")
	b.WriteString("\n" + m.theme.KeyHint.Render("[y]") + m.theme.FindingReason.Render(" Abort & quit      ") +
		m.theme.KeyHint.Render("[n]") + m.theme.FindingReason.Render(" Continue scanning      ") +
		m.theme.KeyHint.Render("[Esc]") + m.theme.FindingReason.Render(" Continue"))

	box := m.theme.CommandPalette.Width(w).Render(b.String())
	return box
}

func (m Model) renderCommandPalette() string {
	w := 78
	if m.width > 86 {
		w = m.width - 8
	}
	if w > 94 {
		w = 94
	}

	var b strings.Builder
	b.WriteString(m.theme.ModalHeader.Render("◈  AETHER FORENSIC COMMAND CENTER") + "\n\n")

	// Search Input Box — real textinput: blinking cursor, paste, word editing
	b.WriteString(m.theme.SubSectionHeader.Render("  ◈ Filter Actions: ") + m.paletteInput.View() + "\n\n")

	actions := m.getFilteredPaletteActions()
	if len(actions) == 0 {
		b.WriteString(m.theme.FindingRowNormal.Render("  No matching actions found. Use backspace to widen search query.") + "\n")
	} else {
		// Scroll window: the selection is always inside the visible slice, so
		// keyboard navigation past item 10 keeps the cursor on screen.
		const maxItems = 10
		start := m.paletteSelectedIndex - maxItems/2
		if start < 0 {
			start = 0
		}
		if start+maxItems > len(actions) {
			start = len(actions) - maxItems
		}
		if start < 0 {
			start = 0
		}
		end := start + maxItems
		if end > len(actions) {
			end = len(actions)
		}
		for i := start; i < end; i++ {
			act := actions[i]
			paddedKey := runewidth.FillRight(act.Key, 14)
			line := fmt.Sprintf("  %s %s — %s", m.theme.KeyHint.Render(paddedKey), act.Title, act.Description)
			if i == m.paletteSelectedIndex {
				b.WriteString(m.theme.FindingRowSelected.Render("▶ "+line) + "\n")
			} else {
				b.WriteString("  " + line + "\n")
			}
		}
		if start > 0 {
			b.WriteString(m.theme.FindingTimestamp.Render(fmt.Sprintf("  ↑ %d more above", start)) + "\n")
		}
		if end < len(actions) {
			b.WriteString(m.theme.FindingTimestamp.Render(fmt.Sprintf("  ↓ %d more below (use ↓ to scroll)", len(actions)-end)) + "\n")
		}
	}

	b.WriteString("\n" + m.theme.KeyHint.Render("[Enter] Execute  [↑/↓] Navigate  [Type] Filter  [Esc/?] Dismiss"))

	box := m.theme.CommandPalette.Width(w).Render(b.String())
	return box
}

// verdictShimmer renders the verdict headline as a breathing gradient: the
// severity color rising toward white-hot and back, one full breath every
// ~1.1s at 60 FPS during the post-finish hold window, then freezing on a
// static gradient. Degraded to plain text under NoColor.
func (m Model) verdictShimmer(text, sevHex string) string {
	if m.theme.NoColor {
		return text
	}
	// Specular sweep: a bright window travels across the headline (one pass
	// per ~1.1s) on top of the breathing gradient — the "liquid" finish.
	runes := []rune(text)
	if !m.noAnim && len(runes) > 0 {
		sweepLen := len(runes) / 3
		if sweepLen < 3 {
			sweepLen = 3
		}
		sweepPos := (m.animFrame * 2) % (len(runes) + sweepLen*2)
		var b strings.Builder
		ink := m.theme.FindingTimestamp
		for i := 0; i < len(runes); i++ {
			ch := runes[i]
			switch dist := i - (sweepPos - sweepLen); {
			case ch == ' ':
				b.WriteRune(ch)
			case dist >= 0 && dist < sweepLen/2:
				b.WriteString("\x1b[1m\x1b[97m" + string(ch) + "\x1b[0m")
			default:
				b.WriteString(ink.Render(string(ch)))
			}
		}
		return b.String()
	}
	return text
}

func (m Model) renderFinished() string {
	cardWidth := m.width - 4
	if cardWidth < 68 {
		cardWidth = 68
	}

	var b strings.Builder

	// 1. Permanent Brand Header
	b.WriteString(m.renderBrandHeader(cardWidth, "COMPLETED") + "\n")

	// 2. Final Verdict Card
	verdict := events.VerdictClean
	alerts, warnings, notices, infos := 0, 0, 0, 0
	partial := false
	var cov events.CoverageStats

	// Eased display counters for the count-up; they never feed the verdict
	// branch or any decision logic (truthfulness contract).
	dispAlerts, dispWarnings, dispNotices, dispInfos := 0, 0, 0, 0
	finalAlerts, finalWarnings, finalNotices, finalInfos := 0, 0, 0, 0
	if m.finishEvent != nil {
		verdict = m.finishEvent.Verdict
		finalAlerts = m.finishEvent.Alerts
		finalWarnings = m.finishEvent.Warnings
		finalNotices = m.finishEvent.Notices
		finalInfos = m.finishEvent.Infos
		partial = m.finishEvent.Partial
		cov = m.finishEvent.Coverage
		// Verdict count-up (DESIGN.md motion-draw): displayed counters ease
		// from zero to their final values over ~600ms via finishReveal
		// (advanced in the 60 FPS tick); final-state values render
		// immediately under --no-anim. The eased values drive ONLY the
		// displayed numbers — the verdict branch below always reads the
		// final counts so the banner never claims a state the scan did not
		// reach (DESIGN.md truthfulness contract).
		alerts, warnings, notices, infos = finalAlerts, finalWarnings, finalNotices, finalInfos
		if !m.noAnim {
			e := easeOutCubic(m.finishReveal)
			dispAlerts = int(float64(finalAlerts) * e)
			dispWarnings = int(float64(finalWarnings) * e)
			dispNotices = int(float64(finalNotices) * e)
			dispInfos = int(float64(finalInfos) * e)
		}
	}

	coverageSuffix := ""
	if partial {
		if cov.TotalEligible() > 0 {
			coverageSuffix = fmt.Sprintf(" [PARTIAL AUDIT: %.1f%% (%s / %s files)]",
				cov.CoveragePercentage(),
				m.formatNumber(cov.FilesScanned),
				m.formatNumber(cov.TotalEligible()),
			)
		} else {
			coverageSuffix = " (PARTIAL COVERAGE)"
		}
	} else if cov.TotalEligible() > 0 {
		coverageSuffix = fmt.Sprintf(" [COVERAGE: %.1f%% (%s / %s files)]",
			cov.CoveragePercentage(),
			m.formatNumber(cov.FilesScanned),
			m.formatNumber(cov.TotalEligible()),
		)
	}

	var verdictBanner string
	switch {
	case verdict == events.VerdictCompromised || alerts > 0:
		riskGauge := m.renderRiskGauge(cardWidth, alerts, warnings)
		verdictBanner = m.theme.VerdictCompromised.Width(cardWidth).Render(
			fmt.Sprintf("%s %s\nActive threats or high-confidence compromise indicators detected (%d MALICIOUS ALERT(S)).\n%s", m.theme.IconAlert(), m.verdictShimmer("VERDICT: SYSTEM COMPROMISED", string(theme.ColorAlert))+coverageSuffix, dispAlerts, riskGauge),
		)
	case verdict == events.VerdictSuspicious || warnings > 0 || notices > 0:
		riskGauge := m.renderRiskGauge(cardWidth, alerts, warnings)
		verdictBanner = m.theme.VerdictSuspicious.Width(cardWidth).Render(
			fmt.Sprintf("%s %s\nSecurity anomalies or unverified persistence hooks detected (%d Warnings, %d Notices).\n%s", m.theme.IconWarn(), m.verdictShimmer("VERDICT: SUSPICIOUS ANOMALIES IDENTIFIED", string(theme.ColorWarning))+coverageSuffix, dispWarnings, dispNotices, riskGauge),
		)
	case partial:
		verdictBanner = m.theme.VerdictSuspicious.Width(cardWidth).Render(
			fmt.Sprintf("%s LIMITED VISIBILITY%s\nNo threat indicators detected in the inspected scope. Review skipped targets and collection limits.", m.theme.IconWarn(), coverageSuffix),
		)
	default:
		riskGauge := m.renderRiskGauge(cardWidth, 0, 0)
		verdictBanner = m.theme.VerdictClean.Width(cardWidth).Render(
			fmt.Sprintf("%s %s\nNo known indicators of compromise, backdoors, webshells, or anomalous artifacts identified.\n%s", m.theme.IconClean(), m.verdictShimmer("VERDICT: NO THREAT INDICATORS DETECTED", report.PaletteSafeHex)+coverageSuffix, riskGauge),
		)
	}
	b.WriteString(verdictBanner + "\n")

	// 3. 3-Column Executive Summary Matrix Card
	summaryMatrix := m.renderExecutiveSummaryMatrix(cardWidth, dispAlerts, dispWarnings, dispNotices, dispInfos, m.filesScanned)
	b.WriteString(summaryMatrix + "\n")

	// 4. Detailed Telemetry & Coverage Card
	var stats strings.Builder
	titleTelemetry := "◈  F O R E N S I C   T E L E M E T R Y   &   A U D I T   M E T R I C S"
	if m.theme.ASCII {
		titleTelemetry = "[STATS] FORENSIC TELEMETRY & AUDIT METRICS"
	}
	stats.WriteString(m.theme.SectionHeader.Render(titleTelemetry) + "\n\n")

	// Row 1: Primary Metrics Badges with spacious breathing room
	covText := fmt.Sprintf(" %s %s Inspected ", m.theme.IconFile(), m.formatNumber(m.filesScanned))
	if cov.TotalEligible() > 0 {
		covText = fmt.Sprintf(" %s Coverage: %.1f%% (%s / %s) ",
			m.theme.IconFile(),
			cov.CoveragePercentage(),
			m.formatNumber(cov.FilesScanned),
			m.formatNumber(cov.TotalEligible()),
		)
	}
	metricsRow := fmt.Sprintf("  %s   %s   %s   %s   %s   %s",
		m.theme.PillNeutral.Render(covText),
		m.theme.PillNeutral.Render(fmt.Sprintf(" %s %s Elapsed ", m.theme.IconTime(), m.formatDuration(m.elapsed))),
		m.theme.PillAlert.Render(fmt.Sprintf(" %s %d Alerts ", m.theme.IconAlert(), alerts)),
		m.theme.PillWarn.Render(fmt.Sprintf(" %s %d Warnings ", m.theme.IconWarn(), warnings)),
		m.theme.PillNotice.Render(fmt.Sprintf(" %s %d Notices ", m.theme.IconNotice(), notices)),
		m.theme.PillInfo.Render(fmt.Sprintf(" %s %d Infos ", m.theme.IconInfo(), infos)),
	)
	stats.WriteString(metricsRow + "\n")

	// Row 2: Clean Skipped Breakdown (only show non-zero items)
	if cov.TotalSkipped() > 0 {
		var skippedParts []string
		if cov.SkippedPermission > 0 {
			skippedParts = append(skippedParts, fmt.Sprintf("%d Perm Denied", cov.SkippedPermission))
		}
		if cov.SkippedOversize > 0 {
			skippedParts = append(skippedParts, fmt.Sprintf("%d Oversize", cov.SkippedOversize))
		}
		if cov.SkippedNotRegular > 0 {
			skippedParts = append(skippedParts, fmt.Sprintf("%d Non-Regular", cov.SkippedNotRegular))
		}
		if cov.SkippedExcluded > 0 {
			skippedParts = append(skippedParts, fmt.Sprintf("%d Excluded", cov.SkippedExcluded))
		}
		if cov.SkippedVanished > 0 {
			skippedParts = append(skippedParts, fmt.Sprintf("%d Vanished", cov.SkippedVanished))
		}
		stats.WriteString(fmt.Sprintf("\n  %s %s: %s\n",
			m.theme.FindingTimestamp.Render(m.theme.IconSkip()),
			m.theme.FindingTimestamp.Render(fmt.Sprintf("Skipped (%d)", cov.TotalSkipped())),
			m.theme.FindingTimestamp.Render(strings.Join(skippedParts, "  •  ")),
		))
	}

	// YARA Engine Status
	if m.finishEvent != nil && m.finishEvent.YARAActive {
		yCov := m.finishEvent.YARACoverage
		rulesCount := 0
		filesCount := int64(0)
		fingerprint := ""
		if yCov != nil {
			rulesCount = yCov.RulesLoaded
			filesCount = yCov.FilesScanned
			fingerprint = yCov.RulesetFingerprint
		}
		engineLine := fmt.Sprintf("Detection Engine: YARA-X ACTIVE (%d Rules Loaded  •  %d Files Evaluated)", rulesCount, filesCount)
		if fingerprint != "" {
			engineLine += fmt.Sprintf("  •  Ruleset %s", fingerprint)
		}
		stats.WriteString(fmt.Sprintf("\n  %s %s\n",
			m.theme.FindingTimestamp.Render(m.theme.IconBolt()),
			m.theme.FindingTimestamp.Render(engineLine),
		))
	} else {
		stats.WriteString(fmt.Sprintf("\n  %s %s\n",
			m.theme.FindingTimestamp.Render(m.theme.IconBolt()),
			m.theme.FindingTimestamp.Render("Detection Engine: Pure-Go Native Heuristics Only (YARA-X Disabled / CGO-Free)"),
		))
	}

	// Row 3: Curated Top Triggered Rules with Proportional Horizontal Bars
	if m.finishEvent != nil && len(m.finishEvent.TopRules) > 0 {
		stats.WriteString(m.renderTopRulesBars(cardWidth, m.finishEvent.TopRules))
	}
	b.WriteString(m.theme.CardBox.Width(cardWidth).Render(stats.String()) + "\n")

	// 5. Findings Feed Table + Live Preview
	b.WriteString(m.renderFindingsFeed(cardWidth) + "\n")

	// 5b. Report-ready announcement: every scan auto-writes the executive
	// HTML report; surface it so users never have to find it themselves.
	if m.htmlReportPath != "" {
		b.WriteString(fmt.Sprintf("%s  %s   %s\n",
			m.theme.KeyHint.Render("Executive report:"),
			m.theme.FindingPath.Render(m.htmlReportPath),
			m.theme.KeyHint.Render("[o] open in browser"),
		))
	}

	// 6. Navigation Footer
	footerText := fmt.Sprintf("%s Nav   %s Dossier   %s Filter   %s Yank   %s Shortcuts   %s Report   %s Exit",
		m.theme.KeyHint.Render("[j/k]"),
		m.theme.KeyHint.Render("[Enter]"),
		m.theme.KeyHint.Render("[/]"),
		m.theme.KeyHint.Render("[y/h/c]"),
		m.theme.KeyHint.Render("[?]"),
		m.theme.KeyHint.Render("[o]"),
		m.theme.KeyHint.Render("[q]"),
	)
	if m.isFiltering {
		footerText = m.renderFilterEditor() + "  (Press [Enter] to apply, [Esc] to cancel)"
	} else if m.filterQuery != "" {
		footerText = fmt.Sprintf("Filter: %s (%s Clear)   %s Nav   %s Dossier   %s Yank Cmd",
			m.formatFilterSummary(),
			m.theme.KeyHint.Render("[Esc]"),
			m.theme.KeyHint.Render("[j/k]"),
			m.theme.KeyHint.Render("[Enter]"),
			m.theme.KeyHint.Render("[c]"),
		)
	}
	b.WriteString(m.theme.StatusBar.Width(cardWidth).Render(footerText))

	return m.theme.AppContainer.Render(b.String())
}

// formatFilterSummary formats active filter chips and search terms for status bar presentation.
// renderFilterEditor draws the live filter query with a block caret at the
// actual cursor position and the current match count, so the operator sees
// the editor state and the effect of every keystroke (DESIGN.md §6).
func (m Model) renderFilterEditor() string {
	runes := []rune(m.filterQuery)
	cursor := m.filterCursor
	if cursor > len(runes) {
		cursor = len(runes)
	}
	caret := m.theme.KeyCap.Render("█")
	shown := string(runes[:cursor]) + caret + string(runes[cursor:])
	matches := len(m.currentList())
	total := len(m.findings)
	return fmt.Sprintf("Search Filter: %s  [%d/%d match]", shown, matches, total)
}

func (m Model) formatFilterSummary() string {
	qf := ParseQueryFilter(m.filterQuery)
	var parts []string
	if qf.Severity != "" {
		parts = append(parts, m.theme.StatValueAlert.Render("[SEV:"+strings.ToUpper(qf.Severity)+"]"))
	}
	if qf.Module != "" {
		parts = append(parts, m.theme.StatValueWarn.Render("[MOD:"+strings.ToUpper(qf.Module)+"]"))
	}
	if qf.Path != "" {
		parts = append(parts, m.theme.StatValueNotice.Render("[PATH:"+qf.Path+"]"))
	}
	if qf.Rule != "" {
		parts = append(parts, m.theme.StatValueNotice.Render("[RULE:"+qf.Rule+"]"))
	}
	if qf.FreeText != "" {
		parts = append(parts, fmt.Sprintf("%q", qf.FreeText))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%q", m.filterQuery)
	}
	return strings.Join(parts, " ")
}

// renderProgressBar renders the telemetry gauge as a SEGMENTED module bar:
// one track segment per triage module. Finished segments stay filled; the
// running segment carries a sweeping comet so the gauge is visibly alive
// during the long filesystem walk instead of frozen at a deceptively tiny
// percentage. The numeric readout remains the honest module-completion
// fraction — motion signals activity, never a claimed file percentage.
func (m Model) renderProgressBar(width int) string {
	if width < 5 {
		return ""
	}
	totalMods := len(m.moduleOrder)
	completed := 0
	for _, mod := range m.activeModules {
		if mod.Finished {
			completed++
		}
	}
	progressRatio := 0.0
	if totalMods > 0 {
		progressRatio = float64(completed) / float64(totalMods)
	}
	if m.scanFinished {
		progressRatio = 1.0
	}

	trackWidth := width - 7
	if trackWidth < 5 {
		trackWidth = 5
	}

	if m.theme.ASCII {
		return fmt.Sprintf("[%s %3.0f%%]", m.renderSegmentedASCIIBar(trackWidth), progressRatio*100)
	}
	return fmt.Sprintf("[%s %3.0f%%]", m.renderSegmentedGradientBar(trackWidth), progressRatio*100)
}

// segmentFill computes a running module's animated fill fraction. The comet
// ping-pongs through the segment (0.15..0.85) on the shared frame tick;
// static under --no-anim.
func (m Model) segmentFill(segIndex int) float64 {
	if m.noAnim {
		return 0.5
	}
	period := 24 // frames (~0.4s at 60 FPS)
	phase := float64((m.animFrame+segIndex*7)%period) / float64(period)
	tri := phase
	if phase > 0.5 {
		tri = 1 - phase
	}
	return 0.15 + 0.7*tri
}

func (m Model) renderSegmentedGradientBar(trackWidth int) string {
	if m.scanFinished {
		return m.theme.RenderGradientBar(trackWidth, 1.0, m.theme.FindingTimestamp, theme.AuroraRamp...)
	}
	totalMods := len(m.moduleOrder)
	if totalMods == 0 {
		// Pre-registration: indeterminate sweep across the whole track.
		return m.theme.RenderGradientBar(trackWidth, m.segmentFill(0), m.theme.FindingTimestamp, theme.AuroraRamp...)
	}
	segW := trackWidth / totalMods
	if segW < 1 {
		segW = 1
	}
	var b strings.Builder
	for i, name := range m.moduleOrder {
		w := segW
		if i == totalMods-1 {
			w = trackWidth - segW*(totalMods-1)
		}
		mod := m.activeModules[name]
		var frac float64
		switch {
		case m.scanFinished || (mod != nil && mod.Finished):
			frac = 1.0
		case mod != nil && mod.Running:
			frac = m.segmentFill(i)
		}
		b.WriteString(m.theme.RenderGradientBar(w, frac, m.theme.FindingTimestamp, theme.AuroraRamp...))
	}
	return b.String()
}

func (m Model) renderSegmentedASCIIBar(trackWidth int) string {
	if m.scanFinished {
		return strings.Repeat("=", trackWidth)
	}
	totalMods := len(m.moduleOrder)
	if totalMods == 0 {
		return strings.Repeat("-", trackWidth)
	}
	segW := trackWidth / totalMods
	if segW < 1 {
		segW = 1
	}
	var b strings.Builder
	for i, name := range m.moduleOrder {
		w := segW
		if i == totalMods-1 {
			w = trackWidth - segW*(totalMods-1)
		}
		mod := m.activeModules[name]
		var frac float64
		switch {
		case m.scanFinished || (mod != nil && mod.Finished):
			frac = 1.0
		case mod != nil && mod.Running:
			frac = m.segmentFill(i)
		}
		filled := int(frac * float64(w))
		if filled > w {
			filled = w
		}
		for j := 0; j < w; j++ {
			switch {
			case j < filled-1:
				b.WriteByte('=')
			case j == filled-1 && filled < w:
				b.WriteByte('>')
			default:
				b.WriteByte('-')
			}
		}
	}
	return b.String()
}

func (m Model) formatDuration(d time.Duration) string {
	h := int(d.Hours())
	min := int(d.Minutes()) % 60
	sec := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, min, sec)
	}
	return fmt.Sprintf("%02d:%02d", min, sec)
}

func (m Model) formatNumber(n int64) string {
	in := fmt.Sprintf("%d", n)
	out := ""
	for i, c := range in {
		if i > 0 && (len(in)-i)%3 == 0 {
			out += ","
		}
		out += string(c)
	}
	return out
}

// formatRuleShortName trims noisy prefixes to provide clean rule identification.
func formatRuleShortName(ruleName string) string {
	shortName := ruleName
	shortName = strings.TrimPrefix(shortName, "Persistence_System_")
	shortName = strings.TrimPrefix(shortName, "Persistence_")
	shortName = strings.TrimPrefix(shortName, "Script_")
	shortName = strings.TrimPrefix(shortName, "Process_")
	shortName = strings.TrimPrefix(shortName, "Linux_")
	return shortName
}

// renderTopRulesBars renders curated top triggered detection rules with responsive layout
// and proportional horizontal mini-bars.
func (m Model) renderTopRulesBars(cardWidth int, topRules []report.RuleSummary) string {
	if len(topRules) == 0 {
		return ""
	}
	var sb strings.Builder
	title := "◆ Top Detections:"
	if m.theme.ASCII {
		title = "[TOP] Top Detections:"
	}
	sb.WriteString(fmt.Sprintf("\n  %s  ", m.theme.SubSectionHeader.Render(title)))

	if cardWidth < theme.TierCompact {
		// Compact tier: render as compact horizontal chips
		maxRules := 3
		displayed := 0
		for idx, tr := range topRules {
			if idx >= maxRules {
				break
			}
			shortName := formatRuleShortName(tr.RuleName)
			chip := m.theme.PillNeutral.Render(fmt.Sprintf("[%s: %d]", shortName, tr.Count))
			sb.WriteString(chip + " ")
			displayed++
		}
		if len(topRules) > displayed {
			remaining := len(topRules) - displayed
			sb.WriteString(m.theme.FindingTimestamp.Render(fmt.Sprintf("(+%d more)", remaining)))
		}
		sb.WriteString("\n")
		return sb.String()
	}

	// Standard (80-110) or Wide (>110) tier: proportional horizontal mini-bars
	sb.WriteString("\n")
	maxRules := 4
	if cardWidth > theme.TierStandard {
		maxRules = 6
	}
	if len(topRules) < maxRules {
		maxRules = len(topRules)
	}

	maxCount := 1
	for i := 0; i < maxRules; i++ {
		if topRules[i].Count > maxCount {
			maxCount = topRules[i].Count
		}
	}

	barMaxLen := 20
	if cardWidth > theme.TierStandard {
		barMaxLen = 30
	} else if cardWidth < 90 {
		barMaxLen = 14
	}

	fillChar := '█'
	emptyChar := '░'
	bullet := "•"
	if m.theme.ASCII {
		fillChar = '#'
		emptyChar = '-'
		bullet = "*"
	}

	for i := 0; i < maxRules; i++ {
		tr := topRules[i]
		shortName := formatRuleShortName(tr.RuleName)
		if len(shortName) > 22 {
			shortName = shortName[:19] + "..."
		}

		filledLen := int(float64(tr.Count) / float64(maxCount) * float64(barMaxLen))
		if filledLen < 1 && tr.Count > 0 {
			filledLen = 1
		}
		if filledLen > barMaxLen {
			filledLen = barMaxLen
		}
		emptyLen := barMaxLen - filledLen

		var barFilled string
		switch report.CanonicalSeverity(tr.Severity) {
		case report.SeverityAlert:
			barFilled = m.theme.StatValueAlert.Render(strings.Repeat(string(fillChar), filledLen))
		case report.SeverityWarning:
			barFilled = m.theme.StatValueWarn.Render(strings.Repeat(string(fillChar), filledLen))
		case report.SeverityNotice:
			barFilled = m.theme.StatValueNotice.Render(strings.Repeat(string(fillChar), filledLen))
		default:
			barFilled = m.theme.PillInfo.Render(strings.Repeat(string(fillChar), filledLen))
		}
		barEmpty := m.theme.FindingTimestamp.Render(strings.Repeat(string(emptyChar), emptyLen))

		sb.WriteString(fmt.Sprintf("  %s %-22s %s%s %s\n",
			m.theme.FindingTimestamp.Render(bullet),
			shortName,
			barFilled,
			barEmpty,
			m.theme.FindingTimestamp.Render(fmt.Sprintf("(%d)", tr.Count)),
		))
	}

	if len(topRules) > maxRules {
		remaining := len(topRules) - maxRules
		sb.WriteString(fmt.Sprintf("    %s\n", m.theme.FindingTimestamp.Render(fmt.Sprintf("(+%d additional detection rules)", remaining))))
	}

	return sb.String()
}

// formatHexDump formats byte slice into an authentic 16-byte aligned Hex/ASCII dump.
func formatHexDump(data []byte, maxBytes int) string {
	if len(data) == 0 {
		return "  (No raw payload or snippet captured for this finding)\n"
	}
	if maxBytes > 0 && len(data) > maxBytes {
		data = data[:maxBytes]
	}

	var b strings.Builder
	b.WriteString("  OFFSET   00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  │ ASCII DECODE\n")
	b.WriteString("  ──────── ───────────────────────  ───────────────────────  │ ────────────────\n")

	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]

		b.WriteString(fmt.Sprintf("  %08X ", i))
		for j := 0; j < 16; j++ {
			if j == 8 {
				b.WriteString(" ")
			}
			if j < len(chunk) {
				b.WriteString(fmt.Sprintf("%02X ", chunk[j]))
			} else {
				b.WriteString("   ")
			}
		}
		b.WriteString(" │ ")
		for _, ch := range chunk {
			if ch >= 32 && ch <= 126 {
				b.WriteByte(ch)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}
