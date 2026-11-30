package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"aether/internal/events"
	"aether/internal/report"
	"aether/internal/ui/theme"
)

type tuiState int

const (
	stateSplash tuiState = iota
	stateDashboard
	stateDetail
	stateFinished
)

// sortMode selects the ordering of the findings feed.
type sortMode int

const (
	sortBySeverity sortMode = iota // worst first, score tiebreak
	sortByArrival                  // chronological detection order
)

// auroraSpinner is the Command Deck orbit spinner: a 10-frame braille spin
// running at 12 FPS. Non-animated terminals keep the stock Dot spinner.
var auroraSpinner = spinner.Spinner{
	Frames: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"},
	FPS:    time.Second / 12,
}

type frameTickMsg time.Time
type splashTickMsg int

// ModuleStatus tracks per-module execution state in the UI.
type ModuleStatus struct {
	Name        string
	Description string
	Running     bool
	Finished    bool
	Duration    time.Duration
	Findings    int
	Err         error
	Status      string
	StartedAt   time.Time // set on ModuleStarted; drives the live elapsed readout
}

// Model is the Bubble Tea model managing the interactive scanner interface.
type Model struct {
	ctx        context.Context
	cancelScan context.CancelFunc
	sub        *events.Subscription
	theme      *theme.Theme
	noAnim     bool
	state      tuiState

	// Terminal dimensions
	width  int
	height int

	// Splash animation state
	splashFrame int
	maxSplash   int

	// Live motion state: animFrame advances at 60 FPS while the scan runs
	// (disabled by --no-anim), driving module activity sweeps and the
	// new-alert tab pulse. lastAlertAt timestamps the latest ALERT-class
	// finding so attention motion can decay after ~1.5s.
	animFrame      int
	lastAlertAt    time.Time
	detailOpenedAt time.Time
	finishedAt     time.Time
	lastActivity   time.Time
	worstFinding   *report.Finding

	// Scan metrics
	startTime     time.Time
	elapsed       time.Duration
	mode          string
	threads       int
	hostname      string
	paths         []string
	filesScanned  int64
	filesPerSec   float64
	activeModules map[string]*ModuleStatus
	moduleOrder   []string

	// Findings
	findings      []report.Finding
	visible       []report.Finding // display list: filtered (fuzzy) + sorted
	selectedIndex int
	isFiltering   bool
	filterQuery   string
	// filterCursor is the caret position inside filterQuery (rune index).
	// The filter is a real single-line editor: arrows/Ctrl+A/E move, Ctrl+U
	// clears, Ctrl+W deletes the previous word (DESIGN.md §6).
	filterCursor int
	sortBy       sortMode

	// Completion metrics
	scanFinished bool
	finishEvent  *events.ScanFinished

	// Enhanced UX & Animation state
	smoothFilesScanned   float64
	velocitySamples      []float64
	discoveredFiles      int64          // walker-known files so far; basis for the ETA estimate
	finishReveal         float64        // 0..1 eased reveal driving the verdict count-up
	rowBirth             map[string]int // feedRowKey -> animFrame when the row first appeared (stagger reveal)
	activeTab            int
	dashboardTab         int
	modalScrollY         int
	showPalette          bool
	paletteQuery         string
	paletteSelectedIndex int
	paletteInput         textinput.Model
	expandedKey          string       // expanded feed row key ("rule|path"); "" = none
	heatBuckets          []heatBucket // per-second finding density for the heat strip
	tailMode             bool         // live tail: auto-follow the newest finding
	confirmQuit          bool
	toastMessage         string
	toastUntil           time.Time
	// bellRung ensures the terminal bell rings exactly once per scan, on the
	// first ALERT-class finding.
	bellRung bool
	// lastSelectMove timestamps selection changes to drive the 200ms rail
	// pulse in the findings feed (DESIGN.md motion-fast).
	lastSelectMove time.Time
	findingsDirty  bool
	htmlReportPath string

	// UI components
	spinner spinner.Model
}

// NewModel constructs a new interactive TUI model.
func NewModel(ctx context.Context, cancel context.CancelFunc, sub *events.Subscription, th *theme.Theme, noAnim bool, mode string, threads int, paths []string, reportPath ...string) Model {
	if th == nil {
		th = theme.NewTheme(theme.DetectNoColor())
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "linux-endpoint"
	}

	sp := spinner.New()
	sp.Spinner = auroraSpinner
	if noAnim {
		sp.Spinner = spinner.Dot
	}
	sp.Style = th.BadgeNotice

	initialState := stateSplash
	if noAnim {
		initialState = stateDashboard
	}

	var repPath string
	if len(reportPath) > 0 {
		repPath = reportPath[0]
	}

	return Model{
		ctx:             ctx,
		cancelScan:      cancel,
		sub:             sub,
		theme:           th,
		noAnim:          noAnim,
		state:           initialState,
		splashFrame:     0,
		maxSplash:       18, // 3-phase smooth gradient splash ~720ms
		startTime:       time.Now(),
		mode:            strings.ToUpper(mode),
		threads:         threads,
		hostname:        host,
		paths:           paths,
		htmlReportPath:  repPath,
		activeModules:   make(map[string]*ModuleStatus),
		findings:        make([]report.Finding, 0),
		visible:         make([]report.Finding, 0),
		velocitySamples: make([]float64, 0, 24),
		rowBirth:        make(map[string]int),
		activeTab:       0,
		dashboardTab:    0,
		sortBy:          sortBySeverity,
		spinner:         sp,
	}
}

// Init kicks off the initial ticks and listeners.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{
		m.spinner.Tick,
		m.listenEvents(),
		m.tick60FPS(),
	}

	if m.state == stateSplash {
		cmds = append(cmds, m.tickSplash(0))
	}

	return tea.Batch(cmds...)
}

func (m Model) listenEvents() tea.Cmd {
	return func() tea.Msg {
		e, ok := <-m.sub.Events()
		if !ok {
			return nil
		}
		return e
	}
}

func (m Model) tick60FPS() tea.Cmd {
	return tea.Tick(16*time.Millisecond, func(t time.Time) tea.Msg {
		return frameTickMsg(t)
	})
}

func (m Model) tickSplash(frame int) tea.Cmd {
	return tea.Tick(40*time.Millisecond, func(t time.Time) tea.Msg {
		return splashTickMsg(frame + 1)
	})
}

// Update handles incoming events, keyboard input, and render ticks.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case splashTickMsg:
		if m.state == stateSplash {
			m.splashFrame = int(msg)
			if m.splashFrame >= m.maxSplash {
				if m.scanFinished {
					m.state = stateFinished
				} else {
					m.state = stateDashboard
				}
			} else {
				cmds = append(cmds, m.tickSplash(m.splashFrame))
			}
		}

	case frameTickMsg:
		if !m.noAnim && m.state != stateSplash {
			m.animFrame++
		}
		if m.findingsDirty {
			m.recomputeVisible()
			m.findingsDirty = false
		}
		if !m.scanFinished {
			m.elapsed = time.Since(m.startTime)
		}
		// Smooth counter interpolation
		diff := float64(m.filesScanned) - m.smoothFilesScanned
		if diff > 0.05 || diff < -0.05 {
			m.smoothFilesScanned += diff * 0.25
		} else {
			m.smoothFilesScanned = float64(m.filesScanned)
		}
		// Verdict count-up: when the scan finishes, the finished screen's
		// severity counters ease from zero to their final values over ~600ms
		// (DESIGN.md motion-draw). easeOutCubic keeps the settle gentle.
		if m.scanFinished && m.finishReveal < 1 {
			m.finishReveal = clamp01(m.finishReveal + 1.0/36.0) // ~600ms at 60 FPS
		}

		var spCmd tea.Cmd
		m.spinner, spCmd = m.spinner.Update(msg)
		// Frame pacing:
		// - finished + settled -> 1s idle heartbeat
		// - mid-scan quiet stretch (no events for 2s) -> 8 FPS power saver;
		//   the activity timestamp wakes the loop on the next event
		// - otherwise -> 60 FPS flight deck
		switch {
		case m.scanFinished && time.Since(m.finishedAt) > 3*time.Second && (diff <= 0.05 && diff >= -0.05) && time.Now().After(m.toastUntil):
			cmds = append(cmds, spCmd, tea.Tick(1*time.Second, func(t time.Time) tea.Msg {
				return frameTickMsg(t)
			}))
		case !m.scanFinished && !m.lastActivity.IsZero() && time.Since(m.lastActivity) > 2*time.Second && (diff <= 0.05 && diff >= -0.05):
			cmds = append(cmds, spCmd, tea.Tick(125*time.Millisecond, func(t time.Time) tea.Msg {
				return frameTickMsg(t)
			}))
		default:
			cmds = append(cmds, spCmd, m.tick60FPS())
		}

	case events.Event:
		cmds = append(cmds, m.listenEvents())
		if cmd := m.handleScanEvent(msg); cmd != nil {
			cmds = append(cmds, cmd)
		}

	case tea.KeyMsg:
		cmd := m.handleKey(msg)
		if cmd != nil {
			cmds = append(cmds, cmd)
		}

	case tea.MouseMsg:
		cmd := m.handleMouse(msg)
		if cmd != nil {
			cmds = append(cmds, cmd)
		}
	}

	return m, tea.Batch(cmds...)
}

// handleScanEvent applies a scan lifecycle event to the model. It returns a
// tea.Cmd when the event must emit a terminal side effect (e.g. the one-shot
// alert bell), nil otherwise.
func (m *Model) handleScanEvent(e events.Event) tea.Cmd {
	switch ev := e.(type) {
	case events.ScanStarted:
		m.mode = strings.ToUpper(ev.Mode)
		m.threads = ev.Threads
		m.paths = ev.Paths

	case events.ModuleStarted:
		if _, exists := m.activeModules[ev.ModuleName]; !exists {
			m.moduleOrder = append(m.moduleOrder, ev.ModuleName)
		}
		m.activeModules[ev.ModuleName] = &ModuleStatus{
			Name:        ev.ModuleName,
			Description: ev.Description,
			Running:     true,
			StartedAt:   time.Now(),
		}

	case events.ModuleFinished:
		if mod, exists := m.activeModules[ev.ModuleName]; exists {
			mod.Running = false
			mod.Finished = true
			mod.Duration = ev.Duration
			mod.Findings = ev.FindingsCount
			mod.Err = ev.Err
			mod.Status = ev.Status
		}

	case events.FileScanned:
		m.filesScanned++
		m.lastActivity = time.Now()

	case events.FindingRaised:
		m.findings = append(m.findings, ev.Finding)
		m.findingsDirty = true
		m.lastActivity = time.Now()
		// Stagger reveal birth: record the frame this row first appeared so
		// renderFeedInner can fade it in over the next few frames (DESIGN.md
		// list stagger, 20ms/row capped at 8 rows). Rows born before anim
		// was ready (or under --no-anim) render at full opacity.
		if m.rowBirth == nil {
			m.rowBirth = make(map[string]int)
		}
		if _, seen := m.rowBirth[feedRowKey(ev.Finding)]; !seen {
			m.rowBirth[feedRowKey(ev.Finding)] = m.animFrame
		}
		if ev.Finding.Severity == report.SeverityAlert || ev.Finding.Severity == report.SeverityCritical {
			m.lastAlertAt = time.Now()
			// One bell per scan on the first ALERT: bubbletea v1 has no
			// tea.Bell, so the BEL control char is emitted via the printf
			// passthrough (it renders as nothing and rings the terminal).
			if !m.bellRung {
				m.bellRung = true
				m.showToast("THREAT DETECTED — check THREATS tab [2]")
				return tea.Printf("\a")
			}
		}
		// Worst-finding pin: keep the highest-severity detection visible in
		// the HUD at all times so the operator never loses the peak signal.
		if m.worstFinding == nil || severityRank(ev.Finding.Severity) > severityRank(m.worstFinding.Severity) {
			f := ev.Finding
			m.worstFinding = &f
		}
		if mod, exists := m.activeModules[ev.Finding.Module]; exists {
			mod.Findings++
		}
		m.recordHeatBucket(ev.Finding.Severity)
		if m.tailMode && m.state == stateDashboard {
			m.selectedIndex = len(m.findings) - 1
			m.lastSelectMove = time.Now()
			if m.findingsDirty {
				m.recomputeVisible()
				m.findingsDirty = false
			}
		}

	case events.Progress:
		m.filesScanned = ev.CurrentFiles
		m.lastActivity = time.Now()
		m.filesPerSec = ev.FilesPerSec
		if ev.DiscoveredFiles > m.discoveredFiles {
			m.discoveredFiles = ev.DiscoveredFiles
		}
		m.velocitySamples = append(m.velocitySamples, ev.FilesPerSec)
		if len(m.velocitySamples) > 24 {
			m.velocitySamples = m.velocitySamples[len(m.velocitySamples)-24:]
		}

	case events.ScanFinished:
		if ev.Findings != nil {
			m.findings = report.CloneFindings(ev.Findings)
			m.worstFinding = nil
			for i := range m.findings {
				if m.worstFinding == nil || severityRank(m.findings[i].Severity) > severityRank(m.worstFinding.Severity) {
					f := m.findings[i]
					m.worstFinding = &f
				}
			}
			// Stagger reveal for the batch arrival: row i's flash begins i
			// frames after row i-1 (capped), so the finished feed lights up
			// as a fast top-to-bottom wave instead of popping in at once.
			if m.rowBirth == nil {
				m.rowBirth = make(map[string]int)
			}
			offset := 0
			for i := range m.findings {
				m.rowBirth[feedRowKey(m.findings[i])] = m.animFrame + offset
				if offset < feedStaggerMaxRows {
					offset++
				}
			}
			m.findingsDirty = true
		}
		m.scanFinished = true
		m.finishedAt = time.Now()
		m.finishEvent = &ev
		m.filesScanned = ev.FilesScanned
		m.smoothFilesScanned = float64(ev.FilesScanned)
		m.elapsed = ev.TotalDuration
		if m.findingsDirty {
			m.recomputeVisible()
			m.findingsDirty = false
		}
		if m.state != stateDetail && m.state != stateSplash {
			m.state = stateFinished
		}
	case events.Error:
		if ev.IsFatal {
			if m.cancelScan != nil {
				m.cancelScan()
			}
			return tea.Quit
		}
	}
	return nil
}

func (m *Model) handleKey(msg tea.KeyMsg) tea.Cmd {
	// Command palette interactive search & execution
	if m.showPalette {
		switch msg.String() {
		case "esc", "?":
			m.showPalette = false
			m.paletteQuery = ""
			m.paletteSelectedIndex = 0
			return nil
		case "up", "wheelup":
			if m.paletteSelectedIndex > 0 {
				m.paletteSelectedIndex--
			}
			return nil
		case "down", "wheeldown":
			actions := m.getFilteredPaletteActions()
			if m.paletteSelectedIndex < len(actions)-1 {
				m.paletteSelectedIndex++
			}
			return nil
		case "enter":
			actions := m.getFilteredPaletteActions()
			if len(actions) > 0 && m.paletteSelectedIndex < len(actions) {
				act := actions[m.paletteSelectedIndex]
				m.showPalette = false
				m.paletteQuery = ""
				m.paletteSelectedIndex = 0
				return m.executePaletteAction(act.ActionID)
			}
			m.showPalette = false
			m.paletteQuery = ""
			m.paletteSelectedIndex = 0
			return nil
		default:
			// Real text input: blinking cursor, word-wise editing, paste —
			// everything the hand-rolled string surgery used to fake.
			var cmd tea.Cmd
			m.paletteInput, cmd = m.paletteInput.Update(msg)
			m.paletteQuery = m.paletteInput.Value()
			m.paletteSelectedIndex = 0
			return cmd
		}
	}

	// Quit confirmation modal: swallow every key except the verdict keys so a
	// stray j/k or / cannot interact with the dashboard underneath.
	if m.confirmQuit {
		switch msg.String() {
		case "y", "Y":
			if m.cancelScan != nil {
				m.cancelScan()
			}
			return tea.Quit
		case "n", "N", "esc":
			m.confirmQuit = false
			m.showToast("Scan continues — press [q] to abort")
		}
		return nil
	}

	// Any key during splash skips to dashboard or finished view
	if m.state == stateSplash {
		if m.scanFinished {
			m.state = stateFinished
		} else {
			m.state = stateDashboard
		}
		return nil
	}

	// Filter input mode
	if m.isFiltering {
		switch msg.String() {
		case "enter":
			m.isFiltering = false
			return nil
		case "esc":
			m.isFiltering = false
			m.filterQuery = ""
			m.filterCursor = 0
			m.recomputeVisible()
			return nil
		case "backspace":
			if len(m.filterQuery) > 0 {
				// Backspace deletes the rune left of the caret (rune-safe).
				runes := []rune(m.filterQuery)
				if m.filterCursor > 0 {
					runes = append(runes[:m.filterCursor-1], runes[m.filterCursor:]...)
					m.filterCursor--
				} else {
					runes = runes[:len(runes)-1]
				}
				m.filterQuery = string(runes)
				m.recomputeVisible()
			}
			return nil
		case "left", "ctrl+b":
			if m.filterCursor > 0 {
				m.filterCursor--
			}
			return nil
		case "right", "ctrl+f":
			if m.filterCursor < len([]rune(m.filterQuery)) {
				m.filterCursor++
			}
			return nil
		case "home", "ctrl+a":
			m.filterCursor = 0
			return nil
		case "end", "ctrl+e":
			m.filterCursor = len([]rune(m.filterQuery))
			return nil
		case "ctrl+u":
			// Clear everything left of the caret (readline kill-line).
			runes := []rune(m.filterQuery)
			m.filterQuery = string(runes[m.filterCursor:])
			m.filterCursor = 0
			m.recomputeVisible()
			return nil
		case "ctrl+w":
			// Delete the word left of the caret (readline kill-word).
			runes := []rune(m.filterQuery)
			i := m.filterCursor
			for i > 0 && runes[i-1] == ' ' {
				i--
			}
			for i > 0 && runes[i-1] != ' ' {
				i--
			}
			runes = append(runes[:i], runes[m.filterCursor:]...)
			m.filterCursor = i
			m.filterQuery = string(runes)
			m.recomputeVisible()
			return nil
		default:
			if msg.Type == tea.KeyRunes || msg.Type == tea.KeySpace {
				runes := []rune(m.filterQuery)
				insert := string(msg.Runes)
				if msg.Type == tea.KeySpace {
					insert = " "
				}
				// Insert at the caret, rune-safe.
				out := append([]rune{}, runes[:m.filterCursor]...)
				out = append(out, []rune(insert)...)
				out = append(out, runes[m.filterCursor:]...)
				m.filterQuery = string(out)
				m.filterCursor += len([]rune(insert))
				m.recomputeVisible()
				return nil
			}
		}
		return nil
	}

	// Detail modal mode
	if m.state == stateDetail {
		switch msg.String() {
		case "?":
			m.openPalette()
			return nil
		case "esc", "q":
			m.modalScrollY = 0
			if m.scanFinished {
				m.state = stateFinished
			} else {
				m.state = stateDashboard
			}
			return nil
		case "tab", "right", "]":
			m.activeTab = (m.activeTab + 1) % 5
			m.modalScrollY = 0
			return nil
		case "shift+tab", "left", "[":
			m.activeTab = (m.activeTab + 4) % 5
			m.modalScrollY = 0
			return nil
		case "1":
			m.activeTab = 0
			m.modalScrollY = 0
			return nil
		case "2":
			m.activeTab = 1
			m.modalScrollY = 0
			return nil
		case "3":
			m.activeTab = 2
			m.modalScrollY = 0
			return nil
		case "4":
			m.activeTab = 3
			m.modalScrollY = 0
			return nil
		case "5":
			m.activeTab = 4
			m.modalScrollY = 0
			return nil
		case "up", "k":
			if m.modalScrollY > 0 {
				m.modalScrollY--
			}
			return nil
		case "down", "j":
			m.modalScrollY++
			return nil
		case "pgup":
			m.modalScrollY -= 5
			if m.modalScrollY < 0 {
				m.modalScrollY = 0
			}
			return nil
		case "pgdown":
			m.modalScrollY += 5
			return nil
		case "g", "home":
			m.modalScrollY = 0
			return nil
		case "G", "end":
			m.modalScrollY = 9999
			return nil
		case "p":
			return m.copySelectedPath()
		case "y", "h", "hash", "#":
			return m.copySelectedHash()
		case "c", "r":
			return m.copySelectedCommand()
		case "enter":
			m.modalScrollY = 0
			if m.scanFinished {
				m.state = stateFinished
			} else {
				m.state = stateDashboard
			}
			return nil
		}
		return nil
	}

	// Normal navigation & dashboard controls
	switch msg.String() {
	case "ctrl+c":
		if m.cancelScan != nil {
			m.cancelScan()
		}
		return tea.Quit

	case "q":
		// Guarded quit: an in-flight scan is aborted by accident far more
		// easily than on purpose, so require confirmation while it runs.
		if !m.scanFinished {
			m.confirmQuit = true
			return nil
		}
		if m.cancelScan != nil {
			m.cancelScan()
		}
		return tea.Quit

	case "1":
		m.dashboardTab = 0
		m.recomputeVisible()
		m.showToast("Tab [1: All Findings]")

	case "2":
		m.dashboardTab = 1
		m.recomputeVisible()
		m.showToast("Tab [2: Malicious Threats]")

	case "3":
		m.dashboardTab = 2
		m.recomputeVisible()
		m.showToast("Tab [3: Suspicious Anomalies]")

	case "4":
		m.dashboardTab = 3
		m.recomputeVisible()
		m.showToast("Tab [4: Audit Notices]")

	case "5":
		m.dashboardTab = 4
		m.recomputeVisible()
		m.showToast("Tab [5: Execution Pipeline]")

	case "tab":
		m.dashboardTab = (m.dashboardTab + 1) % 5
		m.recomputeVisible()

	case "shift+tab":
		m.dashboardTab = (m.dashboardTab + 4) % 5
		m.recomputeVisible()

	case "s":
		if m.sortBy == sortBySeverity {
			m.sortBy = sortByArrival
			m.showToast("Feed sorted by arrival time")
		} else {
			m.sortBy = sortBySeverity
			m.showToast("Feed sorted by severity (worst first)")
		}
		m.recomputeVisible()
		return nil

	case "?":
		m.openPalette()
		return nil

	case "n":
		m.jumpToNextAlert()

	case "N":
		m.jumpToPrevAlert()

	case "o":
		m.openHTMLReport()

	case "up", "k":
		m.tailMode = false // manual navigation takes over from tail
		if m.selectedIndex > 0 {
			m.selectedIndex--
			m.lastSelectMove = time.Now()
		}

	case "down", "j":
		m.tailMode = false
		if m.selectedIndex < len(m.currentList())-1 {
			m.selectedIndex++
			m.lastSelectMove = time.Now()
		}

	// [w] toggles live tail: auto-follow the newest finding as it arrives.
	case "w":
		m.tailMode = !m.tailMode
		if m.tailMode {
			if list := m.currentList(); len(list) > 0 {
				m.selectedIndex = len(list) - 1
			}
			m.showToast("Live tail ON — following newest findings [w] to stop")
		} else {
			m.showToast("Live tail OFF")
		}

	// [x] toggles the selected row's inline reason preview: dense scans stop
	// hopping into the dossier to read a truncated evidence line.
	case "x":
		list := m.currentList()
		if len(list) > 0 && m.selectedIndex >= 0 && m.selectedIndex < len(list) {
			key := feedRowKey(list[m.selectedIndex])
			if m.expandedKey == key {
				m.expandedKey = ""
			} else {
				m.expandedKey = key
			}
		}

	case "g", "home":
		m.selectedIndex = 0
		m.lastSelectMove = time.Now()

	case "G", "end":
		list := m.currentList()
		if len(list) > 0 {
			m.selectedIndex = len(list) - 1
			m.lastSelectMove = time.Now()
		}

	case "pgup":
		m.selectedIndex -= 5
		if m.selectedIndex < 0 {
			m.selectedIndex = 0
		}
		m.lastSelectMove = time.Now()

	case "pgdown":
		m.selectedIndex += 5
		list := m.currentList()
		if m.selectedIndex >= len(list) {
			m.selectedIndex = len(list) - 1
		}
		if m.selectedIndex < 0 {
			m.selectedIndex = 0
		}
		m.lastSelectMove = time.Now()

	case "p":
		return m.copySelectedPath()

	case "y", "h":
		return m.copySelectedHash()

	case "c", "r":
		return m.copySelectedCommand()

	case "esc":
		if m.filterQuery != "" {
			m.filterQuery = ""
			m.recomputeVisible()
			m.showToast("Search filter cleared")
		}
		m.expandedKey = ""

	case "enter":
		list := m.currentList()
		if len(list) > 0 && m.selectedIndex >= 0 && m.selectedIndex < len(list) {
			m.state = stateDetail
			m.activeTab = 0
			m.modalScrollY = 0
			m.detailOpenedAt = time.Now()
		}

	case "/":
		m.isFiltering = true
	}

	return nil
}

// heatBucket is one second of finding activity, bucketed by severity.
type heatBucket struct {
	alerts, warnings, notices int
}

// scanPhaseLabel derives the current scan phase for the instrument panel:
// INITIALIZING -> SWEEPING -> CORRELATING -> VERDICT.
func (m Model) scanPhaseLabel() string {
	switch {
	case m.scanFinished:
		return "VERDICT"
	case len(m.moduleOrder) == 0:
		return "INITIALIZING"
	case m.allModulesFinished():
		return "CORRELATING"
	default:
		return "SWEEPING"
	}
}

// threatScore converges as evidence accumulates: anchored to the worst
// finding severity with a bounded count bonus (never exceeds 100; a clean
// scan trends toward 0).
func (m Model) threatScore() int {
	if m.worstFinding == nil {
		return 0
	}
	base := 0
	switch report.CanonicalSeverity(m.worstFinding.Severity) {
	case report.SeverityAlert:
		base = 90
	case report.SeverityWarning:
		base = 62
	case report.SeverityNotice:
		base = 38
	default:
		base = 12
	}
	bonus := 0
	alertsOrWarns := 0
	for i := range m.findings {
		if m.findings[i].Severity == report.SeverityAlert ||
			m.findings[i].Severity == report.SeverityCritical ||
			m.findings[i].Severity == report.SeverityWarning {
			alertsOrWarns++
		}
	}
	bonus = alertsOrWarns * 2
	if bonus > 8 {
		bonus = 8
	}
	score := base + bonus
	if score > 100 {
		score = 100
	}
	return score
}

// recordHeatBucket buckets a finding into the per-second heat strip.
func (m *Model) recordHeatBucket(sev report.Severity) {
	idx := int(time.Since(m.startTime).Seconds())
	const maxBuckets = 60
	if idx >= maxBuckets {
		idx = maxBuckets - 1
	}
	for len(m.heatBuckets) <= idx {
		m.heatBuckets = append(m.heatBuckets, heatBucket{})
	}
	switch report.CanonicalSeverity(sev) {
	case report.SeverityAlert:
		m.heatBuckets[idx].alerts++
	case report.SeverityWarning:
		m.heatBuckets[idx].warnings++
	default:
		m.heatBuckets[idx].notices++
	}
}

// feedRowKey identifies a feed row for inline expansion (rule + path is
// unique enough for reading purposes).
func feedRowKey(f report.Finding) string {
	return f.RuleName + "|" + f.Path
}

// openPalette arms the command palette: fresh query, focused real text
// input with a blinking cursor, selection reset to the top action.
func (m *Model) openPalette() {
	m.showPalette = true
	m.paletteQuery = ""
	m.paletteSelectedIndex = 0
	m.paletteInput = textinput.New()
	m.paletteInput.Placeholder = "type to filter actions..."
	m.paletteInput.Prompt = ""
	m.paletteInput.CharLimit = 48
	m.paletteInput.Width = 34
	m.paletteInput.Focus()
	m.paletteInput.SetValue("")
}

func (m *Model) showToast(msg string) {
	// Dedup/extend: an identical toast within its lifetime extends the
	// timer instead of stacking a duplicate card.
	if m.toastMessage == msg && time.Now().Before(m.toastUntil) {
		m.toastUntil = time.Now().Add(2500 * time.Millisecond)
		return
	}
	m.toastMessage = msg
	m.toastUntil = time.Now().Add(2500 * time.Millisecond)
}

func (m *Model) copyToClipboard(text, label string) tea.Cmd {
	if text == "" {
		m.showToast(fmt.Sprintf("No %s to copy", label))
		return nil
	}
	err := clipboard.WriteAll(text)
	if err == nil {
		m.showToast(fmt.Sprintf("Copied %s to clipboard!", label))
		return nil
	}
	// OSC 52 fallback: sets the clipboard of the local terminal emulator
	// through the session, which is what makes yank work over SSH without a
	// local clipboard helper. Bounded because terminals cap OSC 52 payloads.
	if len(text) <= osc52MaxBytes {
		m.showToast(fmt.Sprintf("Copied %s via OSC 52", label))
		return tea.Printf("%s", ansi.SetSystemClipboard(text))
	}
	m.showToast("Clipboard unavailable in headless session")
	return nil
}

// osc52MaxBytes bounds the OSC 52 escape payload; common terminal and tmux
// implementations reject clipboard writes larger than ~100 KB.
const osc52MaxBytes = 100 * 1024

func (m *Model) copySelectedPath() tea.Cmd {
	if sel := m.SelectedFinding(); sel != nil {
		return m.copyToClipboard(sel.Path, "Path")
	}
	return nil
}

func (m *Model) copySelectedHash() tea.Cmd {
	if sel := m.SelectedFinding(); sel != nil {
		hash := sel.Hashes["SHA256"]
		if hash == "" {
			hash = sel.Hashes["MD5"]
		}
		return m.copyToClipboard(hash, "SHA256")
	}
	return nil
}

func (m *Model) copySelectedCommand() tea.Cmd {
	if sel := m.SelectedFinding(); sel != nil {
		report.PopulateFindingDetails(sel)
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
		return m.copyToClipboard(cmd, "Remediation Command")
	}
	return nil
}

func (m *Model) currentList() []report.Finding {
	return m.visible
}

// findingKey builds a stable identity key for selection anchoring across
// recomputes (path, rule, and nanosecond timestamp make duplicates unlikely).
func findingKey(f report.Finding) string {
	return f.Path + "\x1f" + f.RuleName + "\x1f" + strconv.FormatInt(f.Timestamp.UnixNano(), 10)
}

// recomputeVisible rebuilds the display list from the raw findings:
// fuzzy filter (when a query is active), then ordering per the active sort
// mode. The cursor is anchored to the same finding across recomputes so new
// high-severity detections arriving mid-scan do not move it unexpectedly.
func (m *Model) recomputeVisible() {
	anchorKey := ""
	if m.selectedIndex >= 0 && m.selectedIndex < len(m.visible) {
		anchorKey = findingKey(m.visible[m.selectedIndex])
	}

	visible := make([]report.Finding, 0, len(m.findings))
	for _, f := range m.findings {
		// Category tab filtering (0: All, 1: Threats, 2: Anomalies, 3: Notices,
		// 4: Live Host = findings from runtime inspection modules — process,
		// network, persistence, kernel — as opposed to the filesystem sweep).
		switch m.dashboardTab {
		case 1:
			if f.Severity != report.SeverityAlert && f.Severity != report.SeverityCritical {
				continue
			}
		case 2:
			if f.Severity != report.SeverityWarning && f.Severity != report.SeverityHigh && f.Severity != report.SeverityMedium {
				continue
			}
		case 3:
			if f.Severity != report.SeverityNotice && f.Severity != report.SeverityLow && f.Severity != report.SeverityInfo {
				continue
			}
		case 4:
			if f.Module == "filesystem" || f.Module == "" {
				continue
			}
		}

		if m.filterQuery != "" {
			qf := ParseQueryFilter(m.filterQuery)
			if !qf.Matches(f.Path, f.Reason, f.Module, string(f.Severity), f.RuleName) {
				continue
			}
		}

		visible = append(visible, f)
	}

	m.sortFindings(visible)
	m.visible = visible

	reanchored := false
	if anchorKey != "" {
		for i := range m.visible {
			if findingKey(m.visible[i]) == anchorKey {
				m.selectedIndex = i
				reanchored = true
				break
			}
		}
	}
	if !reanchored {
		if m.selectedIndex >= len(m.visible) {
			m.selectedIndex = maxInt(0, len(m.visible)-1)
		}
		if m.selectedIndex < 0 {
			m.selectedIndex = 0
		}
	}
}

// sortFindings orders the display list in place per the active sort mode.
// Arrival mode keeps the underlying detection order.
func (m *Model) sortFindings(list []report.Finding) {
	if m.sortBy != sortBySeverity {
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := severityRank(list[i].Severity), severityRank(list[j].Severity)
		if ri != rj {
			return ri > rj
		}
		si, sj := findingScore(list[i]), findingScore(list[j])
		if si != sj {
			return si > sj
		}
		return list[i].Timestamp.Before(list[j].Timestamp)
	})
}

// severityRank orders the full report severity vocabulary; unknown values rank last.
func severityRank(s report.Severity) int {
	switch s {
	case report.SeverityCritical:
		return 8
	case report.SeverityAlert:
		return 7
	case report.SeverityHigh:
		return 6
	case report.SeverityWarning:
		return 5
	case report.SeverityMedium:
		return 4
	case report.SeverityNotice:
		return 3
	case report.SeverityLow:
		return 2
	case report.SeverityInfo:
		return 1
	default:
		return 0
	}
}

// findingScore extracts the additive detection score from finding metadata
// (0 when absent or of an unexpected type).
func findingScore(f report.Finding) int {
	switch v := f.Metadata["score"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// SelectedFinding returns the currently highlighted finding if any.
func (m *Model) SelectedFinding() *report.Finding {
	list := m.currentList()
	if len(list) == 0 || m.selectedIndex < 0 || m.selectedIndex >= len(list) {
		return nil
	}
	return &list[m.selectedIndex]
}

func (m *Model) jumpToNextAlert() {
	list := m.currentList()
	if len(list) == 0 {
		return
	}
	for i := m.selectedIndex + 1; i < len(list); i++ {
		if list[i].Severity == report.SeverityAlert || list[i].Severity == report.SeverityCritical {
			m.selectedIndex = i
			m.showToast(fmt.Sprintf("Jumped to alert #%d", i+1))
			return
		}
	}
	for i := 0; i <= m.selectedIndex; i++ {
		if list[i].Severity == report.SeverityAlert || list[i].Severity == report.SeverityCritical {
			m.selectedIndex = i
			m.showToast(fmt.Sprintf("Wrapped to alert #%d", i+1))
			return
		}
	}
	m.showToast("No alert findings in current view")
}

func (m *Model) jumpToPrevAlert() {
	list := m.currentList()
	if len(list) == 0 {
		return
	}
	for i := m.selectedIndex - 1; i >= 0; i-- {
		if list[i].Severity == report.SeverityAlert || list[i].Severity == report.SeverityCritical {
			m.selectedIndex = i
			m.showToast(fmt.Sprintf("Jumped to alert #%d", i+1))
			return
		}
	}
	for i := len(list) - 1; i >= m.selectedIndex; i-- {
		if list[i].Severity == report.SeverityAlert || list[i].Severity == report.SeverityCritical {
			m.selectedIndex = i
			m.showToast(fmt.Sprintf("Wrapped to alert #%d", i+1))
			return
		}
	}
	m.showToast("No alert findings in current view")
}

func (m *Model) openHTMLReport() {
	var candidates []string
	if m.htmlReportPath != "" {
		candidates = append(candidates, m.htmlReportPath)
	}
	candidates = append(candidates, "aether-report.html", "report.html", "/tmp/aether-report.html")
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			cmd := exec.Command("xdg-open", p)
			if err := cmd.Start(); err == nil {
				m.showToast(fmt.Sprintf("Opened %s in browser", p))
				return
			}
		}
	}
	m.showToast("No HTML report found to open")
}

// PaletteAction defines an executable action within the command palette.
type PaletteAction struct {
	Key         string
	Title       string
	Description string
	ActionID    string
}

func getPaletteActions() []PaletteAction {
	return []PaletteAction{
		{"Enter", "Inspect Finding", "Open forensic threat dossier for selected item", "inspect"},
		{"1-5", "Filter Tabs", "Quick switch between All, Threats, Anomalies, Notices, Pipeline", "switch_tab"},
		{"n", "Next Alert", "Jump directly to the next critical threat finding", "next_alert"},
		{"N", "Previous Alert", "Jump to the previous critical threat finding", "prev_alert"},
		{"/", "Filter Findings", "Filter findings feed with live fuzzy / grammar query", "filter"},
		{"s", "Toggle Sort", "Toggle sorting order between severity and arrival", "sort"},
		{"r / c", "Containment Runbook", "Copy remediation command to system clipboard", "copy_runbook"},
		{"p", "Copy Path", "Copy inspected target path to clipboard", "copy_path"},
		{"y / h", "Copy Hash", "Copy SHA256 / MD5 digest to clipboard", "copy_hash"},
		{"o", "Open HTML Report", "Launch forensic HTML report in system browser", "open_html"},
		{"Tab", "Next Dossier Tab", "Cycle through Assessment, Artifact, MITRE, Remediation tabs", "next_tab"},
		{"q", "Quit Scanner", "Safely exit Aether threat hunter", "quit"},
	}
}

func (m Model) getFilteredPaletteActions() []PaletteAction {
	all := getPaletteActions()
	if strings.TrimSpace(m.paletteQuery) == "" {
		return all
	}
	q := strings.ToLower(strings.TrimSpace(m.paletteQuery))
	var filtered []PaletteAction
	for _, a := range all {
		if strings.Contains(strings.ToLower(a.Title), q) ||
			strings.Contains(strings.ToLower(a.Description), q) ||
			strings.Contains(strings.ToLower(a.Key), q) {
			filtered = append(filtered, a)
		}
	}
	return filtered
}

func (m *Model) executePaletteAction(actionID string) tea.Cmd {
	switch actionID {
	case "inspect":
		return m.openDossier()
	case "next_alert":
		m.jumpToNextAlert()
	case "prev_alert":
		m.jumpToPrevAlert()
	case "filter":
		m.isFiltering = true
	case "sort":
		if m.sortBy == sortBySeverity {
			m.sortBy = sortByArrival
			m.showToast("Feed sorted by arrival time")
		} else {
			m.sortBy = sortBySeverity
			m.showToast("Feed sorted by severity (worst first)")
		}
		m.recomputeVisible()
	case "switch_tab":
		m.dashboardTab = (m.dashboardTab + 1) % 5
		m.recomputeVisible()
		m.showToast(fmt.Sprintf("Switched to Tab %d", m.dashboardTab+1))
	case "copy_runbook":
		return m.copySelectedCommand()
	case "copy_path":
		return m.copySelectedPath()
	case "copy_hash":
		return m.copySelectedHash()
	case "open_html":
		m.openHTMLReport()
	case "next_tab":
		if m.state == stateDetail {
			m.activeTab = (m.activeTab + 1) % 4
			m.modalScrollY = 0
		}
	case "quit":
		if m.scanFinished {
			return tea.Quit
		}
		m.confirmQuit = true
	}
	return nil
}

func (m *Model) handleMouse(msg tea.MouseMsg) tea.Cmd {
	if m.showPalette {
		actions := m.getFilteredPaletteActions()
		switch msg.Type {
		case tea.MouseWheelUp:
			if m.paletteSelectedIndex > 0 {
				m.paletteSelectedIndex--
			}
		case tea.MouseWheelDown:
			if m.paletteSelectedIndex < len(actions)-1 {
				m.paletteSelectedIndex++
			}
		}
		return nil
	}

	if m.state == stateDetail {
		switch msg.Type {
		case tea.MouseWheelUp:
			if m.modalScrollY > 0 {
				m.modalScrollY--
			}
		case tea.MouseWheelDown:
			m.modalScrollY++
		case tea.MouseRight:
			m.modalScrollY = 0
			if m.scanFinished {
				m.state = stateFinished
			} else {
				m.state = stateDashboard
			}
		}
		return nil
	}

	switch msg.Type {
	case tea.MouseWheelUp:
		if m.selectedIndex > 0 {
			m.selectedIndex--
		}
	case tea.MouseWheelDown:
		list := m.currentList()
		if m.selectedIndex < len(list)-1 {
			m.selectedIndex++
		}
	case tea.MouseLeft:
		return m.handleMouseClick(msg)
	}
	return nil
}

// handleMouseClick resolves left-clicks against the dashboard geometry:
// category tabs switch the feed tab, finding rows select (or open the dossier
// when already selected), and the forensic inspector dock opens the dossier.
func (m *Model) handleMouseClick(msg tea.MouseMsg) tea.Cmd {
	if m.state != stateDashboard || m.isFiltering {
		return nil
	}

	// 1. Category tab row.
	if msg.Y == telemetryTabY {
		if idx := m.tabHitX(msg.X); idx >= 0 {
			return m.setDashboardTab(idx)
		}
		return nil
	}

	g := m.dashFeedGeom()
	list := m.currentList()

	// 2. Finding rows: clicks between two row anchors snap to the row above
	// (blank separators belong to the row they separate). Expanded rows add
	// extra wrapped lines, so anchors come from the rendered geometry (rowY)
	// rather than a uniform stride.
	if g.visible > 0 && len(g.rowY) == g.visible && len(g.rowEndY) == g.visible && (g.feedMaxX < 0 || msg.X <= g.feedMaxX) {
		for i := g.visible - 1; i >= 0; i-- {
			// Clicks inside the row's span (row line + wrapped expansion +
			// blank separator) hit the row; anything below falls through to
			// the inspector dock.
			if msg.Y >= g.rowY[i] && msg.Y < g.rowEndY[i] {
				idx := g.start + i
				if idx < len(list) {
					if idx == m.selectedIndex {
						return m.openDossier()
					}
					m.selectedIndex = idx
					m.lastSelectMove = time.Now()
					return nil
				}
				break
			}
		}
	}

	// 3. Inspector dock (flight-deck layout): open the dossier for the
	// selected finding.
	if g.inspectorY >= 0 && msg.Y >= g.inspectorY {
		return m.openDossier()
	}
	return nil
}

// setDashboardTab switches the feed category tab, reusing the keybinding toast.
func (m *Model) setDashboardTab(idx int) tea.Cmd {
	if idx < 0 || idx > 4 {
		return nil
	}
	m.dashboardTab = idx
	m.recomputeVisible()
	m.showToast(fmt.Sprintf("Tab [%d: %s]", idx+1, dashboardTabNames[idx]))
	return nil
}

var dashboardTabNames = [5]string{"All Findings", "Malicious Threats", "Suspicious Anomalies", "Audit Notices", "Execution Pipeline"}

// openDossier opens the forensic dossier modal for the selected finding,
// mirroring the Enter keybinding.
func (m *Model) openDossier() tea.Cmd {
	list := m.currentList()
	if len(list) == 0 || m.selectedIndex < 0 || m.selectedIndex >= len(list) {
		return nil
	}
	m.state = stateDetail
	m.activeTab = 0
	m.modalScrollY = 0
	m.detailOpenedAt = time.Now()
	return nil
}
