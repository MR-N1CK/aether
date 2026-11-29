# Aether Design System — Aurora Command Deck

Design direction: **a threat-hunting cockpit that reads like a precision
instrument — calm, quiet surfaces where only threats are loud** — rendered
with cinematic Aurora Noir depth: glass panes, lit rails, and gradient
energy reserved for signal, never decoration.

This document is the single source of truth for tokens, motion, and state
design across all three user-facing surfaces (TUI, plain ANSI, HTML report).
Code references: `internal/ui/theme/theme.go`, `internal/report/palette.go`,
`internal/report/html/assets/report.css`.

---

## 1. Color system

### Elevation ladder (TUI surfaces) — Aurora Obsidian
| Token | Hex | Role |
|---|---|---|
| `ColorVoid`     | `#050811` | Tier 0 — root void canvas (deep space) |
| `ColorSurface`  | `#0A0F1D` | Tier 1 — panels, standard cards, Flight Deck panes |
| `ColorRaised`   | `#10182B` | Tier 2 — headers, floating cards |
| `ColorOverlay`  | `#17223B` | Tier 3 — modals, active selections |
| `ColorBorder`   | `#1E293B` | Hairline borders |
| `ColorBorderLit`| `#38BDF8` | Focused border / luminous rail (signal only) |

Deep-tinted severity surfaces (verdict banners, pills, inspector command
chips) are named tokens on the Theme: `ColorSurfaceSafe #064E3B`,
`ColorSurfaceWarn #451A03`, `ColorSurfaceAlert #7F1D1D`,
`ColorSurfaceAlertDeep #450A0A`, `ColorSurfaceInfo #0C4A6E`,
`ColorSurfaceMuted #24334F`, `ColorDivider #334155`. Orphan hex literals in
style blocks are a regression — every color flows from a named token.

### Accent ramp (Aurora gradient — meters, rails, logo, comets)
3 stops, always cold→bright, never decorative:
`#0E7490` (deep steel teal) → `#22D3EE` (electric teal) → `#E0FEFF` (ice).
Implemented by `theme.RenderGradientBar` / `theme.RenderGradientText`.
One ramp per product: the brand header, splash, progress segments, module
meters, and the HTML aurora washes all consume it. The HTML report is
teal-only — violet washes, dots, and graph nodes were retired.

### Severity palette (canonical, shared by TUI + plain + HTML)
Defined once in `internal/report/palette.go`:
slate INFO · sky NOTICE · mint SAFE · amber WARNING · rose ALERT, plus the
Aurora surface/typography tokens (`PaletteAccentHex`, `PaletteText*Hex`,
`PaletteSurfaceHex`, `PaletteHighlightHex`, `PaletteRemediateHex`, …).
Never hardcode a severity or surface hex in surface code — the plain ANSI
surface consumes the registry exclusively.

---

## 2. Typography

Terminal: lipgloss defaults with a codified scale — `Title` (bold, brand
only), `Lg` (section headers), `Base` (body), `Sm`/mute (timestamps,
metadata). HTML: inline variable font (Inter subset) when size budget
allows; system stack fallback. Monospace everywhere in data columns.

---

## 3. Spacing & layout rhythm

- 4/8 rhythm: card padding `1×2` (vertical×horizontal), section gaps exactly
  one blank band (`\n\n`) in the TUI — no drifting extra lines between branches.
- Responsive tiers: `<84` compact · `84–120` standard · `120–160` Flight Deck
  · `>160` ultra-wide (theme.go `Tier*` constants).
- Every screen answers "am I safe?" within its first three lines.
- Flight Deck: both panes are fully carded Tier-1 surfaces; the pane holding
  the operator's attention carries the luminous border (selected finding →
  feed; otherwise the live module matrix).

---

## 4. Motion spec

| Token | Duration | Easing | Used for |
|---|---|---|---|
| `motion-fast` | 120ms | ease-out | hover, select, key feedback |
| `motion-base` | 200ms | ease-out-quart | panels, drawer, modal open |
| `motion-slow` | 300ms | ease-out-quart | verdict, state change |
| `motion-draw` | 600ms | ease-out-quart | chart draw-on, gauge fill, toast fade |

CSS easing reference: `cubic-bezier(0.22, 1, 0.36, 1)`.

TUI motion runs on the existing 60 FPS tick (model.go `tick60FPS`) with
graceful degradation: 8 FPS idle power-saver, static under `--no-anim`,
NO_COLOR, or non-TTY. All TUI animation is *state-driven* — selection rail
pulse, verdict gauge fill, progress-segment comet, module mini-meters, toast
ease-out — never ambient decoration. Fades blend toward `ColorVoid`, never
toward black (`theme.BlendColor`).

Additional state-driven effects (Deck 2.6):

| Effect | Spec | Mechanism |
|---|---|---|
| Stagger reveal wave | rows light up `i` frames apart, 10-frame (~170ms) decay wash, capped at 12 rows | `rowBirth` frame stamps; background overlay only — geometry and mouse hit-testing unchanged |
| Verdict count-up | finished-screen counters ease 0→final over ~600ms, `easeOutCubic` | `finishReveal` drives *displayed numbers only*; the verdict branch always reads final counts (truthfulness contract) |
| ETA estimate | `ETA ≈ mm:ss (N discovered)` in the telemetry HUD | computed from walker-discovered files ÷ rolling velocity; an estimate over discovered work, never a claimed total |
| Filter editor | block caret at the real cursor, live `[m/n match]` counter | full readline editing: arrows, `Ctrl+A/E/B/F`, `Ctrl+U` kill-line, `Ctrl+W` kill-word |

HTML motion: staggered card entrances, draw-on donut/killchain, animated
packet dots on the topology canvas, topology depth-of-field (primary actors
crisp, distant satellites recede), count-up numerals. Table re-renders
debounce 150ms on keystrokes.

Reduced motion: HTML freezes all animation under `prefers-reduced-motion`;
TUI offers `--no-anim`; both render final-state visuals.

---

## 5. Feedback states

| State | TUI | HTML |
|---|---|---|
| Loading | Module matrix: spinner + "Loading rules…", Aurora mini-meter sweeping per running module | Skeleton shimmer on cards before data mount |
| Empty | "✓ No indicators detected" + coverage chips (one pill per module: done clean ✔ / sweeping / pending / failed) | Coverage section + empty-state copy in feed |
| Progress | Segmented per-module gauge; the running segment carries a sweeping comet — motion signals activity, never a claimed file percentage | Progress + timeline reflect module completion |
| Error | Module row turns rose with `IconCross`; stderr excerpt in dossier | Module health row with expandable detail |
| Success | Verdict banner, gauge fills over 600ms ease-out-quart | Verdict hero with `verdict-in` entrance |

Truthfulness contract: the forensic dock never claims a verdict the scan has
not reached — before every module finishes it reads "AWAITING TELEMETRY",
and only a fully finished clean scan may say "SYSTEM BASELINE SECURE".

---

## 6. Interaction

- Overlays composite instead of replacing: the command palette, quit
  confirmation, and toasts float over the live frame (scan context survives
  every interaction). Toasts fade out over the final 600ms of their lifetime.
- Mouse: click tabs to switch, click row to select, click again for dossier,
  inspector dock opens the dossier (Flight-Deck layout; keyboard always
  equivalent; the launcher supports the wheel). Clicks map through rendered
  geometry that stays in lockstep with expanded rows.
- Keyboard: `1-5` tabs · `j/k` nav · `Enter` dossier · `/` filter ·
  `s` sort · `x` expand/collapse the selected row's evidence inline ·
  `p/y/c` yank (OSC 52 fallback) · `?` palette (real text input with a
  blinking cursor and a scroll window) · `q` quit.
- Filter editor (inside `/`): arrows or `Ctrl+B`/`Ctrl+F` move the caret,
  `Ctrl+A`/`Ctrl+E` or `Home`/`End` jump to the ends, `Ctrl+U` kills the
  line left of the caret, `Ctrl+W` kills the previous word, `Esc` clears
  the query. The footer shows the caret position and a live match count.
- HTML: `/` search, `e` export CSV, `t` theme toggle, scrollspy mini-nav,
  focus-trapped drawer, sticky table head under the glass navbar.
- Plain output: OSC 8 clickable `file://` paths when stdout is a TTY.
