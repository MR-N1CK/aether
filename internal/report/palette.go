package report

// Canonical severity and verdict palette — the single source of truth for
// every output surface (TUI theme, plain ANSI cards, HTML report). Before
// this registry existed the surfaces drifted: sky-cyan meant INFO in the
// TUI, SAFE in plain cards, and NOTICE in the HTML donut, and three
// different reds, ambers, and greens were in concurrent use. Surfaces must
// consume these tokens; introducing a raw severity hex anywhere else is a
// regression.
const (
	// Primary severity band colors.
	PaletteAlertHex   = "#F43F5E" // rose     — ALERT / MALICIOUS
	PaletteWarningHex = "#FBBF24" // amber    — WARNING / SUSPICIOUS
	PaletteNoticeHex  = "#38BDF8" // sky      — NOTICE (elevated informational)
	PaletteInfoHex    = "#94A3B8" // slate    — INFO / baseline observations
	PaletteSafeHex    = "#34D399" // mint     — SAFE / verified clean

	// Dimmed background variants for badges and fills where white-on-color
	// text needs extra contrast. Hue-locked to their primary counterparts.
	PaletteAlertDimHex   = "#E11D48"
	PaletteWarningDimHex = "#D97706"
	PaletteNoticeDimHex  = "#0284C7"
	PaletteSafeDimHex    = "#059669"
	PaletteInfoDimHex    = "#475569"

	// Aurora surface & typography tokens shared by the plain ANSI surface.
	// Hue contract: teal/cyan accents only — violet was retired with the
	// Deep Ocean Teal palette and must not return.
	PaletteAccentHex    = "#22D3EE" // bright cyan — accents, spinners, commands
	PaletteTextHiHex    = "#F0F6FC" // primary headline ink
	PaletteTextBaseHex  = "#E6EDF7" // body ink
	PaletteTextMidHex   = "#C9D6E8" // secondary ink (rule names, values)
	PaletteTextLowHex   = "#94A3B8" // tertiary ink (keys, dims)
	PaletteTextFaintHex = "#8B949E" // faint ink (banner sub-lines)
	PaletteSurfaceHex   = "#24334F" // raised evidence surface (highlight bg)
	PaletteDividerHex   = "#334155" // hairline divider ink
	PaletteHighlightHex = "#FDE047" // evidence highlight ink
	PaletteRemediateHex = "#4ADE80" // remediation / action ink
	PaletteRoseTintHex  = "#FDA4AF" // alert-tinted secondary ink
)

// SeverityHex maps a severity to its canonical palette color. Legacy
// severity names fold through CanonicalSeverity, so every surface agrees
// on the color of every label.
func SeverityHex(s Severity) string {
	switch CanonicalSeverity(s) {
	case SeverityAlert:
		return PaletteAlertHex
	case SeverityWarning:
		return PaletteWarningHex
	case SeverityNotice:
		return PaletteNoticeHex
	default:
		return PaletteInfoHex
	}
}

// SeverityDimHex maps a severity to its canonical dimmed background color.
func SeverityDimHex(s Severity) string {
	switch CanonicalSeverity(s) {
	case SeverityAlert:
		return PaletteAlertDimHex
	case SeverityWarning:
		return PaletteWarningDimHex
	case SeverityNotice:
		return PaletteNoticeDimHex
	default:
		return PaletteInfoDimHex
	}
}

// VerdictHex maps a verdict to its canonical palette color.
func VerdictHex(v Verdict) string {
	switch v {
	case VerdictMalicious:
		return PaletteAlertHex
	case VerdictSuspicious:
		return PaletteWarningHex
	case VerdictSafe:
		return PaletteSafeHex
	default:
		return PaletteInfoHex
	}
}
