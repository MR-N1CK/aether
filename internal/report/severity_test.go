package report

import "testing"

// TestCanonicalSeverity pins the single severity mapping every output
// surface (TUI, plain ANSI, HTML, palette) must consume. If this mapping
// changes, all surfaces change together — that is the point.
func TestCanonicalSeverity(t *testing.T) {
	cases := []struct {
		in   Severity
		want Severity
	}{
		// Canonical levels pass through unchanged.
		{SeverityAlert, SeverityAlert},
		{SeverityWarning, SeverityWarning},
		{SeverityNotice, SeverityNotice},
		{SeverityInfo, SeverityInfo},
		// Legacy vocabulary folds onto the canonical bands.
		{SeverityCritical, SeverityAlert},
		{SeverityHigh, SeverityWarning},
		{SeverityMedium, SeverityNotice},
		{SeverityLow, SeverityInfo},
		// Unknown values degrade to INFO, never panic.
		{Severity("NONSENSE"), SeverityInfo},
		{Severity(""), SeverityInfo},
	}
	for _, tc := range cases {
		if got := CanonicalSeverity(tc.in); got != tc.want {
			t.Errorf("CanonicalSeverity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestCanonicalSeverity_PaletteAgreement proves the palette color functions
// and the canonical mapping cannot drift: every legacy label must resolve to
// the same hex as its canonical band.
func TestCanonicalSeverity_PaletteAgreement(t *testing.T) {
	legacy := []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}
	expected := map[Severity]Severity{
		SeverityCritical: SeverityAlert,
		SeverityHigh:     SeverityWarning,
		SeverityMedium:   SeverityNotice,
		SeverityLow:      SeverityInfo,
	}
	for _, s := range legacy {
		want := expected[s]
		if SeverityHex(s) != SeverityHex(want) {
			t.Errorf("SeverityHex(%q) disagrees with canonical band %q", s, want)
		}
		if SeverityDimHex(s) != SeverityDimHex(want) {
			t.Errorf("SeverityDimHex(%q) disagrees with canonical band %q", s, want)
		}
	}
}
