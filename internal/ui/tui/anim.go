package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Easing helpers for the Dashboard 2.0 motion system (DESIGN.md motion spec).
// All helpers take a t already clamped to [0,1] by their callers unless noted.

// easeOutQuart decelerates hard at the end — the signature curve for the
// verdict gauge fill and staged reveals.
func easeOutQuart(t float64) float64 {
	return 1 - (1-t)*(1-t)*(1-t)*(1-t)
}

// easeOutCubic is a slightly gentler deceleration for counter easing.
func easeOutCubic(t float64) float64 {
	return 1 - (1-t)*(1-t)*(1-t)
}

// clamp01 clamps t into [0,1].
func clamp01(t float64) float64 {
	if t < 0 {
		return 0
	}
	if t > 1 {
		return 1
	}
	return t
}

// renderSweepLine draws a full-width gradient line with a bright segment
// traveling along it — the Dashboard 2.0 header motion signature. The line
// itself is a dim gradient; a hot window of width fraction hotW centered at
// phase (0..1 across the line) is overlaid in the accent color. Monochrome,
// ASCII, and non-animated callers get a static dim line.
func renderSweepLine(width int, phase float64, dimStyle, hotStyle lipgloss.Style, noAnim bool) string {
	if width <= 0 {
		return ""
	}
	if noAnim {
		return dimStyle.Render(strings.Repeat("─", width))
	}

	line := make([]rune, width)
	for i := range line {
		line[i] = '─'
	}

	// Hot window: hotW fraction of the line, centered at phase.
	hotW := float64(width) * 0.18
	center := phase * float64(width-1)
	start := int(center - hotW/2)
	end := start + int(hotW)
	for i := start; i < end; i++ {
		if i < 0 || i >= width {
			continue
		}
		line[i] = '━'
	}

	var b strings.Builder
	for i := 0; i < width; i++ {
		style := dimStyle
		if i >= start && i < start+int(hotW) && i < width {
			style = hotStyle
		}
		b.WriteString(style.Render(string(line[i])))
	}
	return b.String()
}
