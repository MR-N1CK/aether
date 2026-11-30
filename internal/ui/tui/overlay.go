package tui

import (
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"aether/internal/ui/theme"
)

// Floating overlay compositor: modals and toasts are spliced ON TOP of the
// rendered frame instead of replacing it, so scan context survives every
// interaction (a quit prompt or palette no longer wipes the dashboard).
// All splicing is ANSI-aware via charmbracelet/x/ansi.

// toastFadeWindow is the final stretch of a toast's lifetime over which it
// eases toward the void canvas instead of vanishing abruptly.
const toastFadeWindow = 600 * time.Millisecond

// overlayBottomRight composites card over base's bottom-right region, one row
// above the frame's last line (the status bar stays readable underneath).
func overlayBottomRight(base, card string) string {
	return compositeOverlay(base, card,
		func(baseH, cardH int) int {
			y := baseH - cardH - 1
			if y < 0 {
				y = 0
			}
			return y
		},
		func(baseW, cardW int) int {
			x := baseW - cardW - 2
			if x < 0 {
				x = 0
			}
			return x
		})
}

// overlayCenter composites card centered over base.
func overlayCenter(base, card string) string {
	return compositeOverlay(base, card,
		func(baseH, cardH int) int {
			return (baseH - cardH) / 2
		},
		func(baseW, cardW int) int {
			return (baseW - cardW) / 2
		})
}

// compositeOverlay splices card lines into baseLines at the placement
// coordinates, preserving the base content on both sides of the card via
// ANSI-aware truncation. Card lines wider than the placement column are
// clamped to the frame.
func compositeOverlay(base, card string, placeY, placeX func(baseH, cardH int) int) string {
	baseLines := strings.Split(base, "\n")
	cardLines := strings.Split(card, "\n")

	baseW := 0
	for _, ln := range baseLines {
		if w := ansi.StringWidth(ln); w > baseW {
			baseW = w
		}
	}
	cardW := 0
	for _, ln := range cardLines {
		if w := ansi.StringWidth(ln); w > cardW {
			cardW = w
		}
	}
	if cardW > baseW {
		cardW = baseW
	}

	y := placeY(len(baseLines), len(cardLines))
	if y < 0 {
		y = 0
	}
	x := placeX(baseW, cardW)
	if x < 0 {
		x = 0
	}

	for i, cardLn := range cardLines {
		ty := y + i
		if ty >= len(baseLines) {
			break
		}
		cw := ansi.StringWidth(cardLn)
		if x+cw > baseW {
			cardLn = ansi.Truncate(cardLn, baseW-x, "…")
			cw = ansi.StringWidth(cardLn)
		}
		bw := ansi.StringWidth(baseLines[ty])

		prefix := ""
		if x > 0 {
			if bw >= x {
				prefix = ansi.Truncate(baseLines[ty], x, "")
			} else {
				prefix = baseLines[ty] + strings.Repeat(" ", x-bw)
			}
		}
		suffix := ""
		if bw > x+cw {
			suffix = ansi.TruncateLeft(baseLines[ty], x+cw, "")
		}
		baseLines[ty] = prefix + cardLn + suffix
	}
	return strings.Join(baseLines, "\n")
}

// renderToast renders the floating toast card. In the final stretch of its
// lifetime the card eases toward the void canvas (state-driven fade on the
// existing frame tick; disabled entirely under --no-anim / NO_COLOR).
func (m Model) renderToast() string {
	style := m.theme.ToastBox
	remaining := time.Until(m.toastUntil)
	if !m.noAnim && !m.theme.NoColor && remaining > 0 && remaining < toastFadeWindow {
		fade := 1 - float64(remaining)/float64(toastFadeWindow)
		style = m.theme.ToastBox.
			Foreground(theme.BlendColor(theme.TextPrimHex, theme.ColorVoidHex, fade)).
			BorderForeground(theme.BlendColor(theme.BorderLitHex, theme.ColorVoidHex, fade)).
			Background(theme.BlendColor(theme.AccentHex, theme.ColorVoidHex, fade))
	}
	return style.Render("  ✓ " + m.toastMessage + "  ")
}
