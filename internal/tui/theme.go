package tui

import (
	"charm.land/lipgloss/v2"

	"hardenora/internal/finding"
)

// Colors stay in the interactive theme. --no-color keeps ASCII text so an
// SSH session does not depend on emoji fonts.
var (
	colorPaper  = lipgloss.Color("#F3EBDD")
	colorMuted  = lipgloss.Color("#B3A48C")
	colorGold   = lipgloss.Color("#E2B657")
	colorSelect = lipgloss.Color("#3A3126")
	colorLine   = lipgloss.Color("#8C7352")
	colorBar    = lipgloss.Color("#1A1612")
)

func (m Model) paint(style lipgloss.Style, text string) string {
	if m.noColor || text == "" {
		return text
	}
	return style.Render(text)
}

func (m Model) frame(width, height int, text string) string {
	if m.noColor || width < 12 {
		return text
	}
	box := lipgloss.NewStyle().
		Width(width).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorLine).
		Padding(0, 1)
	if height > 0 {
		box = box.Height(height)
	}
	return box.Render(text)
}

func (m Model) panelHeight() int {
	if m.noColor || m.width < 80 {
		return 0
	}
	h := m.height - 4
	if h < 18 {
		return 0
	}
	return h
}

func (m Model) menuWidth() int {
	if m.width < 80 {
		return m.width
	}
	if m.width < 100 {
		return 34
	}
	return 36
}

func (m Model) bodyWidth() int {
	if m.width < 80 {
		return m.width
	}
	return max(24, m.width-m.menuWidth()-1)
}

func markStatus(status string, color bool) string {
	if !color {
		return "[" + status + "]"
	}
	icon := "❓"
	switch status {
	case finding.StatusPass:
		icon = "✅"
	case finding.StatusFail:
		icon = "❌"
	case finding.StatusWarning:
		icon = "⚠️"
	case finding.StatusNotApplicable:
		icon = "➖"
	case finding.StatusManualReview:
		icon = "👀"
	case finding.StatusSkipped:
		icon = "⏭️"
	case finding.StatusError:
		icon = "⛔"
	case finding.StatusExcepted:
		icon = "🏷️"
	}
	return icon + " " + status
}

func markSeverity(severity string, color bool) string {
	if !color {
		return "(" + severity + ")"
	}
	icon := "⚪"
	switch severity {
	case finding.Critical:
		icon = "🔴"
	case finding.High:
		icon = "🟠"
	case finding.Medium:
		icon = "🟡"
	case finding.Low:
		icon = "🟢"
	case finding.Info:
		icon = "🔵"
	}
	return icon + " " + severity
}
