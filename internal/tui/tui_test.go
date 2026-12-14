package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"hardenora/internal/app"
	"hardenora/internal/security"
)

func TestOverviewEnglishAndNavigation(t *testing.T) {
	m := New(app.Service{}, Options{NoColor: true})
	view := m.View().Content
	if !strings.Contains(view, "HARDENORA") || !strings.Contains(view, "Overview") {
		t.Fatalf("view: %s", view)
	}
	if security.ContainsArabicScript(view) {
		t.Fatal("arabic text in TUI")
	}
	if strings.Contains(view, "\x1b[") {
		t.Fatal("color escape in no-color mode")
	}
	next, _ := m.Update(tea.KeyPressMsg(tea.Key{Text: "j"}))
	model := next.(Model)
	if model.cursor != 1 {
		t.Fatalf("cursor %d", model.cursor)
	}
	model.width = 40
	narrow := model.render()
	if !strings.Contains(narrow, "MAIN MENU") {
		t.Fatal("narrow layout dropped the menu")
	}
}
