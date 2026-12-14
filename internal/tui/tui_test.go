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
	for _, item := range menu {
		if strings.Contains(view, item.icon) {
			t.Fatalf("no-color view contains icon %s", item.icon)
		}
	}
}

func TestColorMenuShowsEveryIcon(t *testing.T) {
	m := New(app.Service{}, Options{})
	m.ready = true
	view := m.render()
	if security.ContainsArabicScript(view) {
		t.Fatal("arabic text in TUI")
	}
	if !strings.Contains(view, "\x1b[") {
		t.Fatal("color theme produced no ANSI")
	}
	for _, item := range menu {
		if !strings.Contains(view, item.icon) || !strings.Contains(view, item.label) {
			t.Fatalf("menu missing %s %s", item.icon, item.label)
		}
	}
	for _, screen := range menu {
		opened, _ := m.open(screen.screen)
		body := opened.(Model).render()
		if !strings.Contains(body, screen.icon) || !strings.Contains(strings.ToUpper(body), strings.ToUpper(screen.label)) {
			t.Fatalf("screen %s dropped its icon or title\n%s", screen.label, body)
		}
	}
}
