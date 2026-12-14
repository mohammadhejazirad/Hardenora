package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"hardenora/internal/app"
	"hardenora/internal/security"
)

func TestDashboardParsesCountersAndRendersEnglish(t *testing.T) {
	prev := parseCPU("cpu  100 0 0 100 0 0 0 0\ncpu0 100 0 0 100 0 0 0 0\n")
	next := parseCPU("cpu  150 0 0 150 0 0 0 0\ncpu0 150 0 0 150 0 0 0 0\n")
	pct, ok := cpuPercent(prev.idle, prev.total, next.idle, next.total)
	if !ok || pct < 49 || pct > 51 {
		t.Fatalf("cpu percent %v %v", pct, ok)
	}
	total, used, swapTotal, swapUsed := parseMeminfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 25 kB\n")
	if total != 1000*1024 || used != 600*1024 || swapTotal != 100*1024 || swapUsed != 75*1024 {
		t.Fatalf("mem %d %d %d %d", total, used, swapTotal, swapUsed)
	}
	m := New(app.Service{}, Options{NoColor: true})
	m.dashOK = true
	m.dash = dashSample{
		at:       time.Date(2026, 12, 14, 23, 22, 1, 0, time.FixedZone("IRST", 3*3600+1800)),
		hostname: "server",
		kernel:   "7.0.0",
		uptime:   26*time.Hour + 5*time.Minute,
		load1:    "0.10", load5: "0.20", load15: "0.30", tasks: "120",
		cpuReady: true, cpuPct: 12.5,
		cores:   []coreUse{{name: "cpu0", pct: 10}},
		memUsed: 600 * 1024 * 1024, memTotal: 1000 * 1024 * 1024,
		disks: []diskUse{{mount: "/", used: 40 << 30, total: 100 << 30}},
		nics:  []nicUse{{name: "eth0", rx: 2048, tx: 512, addrs: []string{"203.0.113.10"}}},
		note:  "Read-only counters. This page does not audit or change the server.",
	}
	view := m.render()
	for _, want := range []string{"LIVE DASHBOARD", "CPU", "MEM", "SWAP", "Load", "203.0.113.10", "server", "UTC"} {
		if !strings.Contains(view, want) {
			t.Fatalf("missing %s\n%s", want, view)
		}
	}
	if security.ContainsArabicScript(view) || strings.Contains(view, "\x1b[") {
		t.Fatal("dashboard leaked script or color in no-color mode")
	}
}

func TestDashboardTickStopsOffScreen(t *testing.T) {
	m := New(app.Service{}, Options{NoColor: true})
	sample, prev, net := collectDash(cpuSnap{}, nil, time.Time{})
	next, _ := m.Update(dashMsg{sample: sample, prev: prev, net: net, gen: m.dashGen})
	model := next.(Model)
	if !model.dashOK || model.dash.memTotal == 0 {
		t.Fatalf("live sample was not stored: %+v", model.dash)
	}
	stale := model.dashGen
	left, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "esc"}))
	leftModel := left.(Model)
	if leftModel.screen != screenOverview {
		t.Fatalf("screen %v", leftModel.screen)
	}
	again, cmd := leftModel.Update(dashTickMsg{gen: stale})
	if cmd != nil {
		t.Fatal("dashboard kept ticking after leaving the page")
	}
	if again.(Model).screen != screenOverview {
		t.Fatal("stale tick changed the screen")
	}
}

func TestDashboardSkipsSnapAndVirtualNics(t *testing.T) {
	if keepDisk("squashfs", "/snap/core24/1643", 80<<20) {
		t.Fatal("snap mount was kept")
	}
	if !keepDisk("ext4", "/", 100<<30) {
		t.Fatal("root filesystem was dropped")
	}
	if nicRank("wlp5s0") >= nicRank("br-abc") || nicRank("lo") >= nicRank("veth0") {
		t.Fatal("nic rank hid the host interface")
	}
}

func TestLiveDashboardSample(t *testing.T) {
	sample, _, _ := collectDash(cpuSnap{}, nil, time.Time{})
	if sample.hostname == "" || sample.memTotal == 0 || len(sample.disks) == 0 {
		t.Fatalf("incomplete live sample: %+v", sample)
	}
	if security.ContainsArabicScript(sample.hostname + sample.kernel + sample.note) {
		t.Fatal("arabic text in dashboard sample")
	}
}
