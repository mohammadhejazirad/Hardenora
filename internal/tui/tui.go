// Package tui is the Bubble Tea interface. It requests work from the
// application service and does not run root commands itself.
package tui

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"hardenora/internal/app"
	"hardenora/internal/engine/audit"
	"hardenora/internal/engine/planner"
	"hardenora/internal/inventory"
	"hardenora/internal/policy"
	"hardenora/internal/version"
)

// Options controls terminal rendering.
type Options struct {
	NoColor bool
	In      io.Reader
	Out     io.Writer
}

// Run starts the interactive interface.
func Run(ctx context.Context, svc app.Service, opt Options) error {
	m := New(svc, opt)
	var opts []tea.ProgramOption
	if opt.In != nil {
		opts = append(opts, tea.WithInput(opt.In))
	}
	if opt.Out != nil {
		opts = append(opts, tea.WithOutput(opt.Out))
	}
	p := tea.NewProgram(m, opts...)
	_, err := p.Run()
	if ctx.Err() != nil && err == nil {
		return ctx.Err()
	}
	return err
}

type screen int

const (
	screenOverview screen = iota
	screenDashboard
	screenAudit
	screenFindings
	screenProfiles
	screenPlan
	screenApply
	screenRecovery
	screenReports
	screenSSH
	screenFirewall
	screenWeb
	screenDatabase
	screenContainer
	screenSettings
)

// Model is the TUI state. Tests drive it without a terminal.
type Model struct {
	svc      app.Service
	noColor  bool
	width    int
	height   int
	cursor   int
	screen   screen
	snap     inventory.Snapshot
	ready    bool
	errText  string
	audit    *audit.Result
	plan     *planner.Plan
	busy     bool
	gen      int
	spin     spinner.Model
	searchOn bool
	filter   string
	view     viewport.Model
	status   string
	dash     dashSample
	dashOK   bool
	dashGen  int
	cpuPrev  cpuSnap
	netPrev  map[string]netCtr
}

type discoveredMsg struct {
	snap inventory.Snapshot
	err  error
}

type auditMsg struct {
	res audit.Result
	err error
	gen int
}

type planMsg struct {
	plan planner.Plan
	err  error
	gen  int
}

var menu = []struct {
	icon   string
	label  string
	screen screen
}{
	{"📈", "Live Dashboard", screenDashboard},
	{"🏠", "Overview", screenOverview},
	{"🔍", "Security Audit", screenAudit},
	{"📌", "Findings", screenFindings},
	{"🎭", "Profiles & Roles", screenProfiles},
	{"📝", "Hardening Plan", screenPlan},
	{"🛠️", "Apply & Verify", screenApply},
	{"♻️", "Recovery", screenRecovery},
	{"📊", "Reports & History", screenReports},
	{"🔑", "SSH Security", screenSSH},
	{"🛡️", "Firewall Security", screenFirewall},
	{"🌐", "Web Security", screenWeb},
	{"🗄️", "Database Security", screenDatabase},
	{"📦", "Container Security", screenContainer},
	{"⚙️", "Settings & Help", screenSettings},
}

// New builds a model. Inventory loads from Init.
func New(svc app.Service, opt Options) Model {
	spin := spinner.New(spinner.WithSpinner(spinner.Line))
	if !opt.NoColor {
		spin = spinner.New(
			spinner.WithSpinner(spinner.Line),
			spinner.WithStyle(lipgloss.NewStyle().Foreground(colorGold)),
		)
	}
	return Model{
		svc:     svc,
		noColor: opt.NoColor,
		spin:    spin,
		view:    viewport.New(viewport.WithWidth(40), viewport.WithHeight(8)),
		width:   100,
		height:  32,
		screen:  screenDashboard,
		dashGen: 1,
		netPrev: map[string]netCtr{},
	}
}

func (m Model) Init() tea.Cmd {
	svc := m.svc
	discover := func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snap, err := svc.Discover(ctx)
		return discoveredMsg{snap: snap, err: err}
	}
	if m.screen != screenDashboard {
		return discover
	}
	return tea.Batch(discover, readDash(m.dashGen, m.cpuPrev, m.netPrev, time.Time{}), scheduleDash(m.dashGen))
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		m.view.SetWidth(max(20, m.width-28))
		m.view.SetHeight(max(4, m.height-8))
		return m, nil
	case discoveredMsg:
		m.ready = true
		m.snap = msg.snap
		if msg.err != nil {
			m.errText = msg.err.Error()
		}
		return m, nil
	case auditMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.busy = false
		if msg.err != nil {
			m.errText = msg.err.Error()
			m.status = "Audit failed"
			return m, nil
		}
		m.audit = &msg.res
		m.screen = screenFindings
		m.status = "Audit finished"
		m.view.SetContent(findingsText(msg.res, m.filter, !m.noColor))
		return m, nil
	case planMsg:
		if msg.gen != m.gen {
			return m, nil
		}
		m.busy = false
		if msg.err != nil {
			m.errText = msg.err.Error()
			return m, nil
		}
		m.plan = &msg.plan
		m.screen = screenPlan
		m.view.SetContent(planText(msg.plan, !m.noColor))
		m.status = "Plan ready"
		return m, nil
	case dashTickMsg:
		if msg.gen != m.dashGen || m.screen != screenDashboard {
			return m, nil
		}
		return m, tea.Batch(readDash(m.dashGen, m.cpuPrev, m.netPrev, m.dash.at), scheduleDash(m.dashGen))
	case dashMsg:
		if msg.gen != m.dashGen || m.screen != screenDashboard {
			return m, nil
		}
		if m.dashOK && msg.sample.at.Before(m.dash.at) {
			return m, nil
		}
		m.dash = msg.sample
		m.dashOK = true
		m.cpuPrev = msg.prev
		m.netPrev = msg.net
		return m, nil
	case spinner.TickMsg:
		if !m.busy {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case tea.KeyPressMsg:
		return m.onKey(msg)
	}
	return m, nil
}

func (m Model) onKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if m.searchOn && key != "esc" && key != "enter" {
		if key == "backspace" && len(m.filter) > 0 {
			m.filter = m.filter[:len(m.filter)-1]
		} else if len(key) == 1 && key[0] >= 0x20 && key[0] < 0x7f {
			m.filter += key
		}
		if m.audit != nil {
			m.view.SetContent(findingsText(*m.audit, m.filter, !m.noColor))
		}
		return m, nil
	}
	switch key {
	case "q", "ctrl+c":
		if m.busy {
			m.busy = false
			m.gen++
			m.status = "Cancelled. A running audit may still finish in the background worker."
			return m, nil
		}
		return m, tea.Quit
	case "up", "k":
		if m.cursor > 0 {
			m.cursor--
		}
	case "down", "j":
		if m.cursor < len(menu)-1 {
			m.cursor++
		}
	case "enter":
		return m.open(menu[m.cursor].screen)
	case "esc":
		m.searchOn = false
		m.screen = screenOverview
		m.dashGen++
	case "/":
		m.searchOn = true
		m.screen = screenFindings
		m.dashGen++
		return m, nil
	case "?":
		m.screen = screenSettings
		m.dashGen++
		for i, item := range menu {
			if item.screen == screenSettings {
				m.cursor = i
				break
			}
		}
	case "tab":
		m.cursor = (m.cursor + 1) % len(menu)
	}
	return m, nil
}

func (m Model) open(s screen) (tea.Model, tea.Cmd) {
	m.dashGen++
	m.screen = s
	switch s {
	case screenDashboard:
		return m, tea.Batch(readDash(m.dashGen, m.cpuPrev, m.netPrev, m.dash.at), scheduleDash(m.dashGen))
	case screenAudit:
		if m.busy {
			return m, nil
		}
		m.busy = true
		m.status = "Audit running"
		return m, tea.Batch(func() tea.Msg { return m.spin.Tick() }, m.runAudit())
	case screenPlan:
		if m.busy {
			return m, nil
		}
		m.busy = true
		return m, m.runPlan()
	case screenFindings:
		if m.audit != nil {
			m.view.SetContent(findingsText(*m.audit, m.filter, !m.noColor))
		}
	case screenSSH:
		m.view.SetContent(m.categoryText("ssh"))
	case screenFirewall:
		m.view.SetContent(m.categoryText("firewall"))
	case screenWeb:
		m.view.SetContent(m.categoryText("web"))
	case screenDatabase:
		m.view.SetContent(m.categoryText("database"))
	case screenContainer:
		m.view.SetContent(m.categoryText("containers"))
	}
	return m, nil
}

func (m Model) runAudit() tea.Cmd {
	svc := m.svc
	gen := m.gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		sel, err := policy.Builtin("balanced", nil)
		if err != nil {
			return auditMsg{err: err, gen: gen}
		}
		res, err := svc.Audit(ctx, sel, nil)
		return auditMsg{res: res, err: err, gen: gen}
	}
}

func (m Model) runPlan() tea.Cmd {
	svc := m.svc
	gen := m.gen
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		sel, err := policy.Builtin("balanced", nil)
		if err != nil {
			return planMsg{err: err, gen: gen}
		}
		p, _, err := svc.Plan(ctx, sel, nil)
		return planMsg{plan: p, err: err, gen: gen}
	}
}

func (m Model) View() tea.View {
	return tea.NewView(m.render())
}

func (m Model) render() string {
	head := m.header()
	left := m.menuView()
	right := m.body()
	var main string
	if m.width < 80 {
		main = left + "\n" + right
	} else {
		main = lipgloss.JoinHorizontal(lipgloss.Top, left, right)
	}
	foot := m.footer()
	return head + "\n" + main + "\n" + foot
}

func (m Model) footer() string {
	if m.busy {
		text := strings.TrimSpace(m.spin.View() + " " + m.status)
		return m.paint(lipgloss.NewStyle().Foreground(colorGold), text)
	}
	if m.searchOn {
		text := "Filter: " + m.filter + "    Esc closes    type to match rule id, title, or status"
		if !m.noColor {
			text = "🔎  " + text
		}
		return m.paint(lipgloss.NewStyle().Foreground(colorGold), text)
	}
	text := "Up/Down move    Enter select    / filter    ? help    q quit"
	if m.screen == screenDashboard {
		text = "Live refresh 1s    Up/Down move    Enter select    q quit"
	}
	if !m.noColor {
		text = "⬆️⬇️  move     ⏎  select     /  filter     ?  help     q  quit"
		if m.screen == screenDashboard {
			text = "🔄  live 1s     ⬆️⬇️  move     ⏎  select     q  quit"
		}
	}
	return m.paint(lipgloss.NewStyle().Foreground(colorMuted), text)
}

func (m Model) header() string {
	support := "Support: unknown"
	osName := "Host: not loaded"
	if m.ready {
		support = "Support: " + m.snap.Support
		name := m.snap.OS.PrettyName
		if name == "" {
			name = m.snap.OS.ID
		}
		osName = fmt.Sprintf("%s | %s | %s", name, m.snap.Arch, m.snap.ApplyPolicy)
	}
	title := fmt.Sprintf("HARDENORA  v%s  | Linux Server Security", version.Version)
	meta := fmt.Sprintf("%s | %s | Mode: Read-only", osName, support)
	if m.noColor {
		return title + "\n" + meta
	}
	title = "🛡️  " + title
	meta = "🖥️  " + meta
	block := lipgloss.NewStyle().Bold(true).Foreground(colorGold).Render(title) + "\n" +
		lipgloss.NewStyle().Foreground(colorPaper).Render(meta)
	return lipgloss.NewStyle().
		Background(colorBar).
		Padding(0, 1).
		Width(max(20, m.width)).
		Render(block)
}

func (m Model) menuView() string {
	var b strings.Builder
	heading := "MAIN MENU"
	if !m.noColor {
		heading = "📂  MAIN MENU"
	}
	b.WriteString(m.paint(lipgloss.NewStyle().Bold(true).Foreground(colorGold), heading))
	b.WriteByte('\n')
	inner := max(16, m.menuWidth()-4)
	for i, item := range menu {
		label := item.label
		prefix := "  "
		if !m.noColor {
			label = item.icon + "  " + item.label
		}
		if i == m.cursor {
			prefix = "> "
			if !m.noColor {
				prefix = "▸ "
			}
		}
		line := prefix + label
		if m.noColor {
			fmt.Fprintf(&b, "%s\n", line)
			continue
		}
		row := lipgloss.NewStyle().Foreground(colorPaper).Width(inner)
		if i == m.cursor {
			row = row.Bold(true).Foreground(colorGold).Background(colorSelect)
		}
		fmt.Fprintf(&b, "%s\n", row.Render(line))
	}
	return m.frame(m.menuWidth(), m.panelHeight(), strings.TrimRight(b.String(), "\n"))
}

func (m Model) body() string {
	var title, text string
	switch m.screen {
	case screenDashboard:
		title, text = m.screenTitle("📈", "LIVE DASHBOARD"), m.dashboardText()
	case screenOverview:
		title, text = m.screenTitle("🏠", "SECURITY OVERVIEW"), m.overview()
	case screenAudit:
		title = m.screenTitle("🔍", "SECURITY AUDIT")
		if m.busy {
			text = "Security audit is running. This does not change the host."
		} else {
			text = "Press Enter to run a read-only audit."
		}
	case screenFindings:
		title = m.screenTitle("📌", "FINDINGS")
		if m.audit == nil {
			text = "No audit yet. Run Security Audit first. Counts stay unknown until then."
		} else {
			text = m.view.View()
		}
	case screenSSH:
		title, text = m.screenTitle("🔑", "SSH SECURITY"), m.storedBody("ssh")
	case screenFirewall:
		title, text = m.screenTitle("🛡️", "FIREWALL SECURITY"), m.storedBody("firewall")
	case screenWeb:
		title, text = m.screenTitle("🌐", "WEB SECURITY"), m.storedBody("web")
	case screenDatabase:
		title, text = m.screenTitle("🗄️", "DATABASE SECURITY"), m.storedBody("database")
	case screenContainer:
		title, text = m.screenTitle("📦", "CONTAINER SECURITY"), m.storedBody("containers")
	case screenProfiles:
		title = m.screenTitle("🎭", "PROFILES & ROLES")
		text = "Profile: balanced (default)\nRoles: general\nBalanced can plan reversible kernel protections.\nStrict and basic do not apply changes.\nSSH, firewall, packages, and service restarts stay manual."
	case screenPlan:
		title = m.screenTitle("📝", "HARDENING PLAN")
		if m.plan == nil {
			text = "Press Enter to build a plan. Planning does not change the host."
		} else {
			text = m.view.View()
		}
	case screenApply:
		title = m.screenTitle("🛠️", "APPLY & VERIFY")
		text = "Apply uses the same executor as the CLI.\nRun a reviewed plan with:\n  sudo hardenora apply --plan ./plan.json\nValidate without writing:\n  sudo hardenora apply --plan ./plan.json --dry-run\n--yes does not bypass SSH or firewall guards.\nThis screen does not invoke a root shell."
	case screenRecovery:
		title = m.screenTitle("♻️", "RECOVERY")
		text = "Rollback is performed by the CLI so recovery does not depend on this session.\n  sudo hardenora rollback TRANSACTION --dry-run\n  sudo hardenora rollback TRANSACTION\nBackups under the state directory are kept."
	case screenReports:
		title = m.screenTitle("📊", "REPORTS & HISTORY")
		if m.audit == nil {
			text = "No audit is stored in this session yet."
		} else {
			text = fmt.Sprintf("Latest audit %s\nScore: %s\nCritical open: %d\nA score of 100 is not a certification.", m.audit.AuditID, m.audit.Score.Display, m.audit.Score.CriticalOpen)
		}
	case screenSettings:
		title = m.screenTitle("⚙️", "SETTINGS & HELP")
		color := "on"
		if m.noColor {
			color = "off"
		}
		text = "Color: " + color + "\nIcons are decorative. Every action keeps its English name.\nOffline audit is the default. Network checks are opt-in.\nKeys: arrows or j/k, Enter, Tab, /, Esc, ?, q.\nMinimum layout is 80x24. Narrow terminals stack the menu.\n--no-color prints the same screens without icons or ANSI color."
	default:
		return ""
	}
	return m.panel(title, text)
}

func (m Model) screenTitle(icon, name string) string {
	if m.noColor {
		return name
	}
	return icon + "  " + name
}

func (m Model) panel(title, text string) string {
	body := m.paint(lipgloss.NewStyle().Bold(true).Foreground(colorGold), title) + "\n" + text
	box := m.frame(m.bodyWidth(), m.panelHeight(), body)
	if m.noColor || m.width < 80 {
		return box
	}
	return lipgloss.NewStyle().MarginLeft(1).Render(box)
}

func (m Model) overview() string {
	if !m.ready {
		return "Loading inventory..."
	}
	if m.errText != "" {
		return "Inventory error: " + m.errText
	}
	last := "Not run"
	critical := "Unknown"
	if m.audit != nil {
		last = m.audit.GeneratedAt.Format(time.RFC3339)
		critical = fmt.Sprintf("%d", m.audit.Score.CriticalOpen)
	}
	rows := []struct{ icon, label, value string }{
		{"🕒", "Last audit", last},
		{"🚨", "Critical findings", critical},
		{"📋", "Support", m.snap.Support},
		{"🔒", "Apply", m.snap.ApplyPolicy},
		{"🧠", "Kernel", m.snap.Kernel},
		{"📦", "Package manager", m.snap.PackageManager},
		{"⚙️", "Service manager", m.snap.ServiceManager},
	}
	var b strings.Builder
	for _, row := range rows {
		label := row.label
		if !m.noColor {
			label = row.icon + "  " + row.label
		}
		fmt.Fprintf(&b, "%s: %s\n", label, row.value)
	}
	if m.snap.SupportReason != "" {
		reason := m.snap.SupportReason
		if !m.noColor {
			reason = "ℹ️  " + reason
		}
		fmt.Fprintf(&b, "%s", reason)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m Model) storedBody(category string) string {
	if m.audit == nil {
		return "No audit yet. Run Security Audit to populate " + category + " findings."
	}
	return m.view.View()
}

func (m Model) categoryText(category string) string {
	if m.audit == nil {
		return "No audit yet. Run Security Audit to populate " + category + " findings."
	}
	var b strings.Builder
	for _, f := range m.audit.Findings {
		if f.Category != category {
			continue
		}
		fmt.Fprintf(&b, "%s %s %s %s\n", markStatus(f.Status, !m.noColor), f.RuleID, f.Title, markSeverity(f.Severity, !m.noColor))
	}
	if b.Len() == 0 {
		return "No " + category + " findings in the latest audit."
	}
	return b.String()
}

func findingsText(res audit.Result, filter string, color bool) string {
	var b strings.Builder
	score := fmt.Sprintf("Score: %s   Critical: %d", res.Score.Display, res.Score.CriticalOpen)
	if color {
		score = "📊  " + score
	}
	fmt.Fprintf(&b, "%s\n", score)
	filter = strings.ToLower(filter)
	for _, f := range res.Findings {
		line := f.Status + " " + f.RuleID + " " + f.Title + " " + f.Severity
		if filter != "" && !strings.Contains(strings.ToLower(line), filter) {
			continue
		}
		fmt.Fprintf(&b, "%s  %s  %s  %s\n", markStatus(f.Status, color), f.RuleID, f.Title, markSeverity(f.Severity, color))
	}
	return b.String()
}

func planText(p planner.Plan, color bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Plan %s\nExpires: %s\nSupport: %s\n", p.PlanID, p.ExpiresAt.Format(time.RFC3339), p.Support)
	exec := 0
	for _, a := range p.Actions {
		kind := "manual"
		icon := "📎"
		if a.ChangesHost && !a.Manual {
			kind = "apply"
			icon = "🛠️"
			exec++
		}
		if !color {
			fmt.Fprintf(&b, "- %s %s %s\n", kind, a.RuleID, a.Summary)
			continue
		}
		fmt.Fprintf(&b, "%s  %s  %s  %s\n", icon, kind, a.RuleID, a.Summary)
	}
	fmt.Fprintf(&b, "Host-changing actions: %d\n", exec)
	for _, block := range p.Blockers {
		if color {
			fmt.Fprintf(&b, "⛔  Blocker: %s\n", block)
			continue
		}
		fmt.Fprintf(&b, "Blocker: %s\n", block)
	}
	return b.String()
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
