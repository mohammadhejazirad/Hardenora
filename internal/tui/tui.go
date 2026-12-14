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
	label  string
	screen screen
}{
	{"Overview", screenOverview},
	{"Security Audit", screenAudit},
	{"Findings", screenFindings},
	{"Profiles & Roles", screenProfiles},
	{"Hardening Plan", screenPlan},
	{"Apply & Verify", screenApply},
	{"Recovery", screenRecovery},
	{"Reports & History", screenReports},
	{"SSH Security", screenSSH},
	{"Firewall Security", screenFirewall},
	{"Web Security", screenWeb},
	{"Database Security", screenDatabase},
	{"Container Security", screenContainer},
	{"Settings & Help", screenSettings},
}

// New builds a model. Inventory loads from Init.
func New(svc app.Service, opt Options) Model {
	return Model{
		svc:     svc,
		noColor: opt.NoColor,
		spin:    spinner.New(spinner.WithSpinner(spinner.Line)),
		view:    viewport.New(viewport.WithWidth(40), viewport.WithHeight(8)),
		width:   80,
		height:  24,
	}
}

func (m Model) Init() tea.Cmd {
	svc := m.svc
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snap, err := svc.Discover(ctx)
		return discoveredMsg{snap: snap, err: err}
	}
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
		m.view.SetContent(findingsText(msg.res, m.filter))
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
		m.view.SetContent(planText(msg.plan))
		m.status = "Plan ready"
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
			m.view.SetContent(findingsText(*m.audit, m.filter))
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
	case "/":
		m.searchOn = true
		m.screen = screenFindings
		return m, nil
	case "?":
		m.screen = screenSettings
	case "tab":
		m.cursor = (m.cursor + 1) % len(menu)
	}
	return m, nil
}

func (m Model) open(s screen) (tea.Model, tea.Cmd) {
	m.screen = s
	switch s {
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
			m.view.SetContent(findingsText(*m.audit, m.filter))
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
	foot := "Up/Down move  Enter select  / filter  ? help  q quit"
	if m.busy {
		foot = strings.TrimSpace(m.spin.View() + " " + m.status)
	}
	if m.noColor {
		return head + "\n" + main + "\n" + foot
	}
	return head + "\n" + main + "\n" + lipgloss.NewStyle().Faint(true).Render(foot)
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
	text := fmt.Sprintf("HARDENORA  v%s  | Linux Server Security\n%s | %s | Mode: Read-only", version.Version, osName, support)
	if m.noColor {
		return text
	}
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#E7E1D5")).Render(text)
}

func (m Model) menuView() string {
	var b strings.Builder
	b.WriteString("MAIN MENU\n")
	for i, item := range menu {
		prefix := "  "
		if i == m.cursor {
			prefix = "> "
		}
		fmt.Fprintf(&b, "%s%s\n", prefix, item.label)
	}
	return b.String()
}

func (m Model) body() string {
	switch m.screen {
	case screenOverview:
		return m.overview()
	case screenAudit:
		if m.busy {
			return "Security audit is running. This does not change the host."
		}
		return "Press Enter to run a read-only audit."
	case screenFindings, screenSSH, screenFirewall, screenWeb, screenDatabase, screenContainer:
		if m.audit == nil && m.screen == screenFindings {
			return "No audit yet. Run Security Audit first. Counts stay unknown until then."
		}
		return m.view.View()
	case screenProfiles:
		return "Profile: balanced (default)\nRoles: general\nBalanced can plan reversible kernel protections.\nStrict and basic do not apply changes.\nSSH, firewall, packages, and service restarts stay manual."
	case screenPlan:
		if m.plan == nil {
			return "Press Enter to build a plan. Planning does not change the host."
		}
		return m.view.View()
	case screenApply:
		return "Apply uses the same executor as the CLI.\nRun a reviewed plan with:\n  sudo hardenora apply --plan ./plan.json\nValidate without writing:\n  sudo hardenora apply --plan ./plan.json --dry-run\n--yes does not bypass SSH or firewall guards.\nThis screen does not invoke a root shell."
	case screenRecovery:
		return "Rollback is performed by the CLI so recovery does not depend on this session.\n  sudo hardenora rollback TRANSACTION --dry-run\n  sudo hardenora rollback TRANSACTION\nBackups under the state directory are kept."
	case screenReports:
		if m.audit == nil {
			return "No audit is stored in this session yet."
		}
		return fmt.Sprintf("Latest audit %s\nScore: %s\nCritical open: %d\nA score of 100 is not a certification.", m.audit.AuditID, m.audit.Score.Display, m.audit.Score.CriticalOpen)
	case screenSettings:
		color := "on"
		if m.noColor {
			color = "off"
		}
		return "Settings and help\nColor: " + color + "\nOffline audit is the default. Network checks are opt-in.\nKeys: arrows or j/k, Enter, Tab, /, Esc, ?, q.\nMinimum layout is 80x24. Narrow terminals stack the menu."
	default:
		return ""
	}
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
	return fmt.Sprintf("SECURITY OVERVIEW\nLast audit: %s\nCritical findings: %s\nSupport: %s\nApply: %s\nKernel: %s\nPackage manager: %s\nService manager: %s\n%s",
		last, critical, m.snap.Support, m.snap.ApplyPolicy, m.snap.Kernel, m.snap.PackageManager, m.snap.ServiceManager, m.snap.SupportReason)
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
		fmt.Fprintf(&b, "[%s] %s %s\n", f.Status, f.RuleID, f.Title)
	}
	if b.Len() == 0 {
		return "No " + category + " findings in the latest audit."
	}
	return b.String()
}

func findingsText(res audit.Result, filter string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Score: %s   Critical: %d\n", res.Score.Display, res.Score.CriticalOpen)
	filter = strings.ToLower(filter)
	for _, f := range res.Findings {
		line := f.Status + " " + f.RuleID + " " + f.Title + " " + f.Severity
		if filter != "" && !strings.Contains(strings.ToLower(line), filter) {
			continue
		}
		fmt.Fprintf(&b, "[%s] %s %s (%s)\n", f.Status, f.RuleID, f.Title, f.Severity)
	}
	return b.String()
}

func planText(p planner.Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Plan %s\nExpires: %s\nSupport: %s\n", p.PlanID, p.ExpiresAt.Format(time.RFC3339), p.Support)
	exec := 0
	for _, a := range p.Actions {
		kind := "manual"
		if a.ChangesHost && !a.Manual {
			kind = "apply"
			exec++
		}
		fmt.Fprintf(&b, "- %s %s %s\n", kind, a.RuleID, a.Summary)
	}
	fmt.Fprintf(&b, "Host-changing actions: %d\n", exec)
	for _, block := range p.Blockers {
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
