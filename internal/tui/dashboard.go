package tui

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"golang.org/x/sys/unix"
)

const dashEvery = time.Second

type dashTickMsg struct {
	gen int
}

type dashMsg struct {
	sample dashSample
	prev   cpuSnap
	net    map[string]netCtr
	gen    int
}

type cpuSnap struct {
	idle, total uint64
	cores       []coreSnap
}

type coreSnap struct {
	name        string
	idle, total uint64
}

type netCtr struct {
	rx, tx uint64
}

type coreUse struct {
	name string
	pct  float64
}

type diskUse struct {
	mount string
	used  uint64
	total uint64
}

type nicUse struct {
	name  string
	rx    float64
	tx    float64
	addrs []string
}

type dashSample struct {
	at        time.Time
	hostname  string
	kernel    string
	uptime    time.Duration
	load1     string
	load5     string
	load15    string
	tasks     string
	cpuReady  bool
	cpuPct    float64
	cores     []coreUse
	memUsed   uint64
	memTotal  uint64
	swapUsed  uint64
	swapTotal uint64
	disks     []diskUse
	nics      []nicUse
	note      string
}

func scheduleDash(gen int) tea.Cmd {
	return tea.Tick(dashEvery, func(time.Time) tea.Msg {
		return dashTickMsg{gen: gen}
	})
}

func readDash(gen int, prev cpuSnap, netPrev map[string]netCtr, last time.Time) tea.Cmd {
	prevCopy := prev
	netCopy := copyNet(netPrev)
	return func() tea.Msg {
		sample, nextCPU, nextNet := collectDash(prevCopy, netCopy, last)
		return dashMsg{sample: sample, prev: nextCPU, net: nextNet, gen: gen}
	}
}

func copyNet(in map[string]netCtr) map[string]netCtr {
	out := make(map[string]netCtr, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func collectDash(prev cpuSnap, netPrev map[string]netCtr, last time.Time) (dashSample, cpuSnap, map[string]netCtr) {
	now := time.Now()
	sample := dashSample{at: now, note: "Read-only counters. This page does not audit or change the server."}
	if name, err := os.Hostname(); err == nil {
		sample.hostname = name
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		sample.kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if sec, err := strconv.ParseFloat(fields[0], 64); err == nil && sec >= 0 {
				sample.uptime = time.Duration(sec * float64(time.Second))
			}
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) >= 4 {
			sample.load1, sample.load5, sample.load15 = fields[0], fields[1], fields[2]
			if _, tasks, ok := strings.Cut(fields[3], "/"); ok {
				sample.tasks = tasks
			}
		}
	}
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		next := parseCPU(string(b))
		if prev.total > 0 {
			sample.cpuPct, sample.cpuReady = cpuPercent(prev.idle, prev.total, next.idle, next.total)
			sample.cores = corePercents(prev, next)
		}
		prev = next
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		sample.memTotal, sample.memUsed, sample.swapTotal, sample.swapUsed = parseMeminfo(string(b))
	}
	sample.disks = readDisks()
	nextNet := readNetDev()
	sample.nics = netUses(netPrev, nextNet, now.Sub(last))
	attachAddrs(sample.nics)
	return sample, prev, nextNet
}

func parseCPU(text string) cpuSnap {
	var snap cpuSnap
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		var total uint64
		nums := make([]uint64, 0, len(fields)-1)
		ok := true
		for _, field := range fields[1:] {
			n, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				ok = false
				break
			}
			nums = append(nums, n)
			total += n
		}
		if !ok || len(nums) < 4 {
			continue
		}
		idle := nums[3]
		if len(nums) > 4 {
			idle += nums[4]
		}
		if fields[0] == "cpu" {
			snap.idle, snap.total = idle, total
			continue
		}
		snap.cores = append(snap.cores, coreSnap{name: fields[0], idle: idle, total: total})
	}
	return snap
}

func cpuPercent(prevIdle, prevTotal, idle, total uint64) (float64, bool) {
	if total <= prevTotal {
		return 0, false
	}
	dt := total - prevTotal
	di := uint64(0)
	if idle > prevIdle {
		di = idle - prevIdle
	}
	if di > dt {
		di = dt
	}
	return float64(dt-di) * 100 / float64(dt), true
}

func corePercents(prev, next cpuSnap) []coreUse {
	old := map[string]coreSnap{}
	for _, core := range prev.cores {
		old[core.name] = core
	}
	var out []coreUse
	for _, core := range next.cores {
		was, ok := old[core.name]
		if !ok {
			continue
		}
		pct, ready := cpuPercent(was.idle, was.total, core.idle, core.total)
		if !ready {
			continue
		}
		out = append(out, coreUse{name: core.name, pct: pct})
	}
	return out
}

func parseMeminfo(text string) (memTotal, memUsed, swapTotal, swapUsed uint64) {
	vals := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) > 1 && fields[1] == "kB" {
			n *= 1024
		}
		vals[key] = n
	}
	memTotal = vals["MemTotal"]
	avail := vals["MemAvailable"]
	if memTotal >= avail {
		memUsed = memTotal - avail
	}
	swapTotal = vals["SwapTotal"]
	free := vals["SwapFree"]
	if swapTotal >= free {
		swapUsed = swapTotal - free
	}
	return memTotal, memUsed, swapTotal, swapUsed
}

func readDisks() []diskUse {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	skip := map[string]bool{
		"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "tmpfs": true,
		"cgroup": true, "cgroup2": true, "securityfs": true, "pstore": true, "bpf": true,
		"tracefs": true, "debugfs": true, "configfs": true, "fusectl": true, "mqueue": true,
		"hugetlbfs": true, "autofs": true, "binfmt_misc": true, "nsfs": true, "ramfs": true,
		"rpc_pipefs": true, "nfsd": true, "efivarfs": true,
		"nfs": true, "nfs4": true, "cifs": true, "smbfs": true, "ceph": true, "glusterfs": true, "9p": true,
	}
	seen := map[string]bool{}
	var disks []diskUse
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || skip[fields[2]] {
			continue
		}
		mount := unescapeMount(fields[1])
		if mount == "" || seen[fields[0]] {
			continue
		}
		used, total, ok := diskUsage(mount)
		if !ok || total == 0 || !keepDisk(fields[2], mount, total) {
			continue
		}
		seen[fields[0]] = true
		disks = append(disks, diskUse{mount: mount, used: used, total: total})
		if len(disks) == 4 {
			break
		}
	}
	return disks
}

func diskUsage(path string) (used, total uint64, ok bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil || st.Bsize <= 0 {
		return 0, 0, false
	}
	bs := uint64(st.Bsize)
	total = st.Blocks * bs
	avail := st.Bavail * bs
	if total < avail {
		return 0, 0, false
	}
	return total - avail, total, true
}

func keepDisk(fstype, mount string, total uint64) bool {
	if fstype == "squashfs" {
		return false
	}
	for _, prefix := range []string{"/snap/", "/var/lib/docker/", "/var/lib/containerd/", "/run/", "/sys/", "/proc/", "/dev/"} {
		if mount == prefix[:len(prefix)-1] || strings.HasPrefix(mount, prefix) {
			return false
		}
	}
	if mount != "/" && total < 512*1024*1024 {
		return false
	}
	return true
}

func unescapeMount(s string) string {
	replacer := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return replacer.Replace(s)
}

func readNetDev() map[string]netCtr {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]netCtr{}
	}
	out := map[string]netCtr{}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		name, rest, _ := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		fields := strings.Fields(rest)
		if name == "" || len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out[name] = netCtr{rx: rx, tx: tx}
	}
	return out
}

func netUses(prev, next map[string]netCtr, dt time.Duration) []nicUse {
	var out []nicUse
	seconds := dt.Seconds()
	for name, cur := range next {
		item := nicUse{name: name}
		if was, ok := prev[name]; ok && seconds >= 0.2 {
			if cur.rx >= was.rx {
				item.rx = float64(cur.rx-was.rx) / seconds
			}
			if cur.tx >= was.tx {
				item.tx = float64(cur.tx-was.tx) / seconds
			}
		}
		out = append(out, item)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && nicLess(out[j], out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

func nicLess(a, b nicUse) bool {
	ar, br := nicRank(a.name), nicRank(b.name)
	if ar != br {
		return ar < br
	}
	return a.name < b.name
}

func nicRank(name string) int {
	switch {
	case strings.HasPrefix(name, "veth"), strings.HasPrefix(name, "br-"), strings.HasPrefix(name, "docker"), strings.HasPrefix(name, "virbr"):
		return 3
	case name == "lo":
		return 2
	default:
		return 0
	}
}

func attachAddrs(nics []nicUse) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	byName := map[string][]string{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip := addr.String()
			if host, _, err := net.SplitHostPort(ip); err == nil {
				ip = host
			}
			if slash := strings.IndexByte(ip, '/'); slash >= 0 {
				ip = ip[:slash]
			}
			parsed := net.ParseIP(ip)
			if parsed == nil || parsed.IsLinkLocalUnicast() {
				continue
			}
			byName[iface.Name] = append(byName[iface.Name], ip)
		}
	}
	for i := range nics {
		nics[i].addrs = byName[nics[i].name]
	}
}

func (m Model) dashboardText() string {
	if !m.dashOK {
		return "Collecting live counters..."
	}
	return m.formatDash(m.dash)
}

func (m Model) formatDash(s dashSample) string {
	var b strings.Builder
	local := s.at.Format("2006-01-02 15:04:05 MST")
	utc := s.at.UTC().Format("15:04:05 UTC")
	fmt.Fprintf(&b, "%s   %s\n", m.dashLabel("🕒", "Local "+local), m.dashLabel("", utc))
	host := s.hostname
	if host == "" {
		host = "unknown"
	}
	fmt.Fprintf(&b, "%s   up %s   kernel %s\n", m.dashLabel("🖥️", host), fmtUptime(s.uptime), emptyAs(s.kernel, "unknown"))
	fmt.Fprintf(&b, "%s  %s %s %s   tasks %s\n", m.dashLabel("📈", "Load"), emptyAs(s.load1, "-"), emptyAs(s.load5, "-"), emptyAs(s.load15, "-"), emptyAs(s.tasks, "-"))
	if s.cpuReady {
		fmt.Fprintf(&b, "%s\n", m.meter("CPU", s.cpuPct, ""))
		limit := 8
		if len(s.cores) < limit {
			limit = len(s.cores)
		}
		for _, core := range s.cores[:limit] {
			fmt.Fprintf(&b, "%s\n", m.meter(core.name, core.pct, ""))
		}
		if len(s.cores) > limit {
			fmt.Fprintf(&b, "%d more CPUs\n", len(s.cores)-limit)
		}
	} else {
		fmt.Fprintf(&b, "%s  measuring\n", m.dashLabel("🧠", "CPU"))
	}
	memDetail := fmtBytes(s.memUsed) + " / " + fmtBytes(s.memTotal)
	fmt.Fprintf(&b, "%s\n", m.meter("MEM", percentOf(s.memUsed, s.memTotal), memDetail))
	if s.swapTotal == 0 {
		fmt.Fprintf(&b, "%s  none\n", m.dashLabel("💾", "SWAP"))
	} else {
		fmt.Fprintf(&b, "%s\n", m.meter("SWAP", percentOf(s.swapUsed, s.swapTotal), fmtBytes(s.swapUsed)+" / "+fmtBytes(s.swapTotal)))
	}
	if len(s.disks) == 0 {
		fmt.Fprintf(&b, "%s  unavailable\n", m.dashLabel("💽", "Disk"))
	}
	for _, disk := range s.disks {
		fmt.Fprintf(&b, "%s\n", m.meter(diskLabel(disk.mount), percentOf(disk.used, disk.total), fmtBytes(disk.used)+" / "+fmtBytes(disk.total)))
	}
	if len(s.nics) == 0 {
		fmt.Fprintf(&b, "%s  none\n", m.dashLabel("🌐", "Net"))
	}
	for _, nic := range s.nics {
		addr := strings.Join(nic.addrs, ", ")
		if addr == "" {
			addr = "no address"
		}
		rate := "rate pending"
		if s.cpuReady {
			rate = "rx " + fmtRate(nic.rx) + "  tx " + fmtRate(nic.tx)
		}
		fmt.Fprintf(&b, "%s  %s  %s\n", m.dashLabel("🔌", nic.name), addr, rate)
	}
	fmt.Fprintf(&b, "%s", s.note)
	return b.String()
}

func (m Model) dashLabel(icon, text string) string {
	if m.noColor || icon == "" {
		return text
	}
	return icon + " " + text
}

func (m Model) meter(label string, pct float64, detail string) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	width := m.meterWidth()
	filled := int(pct / 100 * float64(width))
	if filled > width {
		filled = width
	}
	bar := strings.Repeat("#", filled) + strings.Repeat("-", width-filled)
	if !m.noColor {
		ink := colorOK
		if pct >= 90 {
			ink = colorHot
		} else if pct >= 70 {
			ink = colorGold
		}
		bar = lipgloss.NewStyle().Foreground(ink).Render(strings.Repeat("█", filled)) + strings.Repeat("░", width-filled)
	}
	if len(label) > 12 {
		label = label[:12]
	}
	line := fmt.Sprintf("%-12s %s %5.1f%%", label, bar, pct)
	if detail != "" {
		line += "  " + detail
	}
	return line
}

func (m Model) meterWidth() int {
	w := m.bodyWidth() - 44
	if w < 8 {
		return 8
	}
	if w > 20 {
		return 20
	}
	return w
}

func percentOf(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(used) * 100 / float64(total)
}

func fmtBytes(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	div := uint64(1024)
	exp := 0
	for n/div >= 1024 && exp < 3 {
		div *= 1024
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGT"[exp])
}

func fmtRate(n float64) string {
	if n < 0 {
		n = 0
	}
	return fmtBytes(uint64(n)) + "/s"
}

func fmtUptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	mins := d / time.Minute
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	return fmt.Sprintf("%dh %dm", hours, mins)
}

func diskLabel(mount string) string {
	if mount == "/" || len(mount) <= 12 {
		return mount
	}
	return mount[:10] + ".."
}

func emptyAs(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

var (
	colorOK  = lipgloss.Color("#98C379")
	colorHot = lipgloss.Color("#E06C75")
)
