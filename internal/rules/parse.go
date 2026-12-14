package rules

import (
	"bufio"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

// PasswdEntry is one /etc/passwd record.
type PasswdEntry struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

// ParsePasswd parses colon records and ignores comments.
func ParsePasswd(text string) ([]PasswdEntry, error) {
	var out []PasswdEntry
	for _, line := range lines(text) {
		p := strings.Split(line, ":")
		if len(p) < 7 {
			continue
		}
		uid, err := strconv.Atoi(p[2])
		if err != nil {
			continue
		}
		gid, err := strconv.Atoi(p[3])
		if err != nil {
			continue
		}
		out = append(out, PasswdEntry{Name: p[0], UID: uid, GID: gid, Home: p[5], Shell: p[6]})
	}
	return out, nil
}

// GroupEntry is one /etc/group record.
type GroupEntry struct {
	Name string
	GID  int
}

// ParseGroup parses /etc/group.
func ParseGroup(text string) ([]GroupEntry, error) {
	var out []GroupEntry
	for _, line := range lines(text) {
		p := strings.Split(line, ":")
		if len(p) < 3 {
			continue
		}
		gid, err := strconv.Atoi(p[2])
		if err != nil {
			continue
		}
		out = append(out, GroupEntry{Name: p[0], GID: gid})
	}
	return out, nil
}

// ShadowEntry keeps only the locked/empty state, never a hash value.
type ShadowEntry struct {
	Name  string
	State string // locked, empty, set, invalid
}

// ParseShadow classifies password fields without returning the hash.
func ParseShadow(text string) ([]ShadowEntry, error) {
	var out []ShadowEntry
	for _, line := range lines(text) {
		p := strings.Split(line, ":")
		if len(p) < 2 {
			continue
		}
		field := p[1]
		state := "set"
		switch {
		case field == "":
			state = "empty"
		case strings.HasPrefix(field, "!") || strings.HasPrefix(field, "*") || field == "x":
			state = "locked"
		}
		out = append(out, ShadowEntry{Name: p[0], State: state})
	}
	return out, nil
}

// SSHFile is a partial sshd_config view. Match blocks make file values incomplete.
type SSHFile struct {
	Values   map[string]string
	HasMatch bool
	Includes []string
}

// ParseSSHDConfig parses simple directives. It does not execute Include.
func ParseSSHDConfig(text string) SSHFile {
	out := SSHFile{Values: map[string]string{}}
	for _, line := range lines(text) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			out.HasMatch = true
			continue
		}
		if key == "include" && len(fields) > 1 {
			out.Includes = append(out.Includes, fields[1])
			continue
		}
		if len(fields) > 1 && !out.HasMatch {
			out.Values[key] = strings.Join(fields[1:], " ")
		}
	}
	return out
}

// ParseSSHDEffective parses `sshd -T` key/value lines.
func ParseSSHDEffective(text string) map[string]string {
	out := map[string]string{}
	for _, line := range lines(text) {
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		out[strings.ToLower(key)] = strings.TrimSpace(val)
	}
	return out
}

// Listener is a TCP listen endpoint from /proc/net/tcp.
type Listener struct {
	Address string
	Port    int
	IPv6    bool
}

// ParseProcNet parses /proc/net/tcp or tcp6. Only state 0A (LISTEN) is returned.
func ParseProcNet(text string, ipv6 bool) ([]Listener, error) {
	var out []Listener
	first := true
	for _, line := range lines(text) {
		if first {
			first = false
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if !strings.EqualFold(f[3], "0A") {
			continue
		}
		addr, port, err := decodeProcAddr(f[1], ipv6)
		if err != nil {
			continue
		}
		out = append(out, Listener{Address: addr, Port: port, IPv6: ipv6})
	}
	return out, nil
}

func decodeProcAddr(field string, ipv6 bool) (string, int, error) {
	ipHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return "", 0, strconv.ErrSyntax
	}
	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return "", 0, err
	}
	// /proc/net addresses are little-endian words.
	if ipv6 {
		if len(raw) != 16 {
			return "", 0, strconv.ErrSyntax
		}
		for i := 0; i < 16; i += 4 {
			raw[i], raw[i+3] = raw[i+3], raw[i]
			raw[i+1], raw[i+2] = raw[i+2], raw[i+1]
		}
	} else {
		if len(raw) != 4 {
			return "", 0, strconv.ErrSyntax
		}
		for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
			raw[i], raw[j] = raw[j], raw[i]
		}
	}
	ip := net.IP(raw)
	if ip == nil {
		return "", 0, strconv.ErrSyntax
	}
	return ip.String(), int(port), nil
}

// ParseEnvAllowlist returns only the named keys. Other values are discarded.
func ParseEnvAllowlist(text string, allow []string) map[string]string {
	want := map[string]struct{}{}
	for _, k := range allow {
		want[k] = struct{}{}
	}
	out := map[string]string{}
	for _, line := range lines(text) {
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if _, ok := want[key]; !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		out[key] = val
	}
	return out
}

// KeyValue scans simple `key value` or `key=value` config lines.
func KeyValue(text string) map[string]string {
	out := map[string]string{}
	for _, line := range lines(text) {
		line = strings.TrimSpace(strings.TrimSuffix(line, ";"))
		if strings.Contains(line, "=") {
			k, v, _ := strings.Cut(line, "=")
			out[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"'`)
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			out[strings.ToLower(f[0])] = strings.Join(f[1:], " ")
		}
	}
	return out
}

func lines(text string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
