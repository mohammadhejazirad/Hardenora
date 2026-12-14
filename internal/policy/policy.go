// Package policy loads typed profiles, roles, and exceptions.
// YAML cannot select a shell command.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const MaxBytes = 64 * 1024

var ruleIDPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[0-9]{3}$`)

// Profiles known to the product.
var Profiles = []string{"basic", "balanced", "strict", "custom"}

// Roles known to the product. mail, dns, and vpn-gateway keep services and
// do not add specialized remediation.
var Roles = []string{
	"general", "web", "laravel", "database", "container-host", "reverse-proxy",
	"mail", "dns", "vpn-gateway",
}

// Exception suppresses a fail without turning it into a pass.
type Exception struct {
	RuleID   string    `yaml:"rule_id" json:"rule_id"`
	Scope    string    `yaml:"scope" json:"scope"`
	Reason   string    `yaml:"reason" json:"reason"`
	Owner    string    `yaml:"owner" json:"owner"`
	Created  time.Time `yaml:"created" json:"created"`
	Expires  time.Time `yaml:"expires" json:"expires"`
	Evidence string    `yaml:"evidence" json:"evidence,omitempty"`
}

// Document is an operator policy file.
type Document struct {
	SchemaVersion int         `yaml:"schema_version" json:"schema_version"`
	Profile       string      `yaml:"profile" json:"profile"`
	Roles         []string    `yaml:"roles,omitempty" json:"roles,omitempty"`
	Connectivity  string      `yaml:"connectivity,omitempty" json:"connectivity,omitempty"`
	Remediate     []string    `yaml:"remediate,omitempty" json:"remediate,omitempty"`
	Categories    []string    `yaml:"categories,omitempty" json:"categories,omitempty"`
	ScanRoots     []string    `yaml:"scan_roots,omitempty" json:"scan_roots,omitempty"`
	Exceptions    []Exception `yaml:"exceptions,omitempty" json:"exceptions,omitempty"`
	Description   string      `yaml:"description,omitempty" json:"description,omitempty"`
}

// Selection is the evaluated policy after defaults are applied.
type Selection struct {
	Profile      string
	Roles        []string
	Categories   []string
	Remediate    map[string]bool
	Exceptions   []Exception
	ScanRoots    []string
	Connectivity string
	Hash         string
	Source       string
}

// Builtin returns the default selection for a profile name.
func Builtin(profile string, roles []string) (Selection, error) {
	if profile == "" {
		profile = "balanced"
	}
	if !known(profile, Profiles) {
		return Selection{}, fmt.Errorf("unknown profile %q", profile)
	}
	if len(roles) == 0 {
		roles = []string{"general"}
	}
	for _, r := range roles {
		if !known(r, Roles) {
			return Selection{}, fmt.Errorf("unknown role %q", r)
		}
	}
	sel := Selection{
		Profile:      profile,
		Roles:        append([]string(nil), roles...),
		Connectivity: "offline",
		Source:       "builtin",
	}
	sel.Hash = sel.hash()
	return sel, nil
}

// Parse reads a strict policy document.
func Parse(r io.Reader, knownRules map[string]struct{}) (Document, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return Document{}, err
	}
	if len(data) > MaxBytes {
		return Document{}, errors.New("policy file exceeds size limit")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return Document{}, errors.New("policy file is empty")
	}
	var node yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&node); err != nil {
		return Document{}, fmt.Errorf("parse policy: %w", err)
	}
	if err := rejectDuplicates(&node, 0); err != nil {
		return Document{}, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return Document{}, errors.New("policy file must contain one document")
	}
	kdec := yaml.NewDecoder(bytes.NewReader(data))
	kdec.KnownFields(true)
	var doc Document
	if err := kdec.Decode(&doc); err != nil {
		return Document{}, fmt.Errorf("policy schema: %w", err)
	}
	if err := doc.Validate(knownRules); err != nil {
		return Document{}, err
	}
	return doc, nil
}

// Validate checks types and references. knownRules may be nil to skip ID existence.
func (d Document) Validate(knownRules map[string]struct{}) error {
	if d.SchemaVersion != 1 {
		return fmt.Errorf("schema_version must be 1")
	}
	if d.Profile == "" {
		d.Profile = "balanced"
	}
	if !known(d.Profile, Profiles) {
		return fmt.Errorf("unknown profile %q", d.Profile)
	}
	for _, role := range d.Roles {
		if !known(role, Roles) {
			return fmt.Errorf("unknown role %q", role)
		}
	}
	switch d.Connectivity {
	case "", "offline", "restricted", "standard":
	default:
		return fmt.Errorf("unknown connectivity %q", d.Connectivity)
	}
	for _, id := range d.Remediate {
		if !ruleIDPattern.MatchString(id) {
			return fmt.Errorf("invalid rule id %q", id)
		}
		if knownRules != nil {
			if _, ok := knownRules[id]; !ok {
				return fmt.Errorf("unknown rule %s", id)
			}
		}
	}
	for _, root := range d.ScanRoots {
		if !strings.HasPrefix(root, "/") || strings.Contains(root, "..") || strings.ContainsRune(root, 0) {
			return fmt.Errorf("scan root %q is not an absolute path", root)
		}
	}
	now := time.Now().UTC()
	for _, ex := range d.Exceptions {
		if !ruleIDPattern.MatchString(ex.RuleID) {
			return fmt.Errorf("invalid exception rule id %q", ex.RuleID)
		}
		if knownRules != nil {
			if _, ok := knownRules[ex.RuleID]; !ok {
				return fmt.Errorf("unknown exception rule %s", ex.RuleID)
			}
		}
		if strings.TrimSpace(ex.Reason) == "" || strings.TrimSpace(ex.Owner) == "" {
			return fmt.Errorf("exception %s requires reason and owner", ex.RuleID)
		}
		if ex.Expires.IsZero() {
			return fmt.Errorf("exception %s requires expires", ex.RuleID)
		}
		if !ex.Expires.After(now) && false {
			// Expired exceptions remain visible and are ignored by selection.
		}
	}
	return nil
}

// Select converts a document into a selection. Expired exceptions are kept
// in the document but omitted here.
func (d Document) Select(now time.Time) Selection {
	profile := d.Profile
	if profile == "" {
		profile = "balanced"
	}
	roles := d.Roles
	if len(roles) == 0 {
		roles = []string{"general"}
	}
	conn := d.Connectivity
	if conn == "" {
		conn = "offline"
	}
	rem := map[string]bool{}
	for _, id := range d.Remediate {
		rem[id] = true
	}
	var live []Exception
	for _, ex := range d.Exceptions {
		if ex.Expires.After(now) {
			live = append(live, ex)
		}
	}
	sel := Selection{
		Profile:      profile,
		Roles:        roles,
		Categories:   append([]string(nil), d.Categories...),
		Remediate:    rem,
		Exceptions:   live,
		ScanRoots:    append([]string(nil), d.ScanRoots...),
		Connectivity: conn,
		Source:       "file",
	}
	sel.Hash = sel.hash()
	return sel
}

// AllowsAuto reports whether this selection may emit a low-risk action for ruleID.
// Strict and basic never auto-apply. Balanced may. Custom may only for an
// explicit remediate list, and only when the caller has already checked risk.
func (s Selection) AllowsAuto(ruleID string) bool {
	switch s.Profile {
	case "balanced":
		return true
	case "custom":
		return s.Remediate[ruleID]
	default:
		return false
	}
}

// ExceptionFor returns a live exception, if any.
func (s Selection) ExceptionFor(ruleID string) (Exception, bool) {
	for _, ex := range s.Exceptions {
		if ex.RuleID == ruleID {
			return ex, true
		}
	}
	return Exception{}, false
}

func (s Selection) hash() string {
	h := sha256.New()
	fmt.Fprintf(h, "profile %s\nconnectivity %s\n", s.Profile, s.Connectivity)
	roles := append([]string(nil), s.Roles...)
	cats := append([]string(nil), s.Categories...)
	roots := append([]string(nil), s.ScanRoots...)
	sort.Strings(roles)
	sort.Strings(cats)
	sort.Strings(roots)
	for _, role := range roles {
		fmt.Fprintf(h, "role %s\n", role)
	}
	for _, cat := range cats {
		fmt.Fprintf(h, "category %s\n", cat)
	}
	for _, root := range roots {
		fmt.Fprintf(h, "scan %s\n", root)
	}
	ids := make([]string, 0, len(s.Remediate))
	for id, on := range s.Remediate {
		if on {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(h, "remediate %s\n", id)
	}
	exs := append([]Exception(nil), s.Exceptions...)
	sort.Slice(exs, func(i, j int) bool {
		if exs[i].RuleID != exs[j].RuleID {
			return exs[i].RuleID < exs[j].RuleID
		}
		return exs[i].Reason < exs[j].Reason
	})
	for _, ex := range exs {
		fmt.Fprintf(h, "ex %s %s %s\n", ex.RuleID, ex.Expires.UTC().Format(time.RFC3339), ex.Reason)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func known(v string, list []string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func rejectDuplicates(node *yaml.Node, depth int) error {
	if node == nil || depth > 40 {
		return errors.New("policy document is too deep")
	}
	nodes := 0
	var walk func(*yaml.Node, int) error
	walk = func(n *yaml.Node, d int) error {
		if n == nil {
			return nil
		}
		nodes++
		if nodes > 10000 || d > 40 {
			return errors.New("policy document is too large")
		}
		if n.Kind == yaml.DocumentNode {
			for _, c := range n.Content {
				if err := walk(c, d+1); err != nil {
					return err
				}
			}
			return nil
		}
		if n.Kind == yaml.MappingNode {
			seen := map[string]struct{}{}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i].Value
				if _, ok := seen[k]; ok {
					return fmt.Errorf("duplicate key %q", k)
				}
				seen[k] = struct{}{}
				if err := walk(n.Content[i+1], d+1); err != nil {
					return err
				}
			}
			return nil
		}
		if n.Kind == yaml.SequenceNode {
			for _, c := range n.Content {
				if err := walk(c, d+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(node, depth)
}
