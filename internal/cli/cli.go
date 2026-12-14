// Package cli is the Cobra interface. It calls the application service and
// does not execute host changes itself.
package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"hardenora/internal/app"
	"hardenora/internal/engine/planner"
	"hardenora/internal/exitcode"
	"hardenora/internal/netcheck"
	"hardenora/internal/policy"
	"hardenora/internal/reporting"
	"hardenora/internal/rules"
	"hardenora/internal/tui"
	"hardenora/internal/version"
)

// Options are global CLI settings.
type Options struct {
	NoColor         bool
	Timeout         time.Duration
	Offline         bool
	Network         bool
	NetworkEndpoint string
	Format          string
	Verbose         bool
	Service         app.Service
}

// Run executes argv and returns a process status code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, opt Options) int {
	if opt.Timeout == 0 {
		opt.Timeout = 2 * time.Minute
	}
	if opt.Service.Run == nil {
		opt.Service = app.Default()
	}
	root := newRoot(&opt, stdin, stdout, stderr)
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.Execute(); err != nil {
		var ee *exitcode.Error
		if ok := asExit(err, &ee); ok {
			if ee.Error() != "" {
				fmt.Fprintln(stderr, ee.Error())
			}
			return ee.Code
		}
		fmt.Fprintln(stderr, err.Error())
		return exitcode.Usage
	}
	return exitcode.OK
}

func asExit(err error, target **exitcode.Error) bool {
	for err != nil {
		if ee, ok := err.(*exitcode.Error); ok {
			*target = ee
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func newRoot(opt *Options, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "hardenora",
		Short:         "Audit and harden a Linux server",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return exitcode.New(exitcode.Usage, "unknown command")
			}
			if !isTerminal(os.Stdin.Fd()) || !isTerminal(os.Stdout.Fd()) {
				return cmd.Help()
			}
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			return tui.Run(ctx, opt.Service, tui.Options{NoColor: opt.NoColor || os.Getenv("NO_COLOR") != "", In: stdin, Out: stdout})
		},
	}
	root.PersistentFlags().BoolVar(&opt.NoColor, "no-color", false, "Disable color output")
	root.PersistentFlags().DurationVar(&opt.Timeout, "timeout", opt.Timeout, "Overall operation timeout")
	root.PersistentFlags().BoolVar(&opt.Offline, "offline", true, "Do not probe the network")
	root.PersistentFlags().BoolVar(&opt.Network, "network-check", false, "Opt in to a TLS connectivity check")
	root.PersistentFlags().StringVar(&opt.NetworkEndpoint, "network-endpoint", "example.com:443", "TLS address used only with --network-check and --offline=false")
	root.PersistentFlags().StringVar(&opt.Format, "format", "text", "Output format: text or json")
	flags := root.PersistentFlags()
	_ = flags

	root.AddCommand(versionCmd(opt, stdout), updateCmd(opt, stdout, stderr), doctorCmd(opt, stdout, stderr), auditCmd(opt, stdout), rulesCmd(stdout), profilesCmd(stdout), planCmd(opt, stdout), applyCmd(opt, stdout), confirmCmd(opt, stdout), verifyCmd(opt, stdout), rollbackCmd(opt, stdout), historyCmd(opt, stdout), reportCmd(opt, stdout), configCmd(stdout), policyCmd(stdout))
	return root
}

func isTerminal(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	return err == nil
}

func versionCmd(opt *Options, stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		RunE: func(cmd *cobra.Command, args []string) error {
			info := version.Summary(runtime.Version())
			if opt.Format == "json" || flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, info)
			}
			fmt.Fprintf(stdout, "hardenora %s\ncommit: %s\nbuilt: %s\ngo: %s\nos/arch: %s/%s\nchannel: %s\n", info["version"], info["commit"], info["date"], info["go"], info["os"], info["arch"], info["channel"])
			return nil
		},
	}
}

func flagFormat(cmd *cobra.Command) string {
	v, _ := cmd.Flags().GetString("format")
	if v == "" {
		v, _ = cmd.InheritedFlags().GetString("format")
	}
	return v
}

func doctorCmd(opt *Options, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Show read-only host readiness",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			snap, err := opt.Service.Discover(ctx)
			if err != nil {
				return exitcode.Wrap(exitcode.Incomplete, "inventory failed", err)
			}
			doc := map[string]any{
				"schema_version":  "1",
				"version":         version.Version,
				"support":         snap.Support,
				"apply_policy":    snap.ApplyPolicy,
				"os":              snap.OS,
				"family":          snap.Family,
				"lifecycle":       snap.Lifecycle,
				"kernel":          snap.Kernel,
				"arch":            snap.Arch,
				"init":            snap.ServiceManager,
				"package_manager": snap.PackageManager,
				"privileged":      snap.Privileged,
				"container":       snap.Container,
				"warnings":        snap.Warnings,
				"capabilities":    snap.Capabilities,
				"offline":         !opt.Network,
				"state_dir":       opt.Service.StateDir,
			}
			if opt.Network && !opt.Offline {
				addr := opt.NetworkEndpoint
				if addr == "" {
					addr = "example.com:443"
				}
				host, _, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					host = addr
				}
				res, dialErr := netcheck.Dial(ctx, netcheck.Options{Address: addr, ServerName: host, Timeout: 10 * time.Second})
				doc["network_check"] = netcheck.Format(res, dialErr)
				if dialErr != nil {
					fmt.Fprintf(stderr, "warning: network check: %s\n", netcheck.Format(res, dialErr))
				}
			}
			if snap.OS.ID == "" {
				if flagFormat(cmd) == "json" {
					_ = reporting.WriteJSON(stdout, doc)
				}
				return exitcode.New(exitcode.Incomplete, "operating system identity is unavailable")
			}
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, doc)
			}
			fmt.Fprintf(stdout, "Support: %s\n", snap.Support)
			fmt.Fprintf(stdout, "OS: %s %s\n", snap.OS.PrettyName, snap.OS.VersionID)
			fmt.Fprintf(stdout, "Family: %s\n", snap.Family)
			fmt.Fprintf(stdout, "Lifecycle: %s\n", snap.Lifecycle)
			fmt.Fprintf(stdout, "Kernel: %s\n", snap.Kernel)
			fmt.Fprintf(stdout, "Arch: %s\n", snap.Arch)
			fmt.Fprintf(stdout, "Service manager: %s\n", snap.ServiceManager)
			fmt.Fprintf(stdout, "Package manager: %s\n", snap.PackageManager)
			fmt.Fprintf(stdout, "Apply policy: %s\n", snap.ApplyPolicy)
			fmt.Fprintf(stdout, "Privileged: %t\n", snap.Privileged)
			if snap.Container != "" {
				fmt.Fprintf(stdout, "Container: %s\n", snap.Container)
			}
			fmt.Fprintf(stdout, "Reason: %s\n", snap.SupportReason)
			for _, w := range snap.Warnings {
				fmt.Fprintf(stderr, "warning: %s\n", w)
			}
			return nil
		},
	}
}

func auditCmd(opt *Options, stdout io.Writer) *cobra.Command {
	var profile, policyFile string
	var roles, categories []string
	var failOn string
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Run a read-only security audit",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			sel, err := loadSelection(profile, roles, policyFile)
			if err != nil {
				return err
			}
			res, err := opt.Service.Audit(ctx, sel, categories)
			if err != nil {
				return err
			}
			if flagFormat(cmd) == "json" {
				if err := reporting.WriteJSON(stdout, res); err != nil {
					return err
				}
			} else if err := reporting.WriteText(stdout, res); err != nil {
				return err
			}
			if failOn != "" && exceeded(res.Score.CriticalOpen, res.Score.HighOpen, failOn) {
				return exitcode.New(exitcode.Threshold, "findings threshold exceeded")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&profile, "profile", "balanced", "Security profile")
	cmd.Flags().StringSliceVar(&roles, "role", []string{"general"}, "Workload role (repeatable)")
	cmd.Flags().StringSliceVar(&categories, "category", nil, "Limit to categories")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit 5 when a finding reaches this severity: critical or high")
	cmd.Flags().StringVar(&policyFile, "policy", "", "Policy file. When set, it replaces --profile and --role.")
	return cmd
}

func exceeded(critical, high int, level string) bool {
	switch strings.ToLower(level) {
	case "critical":
		return critical > 0
	case "high":
		return critical > 0 || high > 0
	default:
		return false
	}
}

func rulesCmd(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "rules", Short: "Inspect the rule catalog"}
	var category string
	list := &cobra.Command{
		Use:   "list",
		Short: "List rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			var rows []map[string]string
			for _, rule := range rules.All() {
				m := rule.Metadata()
				if category != "" && m.Category != category {
					continue
				}
				rows = append(rows, map[string]string{"id": m.ID, "title": m.Title, "category": m.Category, "severity": m.Severity, "remediation": m.Remediation})
			}
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, rows)
			}
			for _, row := range rows {
				fmt.Fprintf(stdout, "%s\t%s\t%s\n", row["id"], row["category"], row["title"])
			}
			return nil
		},
	}
	list.Flags().StringVar(&category, "category", "", "Filter by category")
	show := &cobra.Command{
		Use:   "show ID",
		Short: "Show one rule",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rule, ok := rules.ByID(args[0])
			if !ok {
				return exitcode.New(exitcode.Usage, "unknown rule")
			}
			m := rule.Metadata()
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, m)
			}
			fmt.Fprintf(stdout, "%s %s\n%s\n", m.ID, m.Title, m.Rationale)
			return nil
		},
	}
	cmd.AddCommand(list, show)
	return cmd
}

func profilesCmd(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "profiles", Short: "Inspect security profiles"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, policy.Profiles)
			}
			for _, name := range policy.Profiles {
				fmt.Fprintln(stdout, name)
			}
			return nil
		},
	}, &cobra.Command{
		Use:   "show NAME",
		Short: "Show a profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			found := false
			for _, name := range policy.Profiles {
				if name == args[0] {
					found = true
				}
			}
			if !found {
				return exitcode.New(exitcode.Usage, "unknown profile")
			}
			desc := map[string]string{
				"basic":    "Low-risk baseline. Audit only; no automatic changes.",
				"balanced": "Default production profile. A small set of reversible kernel protections can be applied.",
				"strict":   "Stricter findings. Changes stay on manual review.",
				"custom":   "Operator file. Automatic changes require an explicit remediate list and still cannot bypass guards.",
			}
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, map[string]string{"name": args[0], "summary": desc[args[0]]})
			}
			fmt.Fprintf(stdout, "%s\n%s\n", args[0], desc[args[0]])
			return nil
		},
	})
	return cmd
}

func planCmd(opt *Options, stdout io.Writer) *cobra.Command {
	var profile, output, policyFile string
	var roles []string
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Build a hardening plan without changing the host",
		RunE: func(cmd *cobra.Command, args []string) error {
			if output == "" {
				return exitcode.New(exitcode.Usage, "--output is required")
			}
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			sel, err := loadSelection(profile, roles, policyFile)
			if err != nil {
				return err
			}
			p, _, err := opt.Service.Plan(ctx, sel, nil)
			if err != nil {
				return err
			}
			if err := writeFile(output, p); err != nil {
				return exitcode.Wrap(exitcode.Usage, "cannot write plan", err)
			}
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, map[string]any{"plan_id": p.PlanID, "action_hash": p.ActionHash, "actions": len(p.Actions)})
			}
			fmt.Fprintf(stdout, "Wrote %s\nPlan %s\nActions: %d\n", output, p.PlanID, len(p.Actions))
			return nil
		},
	}
	cmd.Flags().StringVar(&profile, "profile", "balanced", "Security profile")
	cmd.Flags().StringSliceVar(&roles, "role", []string{"general"}, "Workload role")
	cmd.Flags().StringVar(&output, "output", "", "Plan JSON path")
	cmd.Flags().StringVar(&policyFile, "policy", "", "Policy file. When set, it replaces --profile and --role.")
	return cmd
}

func applyCmd(opt *Options, stdout io.Writer) *cobra.Command {
	var plan, policyFile string
	var dry, yes, experimental bool
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply a previously reviewed low-risk plan",
		RunE: func(cmd *cobra.Command, args []string) error {
			if plan == "" {
				return exitcode.New(exitcode.Usage, "--plan is required")
			}
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			res, err := opt.Service.Apply(ctx, app.ApplyRequest{
				PlanPath: plan, Dry: dry, Yes: yes, Experimental: experimental, PolicyPath: policyFile,
			})
			if res.Plan.PlanID != "" && (dry || res.DryRun) {
				fmt.Fprintf(stdout, "Dry run. No host changes were made. Actions: %d\n", len(res.Plan.Actions))
			}
			if err != nil {
				return err
			}
			if !dry && !res.DryRun {
				fmt.Fprintf(stdout, "Transaction %s %s\n", res.Record.ID, res.Record.Status)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&plan, "plan", "", "Plan JSON path")
	cmd.Flags().BoolVar(&dry, "dry-run", false, "Validate only; do not change the host")
	cmd.Flags().BoolVar(&yes, "yes", false, "Confirm the low-risk plan. This does not bypass SSH or firewall guards.")
	cmd.Flags().BoolVar(&experimental, "experimental", false, "Allow low-risk apply on an unverified distribution in a disposable root. Refused on the live host.")
	cmd.Flags().StringVar(&policyFile, "policy", "", "Policy file used to create the plan")
	return cmd
}

func loadSelection(profile string, roles []string, policyPath string) (policy.Selection, error) {
	if policyPath == "" {
		sel, err := policy.Builtin(profile, roles)
		if err != nil {
			return policy.Selection{}, exitcode.New(exitcode.Usage, err.Error())
		}
		return sel, nil
	}
	sel, err := app.SelectionFromFile(policyPath, time.Now().UTC())
	if err != nil {
		return policy.Selection{}, exitcode.Wrap(exitcode.Usage, "policy rejected", err)
	}
	return sel, nil
}

func confirmCmd(opt *Options, stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "confirm TRANSACTION",
		Short: "Confirm a transaction that is waiting for an independent check",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := opt.Service.Confirm(args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Transaction %s %s\n", rec.ID, rec.Status)
			return nil
		},
	}
}

func verifyCmd(opt *Options, stdout io.Writer) *cobra.Command {
	var id string
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Check a transaction journal",
		RunE: func(cmd *cobra.Command, args []string) error {
			if id == "" {
				return exitcode.New(exitcode.Usage, "--transaction is required")
			}
			store, err := opt.Service.Transactions()
			if err != nil {
				return err
			}
			for _, rec := range store {
				if rec.ID == id {
					fmt.Fprintf(stdout, "%s %s\n", rec.ID, rec.Status)
					if rec.Status == "recovery_required" {
						return exitcode.New(exitcode.Recovery, rec.Error)
					}
					return nil
				}
			}
			return exitcode.New(exitcode.Usage, "transaction was not found")
		},
	}
	cmd.Flags().StringVar(&id, "transaction", "", "Transaction id")
	return cmd
}

func rollbackCmd(opt *Options, stdout io.Writer) *cobra.Command {
	var dry bool
	cmd := &cobra.Command{
		Use:   "rollback TRANSACTION",
		Short: "Restore files owned by one transaction",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			rec, err := opt.Service.Rollback(ctx, args[0], dry)
			if dry && err == nil {
				fmt.Fprintf(stdout, "Dry run. Transaction %s is %s. No files were restored.\n", rec.ID, rec.Status)
				return nil
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Transaction %s %s\n", rec.ID, rec.Status)
			return nil
		},
	}
	cmd.Flags().BoolVar(&dry, "dry-run", false, "Show the transaction without restoring files")
	return cmd
}

func historyCmd(opt *Options, stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "history", Short: "Show stored audits"}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List stored audits",
		RunE: func(cmd *cobra.Command, args []string) error {
			items, err := opt.Service.History()
			if err != nil {
				return err
			}
			if flagFormat(cmd) == "json" {
				return reporting.WriteJSON(stdout, items)
			}
			for _, item := range items {
				fmt.Fprintf(stdout, "%s\t%s\t%s\n", item.AuditID, item.GeneratedAt.Format(time.RFC3339), item.Score.Display)
			}
			return nil
		},
	})
	return cmd
}

func reportCmd(opt *Options, stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "report", Short: "Export or compare stored audits"}
	var format, output string
	export := &cobra.Command{
		Use:   "export AUDIT",
		Short: "Export one audit",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := opt.Service.LoadAudit(args[0])
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "audit was not found", err)
			}
			dest := io.Writer(stdout)
			var f *os.File
			if output != "" {
				f, err = os.OpenFile(output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				dest = f
			}
			switch format {
			case "json":
				return reporting.WriteJSON(dest, res)
			case "html":
				return reporting.WriteHTML(dest, res)
			default:
				return reporting.WriteText(dest, res)
			}
		},
	}
	export.Flags().StringVar(&format, "format", "json", "json, text, or html")
	export.Flags().StringVar(&output, "output", "", "Output path")
	compare := &cobra.Command{
		Use:   "compare BEFORE AFTER",
		Short: "Compare two stored audits",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			before, err := opt.Service.LoadAudit(args[0])
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "before audit was not found", err)
			}
			after, err := opt.Service.LoadAudit(args[1])
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "after audit was not found", err)
			}
			changes := reporting.Compare(before, after)
			if before.Profile != after.Profile {
				fmt.Fprintf(os.Stderr, "warning: profiles differ (%s vs %s); do not compare scores directly\n", before.Profile, after.Profile)
			}
			return reporting.WriteJSON(stdout, changes)
		},
	}
	cmd.AddCommand(export, compare)
	return cmd
}

func configCmd(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Validate operator configuration"}
	var file string
	validate := &cobra.Command{
		Use:   "validate",
		Short: "Validate a policy file",
		RunE: func(cmd *cobra.Command, args []string) error {
			if file == "" {
				return exitcode.New(exitcode.Usage, "--file is required")
			}
			sel, err := app.SelectionFromFile(file, time.Now().UTC())
			if err != nil {
				return exitcode.New(exitcode.Usage, err.Error())
			}
			fmt.Fprintf(stdout, "valid profile %s\n", sel.Profile)
			return nil
		},
	}
	validate.Flags().StringVar(&file, "file", "", "Policy YAML path")
	cmd.AddCommand(validate)
	return cmd
}

func policyCmd(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{Use: "policy", Short: "Verify a policy bundle"}
	var keyPath string
	verify := &cobra.Command{
		Use:   "verify FILE",
		Short: "Check SHA256SUMS. A signature is trusted only when --public-key is set.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var pub ed25519.PublicKey
			if keyPath != "" {
				raw, err := os.ReadFile(keyPath)
				if err != nil {
					return exitcode.New(exitcode.Usage, "public key was not found")
				}
				pub, err = parseEd25519(raw)
				if err != nil {
					return exitcode.New(exitcode.Usage, err.Error())
				}
			}
			res, err := policy.VerifyBundle(args[0], pub)
			if err != nil {
				return exitcode.New(exitcode.Preflight, err.Error())
			}
			if res.SignatureChecked {
				fmt.Fprintf(stdout, "verified %d files and the Ed25519 signature\n", res.Files)
				return nil
			}
			fmt.Fprintf(stdout, "verified %d file checksums; no public key was supplied, so the signature was not checked\n", res.Files)
			return nil
		},
	}
	verify.Flags().StringVar(&keyPath, "public-key", "", "Ed25519 public key file, raw or hex")
	cmd.AddCommand(verify)
	return cmd
}

func parseEd25519(raw []byte) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(string(raw))
	if decoded, err := hex.DecodeString(s); err == nil && len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf("public key must be 32 raw bytes or 64 hex characters")
}

func writeFile(path string, p planner.Plan) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
