package cli

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"hardenora/internal/exitcode"
	"hardenora/internal/release"
	"hardenora/internal/version"
)

func updateCmd(opt *Options, stdout, stderr io.Writer) *cobra.Command {
	var check bool
	var channel, want string
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Check for a signed release without changing the host",
		RunE: func(cmd *cobra.Command, args []string) error {
			if opt.Offline {
				return exitcode.New(exitcode.Usage, "update contacts GitHub only when --offline=false is set. It does not apply hardening.")
			}
			if channel != "stable" && channel != "prerelease" {
				return exitcode.New(exitcode.Usage, "channel must be stable or prerelease")
			}
			ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
			defer cancel()
			api := os.Getenv("HARDENORA_RELEASE_API")
			if api == "" {
				api = "https://api.github.com/repos/mohammadhejazirad/Hardenora/releases"
			}
			if err := allowedAPI(api); err != nil {
				return exitcode.Wrap(exitcode.Usage, "release API URL is not allowed", err)
			}
			endpoint := api
			if want == "" && channel == "stable" {
				endpoint = strings.TrimRight(api, "/") + "/latest"
			}
			body, status, err := getRelease(ctx, endpoint)
			if err != nil {
				return exitcode.Wrap(exitcode.Incomplete, "release check failed", err)
			}
			if status == http.StatusNotFound && channel == "stable" && want == "" {
				fmt.Fprintln(stderr, "No stable Hardenora release is published.")
				fmt.Fprintln(stderr, "An alpha or beta release is not installed by this command.")
				return exitcode.New(exitcode.Unsupported, "no stable release is published")
			}
			if status != http.StatusOK {
				return exitcode.New(exitcode.Incomplete, "release check was refused")
			}
			items, err := release.Parse(strings.NewReader(body))
			if err != nil {
				return exitcode.Wrap(exitcode.Incomplete, "release list could not be read", err)
			}
			chosen, err := release.Select(items, channel, want)
			if err != nil {
				return exitcode.New(exitcode.Unsupported, err.Error())
			}
			fmt.Fprintf(stdout, "installed %s\nselected %s\n", version.Version, chosen.Tag)
			if blocked := blockingState(opt.Service.StateDir); blocked != "" {
				fmt.Fprintf(stderr, "warning: %s has a transaction that still needs this binary\n", blocked)
			}
			if check {
				fmt.Fprintln(stdout, "check only; the binary was not replaced")
				return nil
			}
			fmt.Fprintln(stdout, "This command does not replace the binary and does not apply hardening.")
			fmt.Fprintln(stdout, "Review scripts/install.sh, then run it with the selected version.")
			fmt.Fprintln(stdout, "A trusted public key must already be in that script's tree. The key is not downloaded from the release.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "Show the selected release and do not install")
	cmd.Flags().StringVar(&channel, "channel", "stable", "stable or prerelease")
	cmd.Flags().StringVar(&want, "version", "", "Exact version, with or without a leading v")
	return cmd
}

func allowedAPI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
		return nil
	}
	return fmt.Errorf("only https release APIs are allowed")
}

func getRelease(ctx context.Context, endpoint string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "hardenora/"+version.Version)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(body), resp.StatusCode, nil
}

func blockingState(dir string) string {
	if dir == "" {
		return ""
	}
	root := filepath.Join(dir, "transactions")
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		b, err := os.ReadFile(filepath.Join(root, entry.Name(), "transaction.json"))
		if err != nil {
			continue
		}
		text := string(b)
		for _, status := range []string{"applying", "verifying", "rolling_back", "prepared", "recovery_required"} {
			if strings.Contains(text, `"status": "`+status+`"`) {
				return root
			}
		}
	}
	return ""
}
