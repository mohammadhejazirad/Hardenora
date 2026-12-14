package release

import (
	"strings"
	"testing"
)

func TestSelectStableDoesNotUsePrerelease(t *testing.T) {
	body := `[
	  {"tag_name":"v0.5.0-alpha","prerelease":true,"draft":false,"assets":[{"name":"hardenora-linux-amd64.tar.gz","browser_download_url":"https://example.invalid/a"}]},
	  {"tag_name":"v0.4.0","prerelease":false,"draft":false,"assets":[{"name":"hardenora-linux-amd64.tar.gz","browser_download_url":"https://example.invalid/b"}]}
	]`
	items, err := Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Select(items, "stable", "")
	if err != nil || got.Tag != "v0.4.0" {
		t.Fatalf("%s %v", got.Tag, err)
	}
	pre, err := Select(items, "prerelease", "")
	if err != nil || pre.Tag != "v0.5.0-alpha" {
		t.Fatalf("pre %s %v", pre.Tag, err)
	}
	if _, err := Select(items[:1], "stable", ""); err == nil {
		t.Fatal("alpha was accepted as stable")
	}
}

func TestComparePrereleaseIsOlder(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.5.0-alpha", "0.5.1-alpha", -1},
		{"0.5.0-alpha", "0.5.0-beta", -1},
		{"0.9.0-rc.1", "0.9.0-rc.2", -1},
		{"0.9.0-rc.1", "0.9.0", -1},
		{"1.0.0", "1.0.0", 0},
		{"1.0.1", "1.0.0", 1},
	}
	for _, tc := range cases {
		got, err := Compare(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Fatalf("%s ? %s = %d (%v), want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
}
