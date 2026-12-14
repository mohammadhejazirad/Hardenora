package version

import (
	"path/filepath"
	"testing"
)

func TestVersionMatchesFile(t *testing.T) {
	got, err := FileVersion(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	if got != Version {
		t.Fatalf("VERSION file %q != version.Version %q", got, Version)
	}
	if ResolvedChannel() != "alpha" {
		t.Fatalf("channel %s", ResolvedChannel())
	}
}

func TestChannelDoesNotPromotePrerelease(t *testing.T) {
	if ChannelOf("1.0.0") != "stable" || ChannelOf("0.5.0-alpha") != "alpha" || ChannelOf("0.9.0-rc.1") != "rc" {
		t.Fatal(ChannelOf("1.0.0"), ChannelOf("0.5.0-alpha"), ChannelOf("0.9.0-rc.1"))
	}
	if ChannelOf("1.0.0-nightly") != "unknown" {
		t.Fatal("unknown suffix was treated as a release channel")
	}
}
