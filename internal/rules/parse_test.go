package rules

import (
	"strings"
	"testing"
)

func TestParsePasswdAndShadow(t *testing.T) {
	entries, err := ParsePasswd("root:x:0:0:root:/root:/bin/bash\n# c\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nextra:x:0:0::/:/bin/sh\n")
	if err != nil || len(entries) != 3 {
		t.Fatalf("passwd: %+v %v", entries, err)
	}
	shadow, err := ParseShadow("root:$6$hash:1\nempty::\nlocked:!*: \n")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, e := range shadow {
		states[e.Name] = e.State
	}
	if states["empty"] != "empty" || states["locked"] != "locked" || states["root"] != "set" {
		t.Fatalf("shadow states: %#v", states)
	}
	for _, e := range shadow {
		if strings.Contains(e.State, "hash") {
			t.Fatal("hash leaked into state")
		}
	}
}

func TestParseSSHDMatchIsIncomplete(t *testing.T) {
	cfg := ParseSSHDConfig("PermitRootLogin no\nMatch User root\n    PasswordAuthentication yes\n")
	if !cfg.HasMatch {
		t.Fatal("expected match")
	}
	if _, ok := cfg.Values["passwordauthentication"]; ok {
		t.Fatal("value inside Match must not be treated as global")
	}
	if cfg.Values["permitrootlogin"] != "no" {
		t.Fatalf("global value: %#v", cfg.Values)
	}
}

func TestParseProcNetIPv4(t *testing.T) {
	text := "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A\n   1: 00000000:0050 00000000:0000 0A\n"
	ls, err := ParseProcNet(text, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 2 {
		t.Fatalf("listeners: %+v", ls)
	}
	if ls[0].Address != "127.0.0.1" || ls[0].Port != 8080 {
		t.Fatalf("first: %+v", ls[0])
	}
	if ls[1].Address != "0.0.0.0" || ls[1].Port != 80 {
		t.Fatalf("second: %+v", ls[1])
	}
}

func TestEnvAllowlistDropsSecrets(t *testing.T) {
	text := "APP_DEBUG=true\nAPP_ENV=production\nAPP_KEY=base64:secret\nDB_PASSWORD=hunter2\n"
	got := ParseEnvAllowlist(text, []string{"APP_DEBUG", "APP_ENV"})
	if got["APP_DEBUG"] != "true" || got["APP_ENV"] != "production" {
		t.Fatalf("%#v", got)
	}
	if _, ok := got["APP_KEY"]; ok {
		t.Fatal("secret key was kept")
	}
	if _, ok := got["DB_PASSWORD"]; ok {
		t.Fatal("password was kept")
	}
}

func FuzzParseSSHDConfig(f *testing.F) {
	f.Add("PermitRootLogin no\n")
	f.Add("Match User *\n")
	f.Fuzz(func(t *testing.T, text string) {
		_ = ParseSSHDConfig(text)
	})
}

func FuzzParseProcNet(f *testing.F) {
	f.Add("sl local\n0: 0100007F:0016 00000000:0000 0A\n")
	f.Fuzz(func(t *testing.T, text string) {
		_, _ = ParseProcNet(text, false)
		_, _ = ParseProcNet(text, true)
	})
}
