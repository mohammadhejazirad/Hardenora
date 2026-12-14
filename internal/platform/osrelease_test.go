package platform

import "testing"

func TestParseOSReleaseDoesNotEvaluate(t *testing.T) {
	raw := "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nID_LIKE=\"debian\"\nDANGER=$(rm -rf /)\n"
	got, err := ParseOSRelease([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "ubuntu" || got.VersionID != "24.04" || len(got.IDLike) != 1 {
		t.Fatalf("%#v", got)
	}
}

func TestClassifyUnknownIsNotVerified(t *testing.T) {
	c := Classify("not-a-distro", nil, "1")
	if c.Support == SupportVerified || c.Apply != ApplyDenied {
		t.Fatalf("%#v", c)
	}
	u := Classify("ubuntu", []string{"debian"}, "24.04")
	if u.Support != SupportExperimental || u.Apply != ApplyAuditOnly {
		t.Fatalf("ubuntu: %#v", u)
	}
	eol := Classify("ubuntu", nil, "16.04")
	if eol.Support != SupportEOL || eol.Apply != ApplyDenied {
		t.Fatalf("eol: %#v", eol)
	}
	im := Classify("nixos", nil, "24.11")
	if !im.Immutable || im.Apply == ApplyLowRisk {
		t.Fatalf("nixos: %#v", im)
	}
}

func FuzzParseOSRelease(f *testing.F) {
	f.Add([]byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseOSRelease(data)
	})
}
