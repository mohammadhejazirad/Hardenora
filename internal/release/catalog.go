// Package release reads a GitHub release list. It does not install or harden.
package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Release is the subset of a GitHub release used to choose an install.
type Release struct {
	Tag        string
	Prerelease bool
	Draft      bool
	Assets     map[string]string
}

type wire struct {
	TagName    string `json:"tag_name"`
	Prerelease bool   `json:"prerelease"`
	Draft      bool   `json:"draft"`
	Assets     []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// Parse reads one GitHub release object or an array of them.
func Parse(r io.Reader) ([]Release, error) {
	body, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nil, err
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, errors.New("release list is empty")
	}
	var items []wire
	if body[0] == '[' {
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, err
		}
	} else {
		var one wire
		if err := json.Unmarshal(body, &one); err != nil {
			return nil, err
		}
		items = []wire{one}
	}
	out := make([]Release, 0, len(items))
	for _, item := range items {
		assets := map[string]string{}
		for _, asset := range item.Assets {
			assets[asset.Name] = asset.URL
		}
		out = append(out, Release{Tag: item.TagName, Prerelease: item.Prerelease, Draft: item.Draft, Assets: assets})
	}
	return out, nil
}

// Select chooses a release. channel is "stable" or "prerelease".
// version, when set, must match the tag with or without a leading v.
func Select(items []Release, channel, version string) (Release, error) {
	want := strings.TrimPrefix(version, "v")
	for _, item := range items {
		if item.Draft || item.Tag == "" {
			continue
		}
		got := strings.TrimPrefix(item.Tag, "v")
		if want != "" {
			if got == want {
				return item, nil
			}
			continue
		}
		switch channel {
		case "stable":
			if !item.Prerelease {
				return item, nil
			}
		case "prerelease":
			if item.Prerelease {
				return item, nil
			}
		default:
			return Release{}, fmt.Errorf("unknown channel %q", channel)
		}
	}
	if channel == "stable" && want == "" {
		return Release{}, errors.New("no stable release is published")
	}
	return Release{}, errors.New("requested release was not found")
}

// Compare returns -1, 0, or 1. A prerelease is older than the same core version.
func Compare(a, b string) (int, error) {
	ap, err := split(a)
	if err != nil {
		return 0, err
	}
	bp, err := split(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if ap.core[i] < bp.core[i] {
			return -1, nil
		}
		if ap.core[i] > bp.core[i] {
			return 1, nil
		}
	}
	if len(ap.pre) == 0 && len(bp.pre) == 0 {
		return 0, nil
	}
	if len(ap.pre) > 0 && len(bp.pre) == 0 {
		return -1, nil
	}
	if len(ap.pre) == 0 && len(bp.pre) > 0 {
		return 1, nil
	}
	n := len(ap.pre)
	if len(bp.pre) > n {
		n = len(bp.pre)
	}
	for i := 0; i < n; i++ {
		if i >= len(ap.pre) {
			return -1, nil
		}
		if i >= len(bp.pre) {
			return 1, nil
		}
		if c := cmpID(ap.pre[i], bp.pre[i]); c != 0 {
			return c, nil
		}
	}
	return 0, nil
}

type parsed struct {
	core [3]int
	pre  []string
}

func split(v string) (parsed, error) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	var p parsed
	base, pre, has := strings.Cut(v, "-")
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return p, fmt.Errorf("invalid version %q", v)
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return p, fmt.Errorf("invalid version %q", v)
		}
		p.core[i] = n
	}
	if has {
		if pre == "" {
			return p, fmt.Errorf("invalid version %q", v)
		}
		p.pre = strings.Split(pre, ".")
	}
	return p, nil
}

func cmpID(a, b string) int {
	an, aerr := strconv.Atoi(a)
	bn, berr := strconv.Atoi(b)
	if aerr == nil && berr == nil {
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		default:
			return 0
		}
	}
	if aerr == nil && berr != nil {
		return -1
	}
	if aerr != nil && berr == nil {
		return 1
	}
	return strings.Compare(a, b)
}
