package platform

import (
	"bufio"
	"bytes"
	"strings"
)

// OSRelease is a parsed /etc/os-release file. Values are literal, never evaluated.
type OSRelease struct {
	ID              string
	IDLike          []string
	Name            string
	PrettyName      string
	VersionID       string
	Version         string
	VersionCodename string
	HomeURL         string
}

// ParseOSRelease reads the freedesktop os-release format without a shell.
func ParseOSRelease(data []byte) (OSRelease, error) {
	var out OSRelease
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = unquote(strings.TrimSpace(value))
		switch key {
		case "ID":
			out.ID = strings.ToLower(value)
		case "ID_LIKE":
			out.IDLike = strings.Fields(strings.ToLower(value))
		case "NAME":
			out.Name = value
		case "PRETTY_NAME":
			out.PrettyName = value
		case "VERSION_ID":
			out.VersionID = value
		case "VERSION":
			out.Version = value
		case "VERSION_CODENAME":
			out.VersionCodename = value
		case "HOME_URL":
			out.HomeURL = value
		}
	}
	if err := sc.Err(); err != nil {
		return OSRelease{}, err
	}
	return out, nil
}

func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			body := v[1 : len(v)-1]
			body = strings.ReplaceAll(body, `\"`, `"`)
			body = strings.ReplaceAll(body, `\\`, `\`)
			return body
		}
	}
	return v
}
