// Package connect sets up a developer's package managers to use a Pratique server. It only edits
// user-level settings, keeps everything else in those files, and can undo exactly what it wrote.
package connect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// writeFile replaces a file atomically, so a crash never leaves half a config behind.
func writeFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pratique-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	return string(b), err
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimRight(s, "\n"), "\n")
}

func joinLines(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return strings.Join(l, "\n") + "\n"
}

// --- .netrc, read by Go, pip and uv

// setNetrc puts one single-line entry per host and keeps every other machine. Go matches the host
// with its port and pip without, so a server on a custom port gets both.
func setNetrc(content string, hosts []string, token string) (string, error) {
	out, err := removeNetrc(content, hosts)
	if err != nil {
		return "", err
	}
	l := lines(out)
	for _, h := range hosts {
		l = append(l, fmt.Sprintf("machine %s login token password %s", h, token))
	}
	return joinLines(l), nil
}

func removeNetrc(content string, hosts []string) (string, error) {
	var keep []string
	for _, line := range lines(content) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "machine" && contains(hosts, f[1]) {
			if !contains(f, "password") {
				return "", fmt.Errorf("the entry for %s in .netrc spans several lines; remove it by hand and run this again", f[1])
			}
			continue
		}
		keep = append(keep, line)
	}
	return joinLines(keep), nil
}

func netrcToken(content, host string) string {
	for _, line := range lines(content) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "machine" && f[1] == host {
			for i := 2; i+1 < len(f); i++ {
				if f[i] == "password" {
					return f[i+1]
				}
			}
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// --- .npmrc, read by npm, pnpm, Yarn 1 and Bun

func npmKey(line string) string {
	k, _, ok := strings.Cut(line, "=")
	if !ok {
		return ""
	}
	return strings.TrimSpace(k)
}

// setNPMRC sets keys in order, replacing earlier values and keeping every other line, scopes included.
func setNPMRC(content string, kv [][2]string) string {
	l := lines(content)
	for _, p := range kv {
		l = dropKey(l, p[0])
		l = append(l, p[0]+"="+p[1])
	}
	return joinLines(l)
}

func dropKey(l []string, key string) []string {
	var keep []string
	for _, line := range l {
		if npmKey(line) != key {
			keep = append(keep, line)
		}
	}
	return keep
}

func npmValue(content, key string) string {
	v := ""
	for _, line := range lines(content) {
		if npmKey(line) == key {
			_, v, _ = strings.Cut(line, "=")
			v = strings.TrimSpace(v)
		}
	}
	return v
}

// --- uv.toml: a marked block, so it can be found and removed again

const (
	blockStart = "# pratique-connect: begin"
	blockEnd   = "# pratique-connect: end"
)

func setBlock(content, block string) string {
	out := removeBlock(content)
	if out != "" && !strings.HasSuffix(out, "\n\n") {
		out += "\n"
	}
	return out + blockStart + "\n" + block + blockEnd + "\n"
}

func removeBlock(content string) string { return removeMarked(content, blockStart, blockEnd) }

// removeMarked takes out every block between the start and end lines.
func removeMarked(content, start, end string) string {
	var keep []string
	in := false
	for _, line := range lines(content) {
		switch {
		case strings.TrimSpace(line) == start:
			in = true
		case strings.TrimSpace(line) == end:
			in = false
		case !in:
			keep = append(keep, line)
		}
	}
	for len(keep) > 0 && strings.TrimSpace(keep[len(keep)-1]) == "" {
		keep = keep[:len(keep)-1]
	}
	return joinLines(keep)
}

// --- Composer's auth.json

func setComposerAuth(content, host, token string) (string, error) {
	doc, err := jsonObject(content)
	if err != nil {
		return "", err
	}
	basic, _ := doc["http-basic"].(map[string]any)
	if basic == nil {
		basic = map[string]any{}
	}
	if token == "" {
		delete(basic, host)
	} else {
		basic[host] = map[string]any{"username": "token", "password": token}
	}
	if len(basic) == 0 {
		delete(doc, "http-basic")
	} else {
		doc["http-basic"] = basic
	}
	b, err := json.MarshalIndent(doc, "", "    ")
	return string(b) + "\n", err
}

func jsonObject(content string) (map[string]any, error) {
	doc := map[string]any{}
	if strings.TrimSpace(content) == "" {
		return doc, nil
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("auth.json isn't valid JSON, so it was left alone: %w", err)
	}
	return doc, nil
}

// onlyEmptyObjects reports whether a JSON document holds nothing but empty objects, as Composer leaves
// auth.json once the last credential is gone.
func onlyEmptyObjects(content string) bool {
	doc, err := jsonObject(content)
	if err != nil {
		return false
	}
	for _, v := range doc {
		if m, ok := v.(map[string]any); !ok || len(m) > 0 {
			return false
		}
	}
	return true
}
