// Package clientver finds the version of each coding agent on the machine,
// for the heartbeat (`clients[].version`). Cursor puts its version in every
// hook payload (Record); for the others the flusher asks the client's own CLI
// (`claude --version` ...) with a short timeout and caches the answer for a
// day. Nothing here runs on the hook's hot path except Record.
package clientver

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
)

var cli = map[string]string{"claude-code": "claude", "codex": "codex", "copilot": "copilot", "cursor": "cursor"}

var semver = regexp.MustCompile(`\b(\d+\.\d+\.\d+)\b`)

const ttl = 24 * time.Hour

type entry struct {
	Version string `json:"version"`
	At      int64  `json:"at"`
}

func cachePath() string { return filepath.Join(config.StateDir(), "client-versions.json") }

func load() map[string]entry {
	m := map[string]entry{}
	if b, err := os.ReadFile(cachePath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func save(m map[string]entry) {
	b, _ := json.Marshal(m)
	_ = config.WriteFileAtomic(cachePath(), b, 0o600)
}

// Parse takes the first x.y.z in a --version output.
func Parse(out string) string {
	if m := semver.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// Record stores a version seen in a hook payload (writes only on change).
func Record(client, version string) {
	if client == "" || version == "" {
		return
	}
	m := load()
	if m[client].Version == version {
		return
	}
	m[client] = entry{Version: version, At: time.Now().UnixMilli()}
	save(m)
}

// Detect returns the client's version, or "" when unknown.
func Detect(client string) string {
	m := load()
	if e, ok := m[client]; ok && time.Since(time.UnixMilli(e.At)) < ttl {
		return e.Version
	}
	name, ok := cli[client]
	if !ok {
		return ""
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return ""
	}
	v := Parse(string(out))
	if v != "" {
		m[client] = entry{Version: v, At: time.Now().UnixMilli()}
		save(m)
	}
	return v
}
