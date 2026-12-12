package install

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ScopeMachine is an admin-owned install that users cannot override:
// Claude Code managed-settings.json (with allowManagedHooksOnly), Cursor's
// enterprise hooks.json, Codex's system hooks.json and a Copilot CLI policy
// file. Writing it needs root (POSIX) or an elevated Administrator (Windows).
const ScopeMachine = "machine"

// ErrNotElevated: a machine-scope install was attempted without root/admin.
var ErrNotElevated = errors.New("machine scope needs root (sudo) or an elevated Administrator shell")

// MachineRoot prefixes every machine path (tests only).
var MachineRoot = ""

// allowUnelevated lets tests write machine paths under MachineRoot.
var allowUnelevated = false

var machinePaths = map[string]map[string]string{
	"claude-code": {
		"darwin":  "/Library/Application Support/ClaudeCode/managed-settings.json",
		"linux":   "/etc/claude-code/managed-settings.json",
		"windows": `C:\Program Files\ClaudeCode\managed-settings.json`,
	},
	"cursor": {
		"darwin":  "/Library/Application Support/Cursor/hooks.json",
		"linux":   "/etc/cursor/hooks.json",
		"windows": `C:\ProgramData\Cursor\hooks.json`,
	},
	"codex": {
		"darwin":  "/etc/codex/hooks.json",
		"linux":   "/etc/codex/hooks.json",
		"windows": `C:\ProgramData\OpenAI\Codex\hooks.json`,
	},
	"copilot": {
		"darwin":  "/etc/github-copilot/policy.d/agentwatch.json",
		"linux":   "/etc/github-copilot/policy.d/agentwatch.json",
		"windows": `C:\ProgramData\GitHub\Copilot\policy.d\agentwatch.json`,
	},
}

// MachineBinary is where a managed install puts the binary the hooks run.
func MachineBinary(goos string) string {
	if goos == "windows" {
		return rooted(`C:\Program Files\AgentWatch\agentwatch.exe`)
	}
	return rooted("/usr/local/agentwatch/bin/agentwatch")
}

// MachineHookFile is the machine-wide hook file for a client on goos.
func MachineHookFile(clientName, goos string) (string, error) {
	byOS, ok := machinePaths[clientName]
	if !ok {
		return "", errors.New("unknown client " + clientName)
	}
	p, ok := byOS[goos]
	if !ok {
		return "", errors.New("no machine-wide hook file for " + clientName + " on " + goos)
	}
	return rooted(p), nil
}

func rooted(p string) string {
	if MachineRoot == "" {
		return p
	}
	p = strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "C:")
	return filepath.Join(MachineRoot, filepath.FromSlash(p))
}

// tightenMachineFile makes a written machine file 0644 and, when elevated on
// POSIX, owned by root, so a user cannot edit it.
func tightenMachineFile(path string) error {
	if runtime.GOOS == "windows" {
		return nil // ProgramData / Program Files ACLs apply; see LIMITS.md
	}
	if err := os.Chmod(path, 0o644); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return os.Chown(path, 0, 0)
	}
	return nil
}

// CheckMachine reports the machine-scope install of a client.
func CheckMachine(clientName string) Status {
	path, _ := MachineHookFile(clientName, runtime.GOOS)
	st := Status{Client: clientName, Path: path, Scope: ScopeMachine}
	b, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	doc, err := Parse(b)
	if err != nil {
		st.Problem = "managed hook file is not valid JSON"
		return st
	}
	exe, found := findOurs(doc, clientName)
	if !found {
		return st
	}
	st.Installed = true
	st.Locked = clientName != "claude-code"
	if clientName == "claude-code" {
		v, _ := doc.Get("allowManagedHooksOnly")
		st.Locked = v == true
	}
	if exe != "" {
		if _, err := os.Stat(exe); err != nil {
			st.Problem = "hooks point at a missing binary: " + exe
			return st
		}
	}
	st.HooksOK = true
	return st
}

// Elevated reports whether this process may write machine-scope files.
func Elevated() bool { return allowUnelevated || isElevated() }

// CopyBinary puts the running binary at dst (0755; root-owned when elevated
// on POSIX), so machine hooks never run a binary inside a user's home.
func CopyBinary(dst string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if same, _ := filepath.EvalSymlinks(self); same == dst {
		return nil
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		_ = os.Chown(tmp, 0, 0)
	}
	return os.Rename(tmp, dst)
}

// AllowUnelevatedForTests lets other packages' tests write machine paths
// under MachineRoot without root.
func AllowUnelevatedForTests(on bool) { allowUnelevated = on }
