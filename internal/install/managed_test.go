package install

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Machine scope (admin-owned, locked) installs. Tests write under a temp
// MachineRoot and allow an unelevated run.

func machineSandbox(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	oldRoot, oldElev := MachineRoot, allowUnelevated
	MachineRoot, allowUnelevated = root, true
	t.Cleanup(func() { MachineRoot, allowUnelevated = oldRoot, oldElev })
	t.Setenv("AGENTWATCH_HOME", filepath.Join(t.TempDir(), ".aw"))
	return root
}

func TestMachineHookPaths(t *testing.T) {
	cases := map[[2]string]string{
		{"claude-code", "darwin"}:  "/Library/Application Support/ClaudeCode/managed-settings.json",
		{"claude-code", "linux"}:   "/etc/claude-code/managed-settings.json",
		{"claude-code", "windows"}: `C:\Program Files\ClaudeCode\managed-settings.json`,
		{"cursor", "darwin"}:       "/Library/Application Support/Cursor/hooks.json",
		{"cursor", "linux"}:        "/etc/cursor/hooks.json",
		{"cursor", "windows"}:      `C:\ProgramData\Cursor\hooks.json`,
		{"codex", "linux"}:         "/etc/codex/hooks.json",
		{"codex", "windows"}:       `C:\ProgramData\OpenAI\Codex\hooks.json`,
		{"copilot", "linux"}:       "/etc/github-copilot/policy.d/agentwatch.json",
		{"copilot", "windows"}:     `C:\ProgramData\GitHub\Copilot\policy.d\agentwatch.json`,
	}
	old := MachineRoot
	MachineRoot = ""
	defer func() { MachineRoot = old }()
	for k, want := range cases {
		got, err := MachineHookFile(k[0], k[1])
		if err != nil || got != want {
			t.Errorf("%s/%s: got %q (%v), want %q", k[0], k[1], got, err, want)
		}
	}
}

func TestManagedClaudeCodeIsLockedAndFailsClosedInEnforce(t *testing.T) {
	machineSandbox(t)
	p, err := Install(Options{Client: "claude-code", Scope: ScopeMachine, Exe: MachineBinary(runtime.GOOS),
		Mode: "enforce", FailMode: "fail_closed"})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(p.After), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["allowManagedHooksOnly"] != true {
		t.Fatalf("managed settings must set allowManagedHooksOnly: %s", p.After)
	}
	if !strings.Contains(p.After, `"onFailure": "block"`) {
		t.Fatalf("enforce+fail_closed must set onFailure block: %s", p.After)
	}
	st := CheckMachine("claude-code")
	if !st.Installed || !st.HooksOK && st.Problem != "" && !strings.Contains(st.Problem, "missing binary") || !st.Locked {
		t.Fatalf("status: %+v", st)
	}
}

func TestManagedInstallKeepsOtherVendorsAndRoundTrips(t *testing.T) {
	machineSandbox(t)
	path, _ := MachineHookFile("claude-code", runtime.GOOS)
	orig := []byte("{\n  \"env\": {\"OTHER_VENDOR\": \"1\"},\n  \"hooks\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"/opt/other/hook\"}]}]}\n}\n")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Install(Options{Client: "claude-code", Scope: ScopeMachine, Exe: MachineBinary(runtime.GOOS)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.After, "/opt/other/hook") || !strings.Contains(p.After, "OTHER_VENDOR") {
		t.Fatalf("other vendors' entries must be kept: %s", p.After)
	}
	if _, err := Uninstall("claude-code", ScopeMachine, ""); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(orig) {
		t.Fatalf("uninstall must restore the original bytes:\n%s", got)
	}
}

func TestManagedInstallRefusesAnInvalidManagedFile(t *testing.T) {
	machineSandbox(t)
	path, _ := MachineHookFile("claude-code", runtime.GOOS)
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, []byte("{not json"), 0o644)
	if _, err := Install(Options{Client: "claude-code", Scope: ScopeMachine, Exe: MachineBinary(runtime.GOOS)}); err == nil {
		t.Fatal("an invalid managed file must be refused (writing it would stop Claude Code from starting)")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "{not json" {
		t.Fatal("the invalid file must be left as it was")
	}
}

func TestManagedFilesAreNotGroupOrWorldWritable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	machineSandbox(t)
	for _, c := range []string{"claude-code", "cursor", "codex", "copilot"} {
		p, err := Install(Options{Client: c, Scope: ScopeMachine, Exe: MachineBinary(runtime.GOOS)})
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		info, err := os.Stat(p.Path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o022 != 0 {
			t.Fatalf("%s: %s is %v (group/world writable)", c, p.Path, info.Mode().Perm())
		}
	}
}

func TestManagedNeedsElevation(t *testing.T) {
	root := machineSandbox(t)
	_ = root
	allowUnelevated = false
	if isElevated() {
		t.Skip("running as root")
	}
	_, err := Install(Options{Client: "cursor", Scope: ScopeMachine, Exe: MachineBinary(runtime.GOOS)})
	if !errors.Is(err, ErrNotElevated) {
		t.Fatalf("want ErrNotElevated, got %v", err)
	}
}

func TestDoctorSeesManagedLocked(t *testing.T) {
	machineSandbox(t)
	if _, err := Install(Options{Client: "claude-code", Scope: ScopeMachine, Exe: MachineBinary(runtime.GOOS)}); err != nil {
		t.Fatal(err)
	}
	if st := CheckMachine("claude-code"); !st.Locked || !st.Installed {
		t.Fatalf("%+v", st)
	}
}
