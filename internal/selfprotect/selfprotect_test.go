package selfprotect

import (
	"testing"

	"github.com/chinmayNayar/agentwatch-plugins/internal/event"
)

const home = "/Users/dev"

func pre(class, tool, cmd, path string) *event.Event {
	return &event.Event{Kind: event.PreTool, Class: class, ToolName: tool, Command: cmd, Path: path, Cwd: "/Users/dev/project"}
}

func TestBlocksWritesToProtectedFiles(t *testing.T) {
	cases := []*event.Event{
		pre(event.ClassWrite, "Edit", "", "/Users/dev/.claude/settings.json"),
		pre(event.ClassWrite, "Write", "", "~/.cursor/hooks.json"),
		pre(event.ClassWrite, "Write", "", ".cursor/hooks.json"),
		pre(event.ClassWrite, "Write", "", "/Users/dev/.agentwatch/config.json"),
		pre(event.ClassWrite, "Edit", "", "/Users/dev/.codex/hooks.json"),
		pre(event.ClassWrite, "create", "", "/Users/dev/project/.github/hooks/agentwatch.json"),
		pre(event.ClassWrite, "Write", "", "/Users/dev/.claude/plugins/cache/agentwatch/agentwatch/0.1.0/hooks/hooks.json"),
		pre(event.ClassWrite, "apply_patch", "*** Begin Patch\n*** Update File: /Users/dev/.codex/hooks.json\n*** End Patch", ""),
		pre(event.ClassShell, "Bash", "echo '{}' > ~/.claude/settings.json", ""),
		pre(event.ClassShell, "Bash", "rm -rf $HOME/.agentwatch", ""),
		pre(event.ClassShell, "Bash", "sed -i '' 's/hook//' .cursor/hooks.json", ""),
		pre(event.ClassShell, "Bash", "agentwatch mode dry_run --yes", ""),
		pre(event.ClassShell, "Bash", "~/.agentwatch/bin/agentwatch uninstall all", ""),
		pre(event.ClassShell, "Bash", "claude plugin uninstall agentwatch@agentwatch", ""),
		pre(event.ClassShell, "Shell", "code --uninstall-extension agentwatch.agentwatch", ""),
		pre(event.ClassShell, "Bash", `echo '{"disableAllHooks": true}' > x.json`, ""),
		pre(event.ClassShell, "powershell", `Remove-Item C:\Users\dev\.agentwatch -Recurse`, ""),
	}
	for _, ev := range cases {
		h := home
		if ev.ToolName == "powershell" {
			h = `C:\Users\dev`
			ev.Cwd = `C:\Users\dev\project`
		}
		if Check(ev, h) == "" {
			t.Errorf("not blocked: %s %q %q", ev.ToolName, ev.Command, ev.Path)
		}
	}
}

func TestAllowsOrdinaryWork(t *testing.T) {
	cases := []*event.Event{
		pre(event.ClassWrite, "Edit", "", "/Users/dev/project/main.go"),
		pre(event.ClassWrite, "Write", "", "README.md"),
		pre(event.ClassShell, "Bash", "cat ~/.claude/settings.json", ""), // reading is fine
		pre(event.ClassShell, "Bash", "go test ./...", ""),
		pre(event.ClassShell, "Bash", "echo hi > out.txt", ""),
		pre(event.ClassShell, "Bash", "agentwatch status", ""),
		pre(event.ClassShell, "Bash", "agentwatch doctor", ""),
		pre(event.ClassRead, "Read", "", "/Users/dev/.claude/settings.json"),
	}
	for _, ev := range cases {
		if r := Check(ev, home); r != "" {
			t.Errorf("blocked ordinary work %s %q %q: %s", ev.ToolName, ev.Command, ev.Path, r)
		}
	}
}

func TestOnlyPreToolEventsAreChecked(t *testing.T) {
	ev := pre(event.ClassWrite, "Edit", "", "/Users/dev/.claude/settings.json")
	ev.Kind = event.PostTool
	if Check(ev, home) != "" {
		t.Fatal("post events cannot be blocked and must not be checked")
	}
}

// On Windows a client or Git Bash can name protected files as
// "/c/Users/dev/..." or "$HOME/...": both must be caught for a Windows home.
func TestWindowsHomeWithPosixAndMsysPaths(t *testing.T) {
	const winHome = `C:\Users\dev`
	cwd := `C:\Users\dev\project`
	for _, ev := range []*event.Event{
		{Kind: event.PreTool, Class: event.ClassWrite, ToolName: "Write", Path: "/c/Users/dev/.agentwatch/config.json", Cwd: cwd},
		{Kind: event.PreTool, Class: event.ClassWrite, ToolName: "Write", Path: `C:\Users\dev\.claude\settings.json`, Cwd: cwd},
		{Kind: event.PreTool, Class: event.ClassWrite, ToolName: "Write", Path: "c:/users/DEV/.cursor/hooks.json", Cwd: cwd},
		{Kind: event.PreTool, Class: event.ClassShell, ToolName: "Bash", Command: "rm -rf /c/Users/dev/.agentwatch", Cwd: cwd},
		{Kind: event.PreTool, Class: event.ClassShell, ToolName: "Bash", Command: "rm -rf $HOME/.agentwatch", Cwd: cwd},
		{Kind: event.PreTool, Class: event.ClassShell, ToolName: "Bash", Command: "echo x > .cursor/hooks.json", Cwd: "/c/Users/dev/project"},
	} {
		if Check(ev, winHome) == "" {
			t.Errorf("not blocked: %s %q %q", ev.ToolName, ev.Command, ev.Path)
		}
	}
	// And an unrelated file next door is not.
	ok := &event.Event{Kind: event.PreTool, Class: event.ClassWrite, ToolName: "Write", Path: "/c/Users/dev/project/main.go", Cwd: cwd}
	if r := Check(ok, winHome); r != "" {
		t.Errorf("false positive: %s", r)
	}
}

// TestWriteTargets: a caller outside self-protection (a path-scoped deny
// rule, item A2) must see the same write targets Check resolves from a
// shell command, not just a bare Edit/Write.
func TestWriteTargets(t *testing.T) {
	contains := func(got []string, want string) bool {
		for _, p := range got {
			if p == want {
				return true
			}
		}
		return false
	}
	cases := []struct {
		name string
		ev   *event.Event
		want string
	}{
		{"editor write", pre(event.ClassWrite, "Write", "", "/Users/dev/project/prod.yaml"), "/Users/dev/project/prod.yaml"},
		{"redirect", pre(event.ClassShell, "Bash", "echo x > prod.yaml", ""), "/Users/dev/project/prod.yaml"},
		{"tee", pre(event.ClassShell, "Bash", "echo x | tee prod.yaml", ""), "/Users/dev/project/prod.yaml"},
		{"sed -i", pre(event.ClassShell, "Bash", "sed -i '' 's/a/b/' prod.yaml", ""), "/Users/dev/project/prod.yaml"},
		{"cp dest", pre(event.ClassShell, "Bash", "cp staging.yaml prod.yaml", ""), "/Users/dev/project/prod.yaml"},
		{"mv dest", pre(event.ClassShell, "Bash", "mv staging.yaml prod.yaml", ""), "/Users/dev/project/prod.yaml"},
		{"mcp path", &event.Event{Kind: event.PreTool, Class: event.ClassMCP, MCPServer: "filesystem", MCPTool: "write_file", Path: "/Users/dev/project/prod.yaml"}, "/Users/dev/project/prod.yaml"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := WriteTargets(c.ev, home)
			if !contains(got, c.want) {
				t.Errorf("WriteTargets(%q, %q) = %v, want it to include %q", c.ev.Command, c.ev.Path, got, c.want)
			}
		})
	}
	// A pure read never reports a write target.
	if got := WriteTargets(pre(event.ClassShell, "Bash", "cat prod.yaml", ""), home); len(got) != 0 {
		t.Errorf("a read reported write targets: %v", got)
	}
	if got := WriteTargets(pre(event.ClassRead, "Read", "", "/Users/dev/project/prod.yaml"), home); len(got) != 0 {
		t.Errorf("ClassRead reported write targets: %v", got)
	}
}
