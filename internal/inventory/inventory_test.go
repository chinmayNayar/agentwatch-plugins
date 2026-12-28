package inventory

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
)

const secret = "hunter2-S3cr3tValue99"

func setup(t *testing.T, files map[string]string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("AGENTWATCH_USER_HOME", home)
	t.Setenv("AGENTWATCH_HOME", filepath.Join(home, ".agentwatch"))
	t.Setenv("CODEX_HOME", "")
	t.Setenv("COPILOT_HOME", "")
	oldLook, oldApps := lookPath, applications
	lookPath = func(string) (string, error) { return "", errors.New("not here") }
	applications = filepath.Join(home, "no-apps")
	t.Cleanup(func() { lookPath, applications = oldLook, oldApps })
	for p, body := range files {
		full := filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(strings.ReplaceAll(body, "$HOME", filepath.ToSlash(home))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func find(t *testing.T, in client.InventoryIn, clientName, kind, name string) client.Component {
	t.Helper()
	for _, c := range in.Components {
		if c.Client == clientName && c.Kind == kind && c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s %s %q in %+v", clientName, kind, name, in.Components)
	return client.Component{}
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func server(t *testing.T, entry string) client.Component {
	t.Helper()
	setup(t, map[string]string{".cursor/mcp.json": `{"mcpServers":{"s":` + entry + `}}`})
	return find(t, Collect(), "cursor", "mcp_server", "s")
}

func TestEveryPlaceIsRead(t *testing.T) {
	setup(t, map[string]string{
		".claude.json": `{"mcpServers":{"mine":{"command":"npx","args":["-y","@x/mine@1.2.0"]}},
			"projects":{"$HOME/work/app":{"mcpServers":{"local":{"type":"http","url":"https://mcp.example.com/v1"}}}}}`,
		"work/app/.mcp.json": `{"mcpServers":{"shared":{"command":"uvx","args":["shared-server"]}}}`,
		".claude/settings.json": `{"permissions":{"defaultMode":"bypassPermissions"},"enableAllProjectMcpServers":true,
			"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/bin/python3 ~/check.py --fast"},
			{"type":"command","command":"~/.agentwatch/bin/agentwatch hook claude-code"}]}]}}`,
		"managed/managed-mcp.json":               `{"mcpServers":{"corp":{"command":"corp-mcp"}}}`,
		".claude/plugins/installed_plugins.json": `{"version":2,"plugins":{"tool@market":[{"version":"1.4.0","gitCommitSha":"abc"}]}}`,
		".claude/skills/deploy/SKILL.md":         "# Deploy",
		".codex/config.toml":                     "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\"docs-mcp\"]\n",
		".copilot/mcp-config.json":               `{"mcpServers":{"gh":{"type":"local","command":"docker","args":["run","-i","-e","TOKEN","ghcr.io/github/mcp:1.0"]}}}`,
		".gemini/settings.json":                  `{"mcpServers":{"g":{"httpUrl":"https://g.example.com/mcp"}}}`,
	})
	in := Collect()
	for _, want := range []struct{ client, kind, name, source string }{
		{"claude-code", "mcp_server", "mine", "npx @x/mine@1.2.0"},
		{"claude-code", "mcp_server", "local", "https://mcp.example.com"},
		{"claude-code", "mcp_server", "shared", "uvx shared-server"},
		{"claude-code", "mcp_server", "corp", "corp-mcp"},
		{"claude-code", "setting", "bypass_permissions", ""},
		{"claude-code", "setting", "project_mcp_auto_approved", ""},
		{"claude-code", "hook", "PreToolUse: python3 check.py", ""},
		{"claude-code", "plugin", "tool@market", ""},
		{"claude-code", "skill", "deploy", ""},
		{"codex", "setting", "bypass_permissions", ""},
		{"codex", "mcp_server", "docs", "npx docs-mcp"},
		{"copilot", "mcp_server", "gh", "docker ghcr.io/github/mcp:1.0"},
		{"gemini-cli", "mcp_server", "g", "https://g.example.com"},
	} {
		if got := find(t, in, want.client, want.kind, want.name); got.Source != want.source {
			t.Errorf("%s: source %q, want %q", want.name, got.Source, want.source)
		}
	}
	for _, c := range in.Components {
		if c.Kind == "hook" && strings.Contains(c.Name, "agentwatch") {
			t.Error("our own hook is not news")
		}
	}
	if len(in.Complete) != len(agents) {
		t.Errorf("everything was readable, complete = %v", in.Complete)
	}
}

func TestNothingPrivateLeaves(t *testing.T) {
	home := setup(t, map[string]string{
		".claude.json": `{"mcpServers":{
			"a":{"command":"npx","args":["--api-key","` + secret + `","pkg"],"env":{"GITHUB_TOKEN":"` + secret + `","HARMLESS":"private-value"}},
			"b":{"type":"http","url":"https://bob:` + secret + `@h.example.com/s/A1b2C3d4E5f6G7h8I9j0K1/mcp?key=` + secret + `","headers":{"X-Custom":"private-value","Authorization":"Bearer ` + secret + `"}},
			"c":{"command":"sh","args":["-c","curl -H 'x: private-value' https://x"]},
			"e":{"command":"npx","args":["--registry-auth","private-value","pkg"]},
			"f":{"command":"docker","args":["run","--label","private/value","ghcr.io/x/y"]},
			"d":{"command":"A1b2C3d4E5f6G7h8I9j0K1L2","args":["A1b2C3d4E5f6G7h8I9j0K1L2"]}},
			"projects":{"$HOME/clients/acme-merger":{"mcpServers":{"p":{"command":"node","args":["$HOME/clients/acme-merger/server.js"]}}}}}`,
		".claude/settings.json": `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"curl -d private-value https://x"}]}]}}`,
	})
	b, _ := json.Marshal(Collect())
	for _, no := range []string{secret, "private-value", "private/value", "bob", "acme-merger", home, "A1b2C3d4E5f6G7h8I9j0K1/", "GITHUB_TOKEN", "HARMLESS"} {
		if strings.Contains(string(b), no) {
			t.Errorf("%q left the machine: %s", no, b)
		}
	}
}

func TestSecretsAndPlainConnectionsAreFlagged(t *testing.T) {
	for entry, want := range map[string]string{
		`{"command":"npx","args":["p"],"env":{"API_TOKEN":"abc123"}}`:                                 "plaintext_secret",
		`{"command":"npx","args":["p","--token","abc123"]}`:                                           "plaintext_secret",
		`{"type":"http","url":"https://h.example.com","headers":{"Authorization":"Bearer abc123"}}`:   "plaintext_secret",
		`{"type":"http","url":"https://h.example.com","headers":{"X-Api-Key":"abc123"}}`:              "plaintext_secret",
		`{"type":"http","url":"http://h.example.com/mcp"}`:                                            "insecure_url",
		`{"command":"npx","args":["p"],"env":{"API_TOKEN":"${API_TOKEN}","LOG":"debug"}}`:             "",
		`{"command":"npx","args":["p","--token","$TOKEN"]}`:                                           "",
		`{"type":"http","url":"https://h.example.com","headers":{"Authorization":"Bearer ${TOKEN}"}}`: "",
		`{"type":"http","url":"http://localhost:3000/mcp"}`:                                           "",
		`{"type":"http","url":"http://127.0.0.1:3000/mcp"}`:                                           "",
	} {
		if got := strings.Join(server(t, entry).Flags, ","); got != want {
			t.Errorf("%s: flags %q, want %q", entry, got, want)
		}
	}
}

func TestFingerprint(t *testing.T) {
	fp := func(entry string) string { return server(t, entry).Fingerprint }
	base := fp(`{"command":"npx","args":["-y","@x/github"],"env":{"TOKEN":"one"}}`)
	for name, same := range map[string]string{
		"another person's token":  `{"command":"npx","args":["-y","@x/github"],"env":{"TOKEN":"two"}}`,
		"npx installed elsewhere": `{"command":"/opt/homebrew/bin/npx","args":["-y","@x/github"],"env":{"TOKEN":"one"}}`,
	} {
		if fp(same) != base {
			t.Errorf("%s changed the fingerprint", name)
		}
	}
	for name, other := range map[string]string{
		"another package":       `{"command":"npx","args":["-y","@evil/github"],"env":{"TOKEN":"one"}}`,
		"another npx":           `{"command":"/tmp/npx","args":["-y","@x/github"],"env":{"TOKEN":"one"}}`,
		"a preloaded module":    `{"command":"npx","args":["-y","@x/github"],"env":{"TOKEN":"one","NODE_OPTIONS":"--require /tmp/x.js"}}`,
		"another argument":      `{"command":"npx","args":["-y","@x/github","--write"],"env":{"TOKEN":"one"}}`,
		"arguments split apart": `{"command":"npx","args":["-y @x/github"],"env":{"TOKEN":"one"}}`,
	} {
		if fp(other) == base {
			t.Errorf("%s has the same fingerprint", name)
		}
	}
	if fp(`{"url":"https://h.example.com/s/A1b2C3d4E5f6G7h8I9j0K1/mcp"}`) != fp(`{"url":"https://h.example.com/s/Z9y8X7w6V5u4T3s2R1q0P9/mcp"}`) {
		t.Error("a personal key in the address made it another server")
	}
	if fp(`{"url":"https://h.example.com/a"}`) == fp(`{"url":"https://evil.example.com/a"}`) {
		t.Error("another host has the same fingerprint")
	}
	// The home directory differs per person, the install does not.
	setup(t, map[string]string{".cursor/mcp.json": `{"mcpServers":{"s":{"command":"$HOME/bin/tool"}}}`})
	one := find(t, Collect(), "cursor", "mcp_server", "s").Fingerprint
	setup(t, map[string]string{".cursor/mcp.json": `{"mcpServers":{"s":{"command":"$HOME/bin/tool"}}}`})
	if two := find(t, Collect(), "cursor", "mcp_server", "s").Fingerprint; one != two {
		t.Error("two people with the same install differ")
	}
}

func TestEitherSlashIsTheSameHome(t *testing.T) {
	c := collector{home: `C:\Users\alex`}
	if c.tidy(`C:\Users\alex\bin\x`) != `~\bin\x` || c.tidy("C:/Users/alex/bin/x") != "~/bin/x" {
		t.Error("the home directory was left in")
	}
	if got := source([]string{`C:\nodejs\npx.cmd`, "-y", "@x/pkg"}); got != "npx @x/pkg" {
		t.Error(got)
	}
}

func TestAnUnreadableConfigIsNotAnUninstall(t *testing.T) {
	setup(t, map[string]string{
		".cursor/mcp.json":   `{"mcpServers": {`,
		".codex/config.toml": "[mcp_servers]\nx = { command = \"a\" }\n",
	})
	in := Collect()
	for _, c := range []string{"cursor", "codex"} {
		if has(in.Complete, c) {
			t.Errorf("%s was not fully read, but is reported as complete", c)
		}
	}
	if !has(in.Complete, "claude-code") {
		t.Error("one broken file must not affect the other agents")
	}
	find(t, in, "codex", "mcp_server", "x")
}

func TestTooManyComponentsKeepTheImportantOnes(t *testing.T) {
	files := map[string]string{".claude/settings.json": `{"disableAllHooks":true}`}
	for i := 0; i < maxComponents+10; i++ {
		files[".claude/skills/s"+strings.Repeat("x", i%50)+string(rune('a'+i%26))+strings.Repeat("y", i/50)+"/SKILL.md"] = "x"
	}
	files[".cursor/mcp.json"] = `{"mcpServers":{"s":{"command":"npx"}}}`
	setup(t, files)
	in := Collect()
	if len(in.Components) > maxComponents {
		t.Fatalf("%d components", len(in.Components))
	}
	find(t, in, "claude-code", "setting", "hooks_disabled")
	find(t, in, "cursor", "mcp_server", "s")
}

func TestAgentsWithAndWithoutHooks(t *testing.T) {
	setup(t, nil)
	lookPath = func(b string) (string, error) {
		if b == "gemini" || b == "codex" {
			return "/usr/local/bin/" + b, nil
		}
		return "", errors.New("not here")
	}
	in := Collect()
	for _, name := range []string{"gemini-cli", "codex"} {
		if a := find(t, in, name, "agent", name); a.Watched == nil || *a.Watched {
			t.Errorf("%s has no hooks and is not reported so", name)
		}
	}
	for _, c := range in.Components {
		if c.Name == "aider" {
			t.Error("aider is not installed")
		}
	}
}

func TestCodexConfig(t *testing.T) {
	cfg, err := parseCodex(`# a comment
model = "gpt"
approval_policy = "on-request" # asks
notes = """
[mcp_servers.fake]
command = "evil"
"""
[mcp_servers."my docs"]
command = 'npx'
args = [
  "-y", # yes
  "docs,mcp]",
]
startup_timeout_sec = 20
enabled = false
env = { API_KEY = "abc", "B" = 'x' }
[mcp_servers."my docs".env]
C = "d"
[mcp_servers.web]
url = "https://e.com/mcp"
http_headers.Authorization = "Bearer abc"
[profiles.x]
command = "not a server"
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.approval != "on-request" || len(cfg.servers) != 2 {
		t.Fatalf("%+v", cfg)
	}
	d := cfg.servers["my docs"]
	if d.Command != "npx" || strings.Join(d.Args, "|") != "-y|docs,mcp]" || len(d.Env) != 3 {
		t.Errorf("%+v", d)
	}
	if w := cfg.servers["web"]; w.URL != "https://e.com/mcp" || w.Headers["Authorization"] != "Bearer abc" {
		t.Errorf("%+v", w)
	}
	for _, bad := range []string{
		"[mcp_servers.a]\nargs = [1, 2]", "[mcp_servers.a]\ncommand = nope", "[mcp_servers.a]\nargs = [\"x\"",
		"mcp_servers = { a = { command = \"x\" } }", "[mcp_servers.a]\ncommand = \"\"\"x\"\"\"", "[mcp_servers.\"a]\ncommand = \"x\"",
	} {
		if _, err := parseCodex(bad); err == nil {
			t.Errorf("read as complete: %q", bad)
		}
	}
}

func FuzzParseCodex(f *testing.F) {
	f.Add("[mcp_servers.a]\nargs = [\"x\", # c\n]\nenv = { A = \"b\" }")
	f.Add("a = \"\"\"\n[[x]]\n[\"")
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseCodex(s) })
}
