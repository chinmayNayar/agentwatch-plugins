// Package inventory lists what is installed on this machine for the console's
// Devices page: coding agents, and per agent its MCP servers, plugins, skills,
// other hooks and settings that switch off safety.
//
// It reads the agents' own config files and reports names, versions, a short
// source ("npx @scope/pkg", "https://mcp.example.com") and a SHA-256
// fingerprint. A config file, an environment value, a header or a full command
// line never leaves this package. `agentwatch inventory` prints the exact report.
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/chinmayNayar/agentwatch-plugins/internal/adapters"
	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
	"github.com/chinmayNayar/agentwatch-plugins/internal/install"
	"github.com/chinmayNayar/agentwatch-plugins/internal/redact"
	"github.com/chinmayNayar/agentwatch-plugins/internal/state"
)

const (
	maxComponents = 300 // the API refuses more
	maxProjects   = 50
	maxFile       = 20 << 20
)

type collector struct {
	home string
	out  []client.Component
	// failed holds agents with a config file that exists and could not be
	// read: what is missing from the report is then not an uninstall.
	failed map[string]bool
}

// Collect builds the report.
func Collect() client.InventoryIn {
	c := &collector{home: config.UserHome(), failed: map[string]bool{}}
	c.agents()
	c.claude()
	c.cursor()
	c.codex()
	c.copilot()
	c.gemini()

	in := client.InventoryIn{Components: c.out, Complete: []string{}}
	sort.SliceStable(in.Components, func(i, j int) bool { return key(in.Components[i]) < key(in.Components[j]) })
	if len(in.Components) > maxComponents {
		in.Components = in.Components[:maxComponents]
		return in // cut short, so nothing counts as removed
	}
	for _, name := range reported {
		if !c.failed[name] {
			in.Complete = append(in.Complete, name)
		}
	}
	return in
}

// key orders the report. What matters most to a reviewer survives the cut.
func key(c client.Component) string {
	rank := map[string]string{"agent": "0", "setting": "1", "mcp_server": "2", "hook": "3", "plugin": "4", "skill": "5"}[c.Kind]
	return strings.Join([]string{rank, c.Client, c.Name, c.Scope}, "\x00")
}

func (c *collector) add(x client.Component) {
	x.Name = redact.Truncate(redact.String(strings.TrimSpace(x.Name)), 100)
	if x.Name == "" {
		return
	}
	if x.Scope == "" {
		x.Scope = "user"
	}
	c.out = append(c.out, x)
}

// ---- agents -------------------------------------------------------------------

type agent struct {
	name  string
	bins  []string
	apps  []string // macOS bundles
	files []string // a file only a used install has, relative to home
}

// Agents AgentWatch has no hooks for yet are listed too: nobody can decide
// about an agent they do not know is there.
var agents = []agent{
	{name: "claude-code", bins: []string{"claude"}, files: []string{".claude.json"}},
	{name: "cursor", bins: []string{"cursor", "cursor-agent"}, apps: []string{"Cursor.app"}},
	{name: "codex", bins: []string{"codex"}, files: []string{".codex/config.toml"}},
	{name: "copilot", bins: []string{"copilot"}, files: []string{".copilot/mcp-config.json"}},
	{name: "gemini-cli", bins: []string{"gemini"}},
	{name: "windsurf", bins: []string{"windsurf"}, apps: []string{"Windsurf.app"}},
	{name: "opencode", bins: []string{"opencode"}},
	{name: "aider", bins: []string{"aider"}},
	{name: "goose", bins: []string{"goose"}},
}

var reported = func() []string {
	var out []string
	for _, a := range agents {
		out = append(out, a.name)
	}
	return out
}()

func (c *collector) agents() {
	for _, a := range agents {
		if !c.installed(a) {
			continue
		}
		w := watched(a.name)
		c.add(client.Component{Client: a.name, Kind: "agent", Name: a.name, Watched: &w})
	}
}

func (c *collector) installed(a agent) bool {
	for _, b := range a.bins {
		if _, err := lookPath(b); err == nil {
			return true
		}
	}
	for _, f := range a.files {
		if exists(filepath.Join(c.home, f)) {
			return true
		}
	}
	if runtime.GOOS == "darwin" {
		for _, app := range a.apps {
			if exists(filepath.Join(applications, app)) || exists(filepath.Join(c.home, "Applications", app)) {
				return true
			}
		}
	}
	return false
}

// Replaced in tests, so the machine running them does not matter.
var (
	lookPath     = exec.LookPath
	applications = "/Applications"
)

// watched: hooks are in place, or this agent ran through them in the last day
// (a plugin or an admin-managed install puts them elsewhere).
func watched(name string) bool {
	if !adapters.Known(name) {
		return false
	}
	if install.Check(name).HooksOK {
		return true
	}
	for _, active := range state.ActiveAgents(24 * time.Hour) {
		if active == name || strings.HasPrefix(active, name+"@") {
			return true
		}
	}
	if name == "claude-code" {
		b, err := os.ReadFile(filepath.Join(config.UserHome(), ".claude", "plugins", "installed_plugins.json"))
		return err == nil && strings.Contains(string(b), `"agentwatch@`)
	}
	return false
}

// ---- per agent ----------------------------------------------------------------

type mcpEntry struct {
	Type    string         `json:"type"`
	Command string         `json:"command"`
	Args    []string       `json:"args"`
	Env     map[string]any `json:"env"`
	URL     string         `json:"url"`
	HTTPURL string         `json:"httpUrl"` // Gemini CLI
	Headers map[string]any `json:"headers"`
}

func (c *collector) claude() {
	const name = "claude-code"
	var main struct {
		MCP      map[string]json.RawMessage `json:"mcpServers"`
		Projects map[string]struct {
			MCP map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	c.readJSON(name, filepath.Join(c.home, ".claude.json"), &main)
	c.servers(name, "user", main.MCP)

	paths := make([]string, 0, len(main.Projects))
	for p := range main.Projects {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) > maxProjects {
		paths = paths[:maxProjects]
		c.failed[name] = true
	}
	for _, p := range paths {
		id := state.Hash(p)
		if len(id) > 8 {
			id = id[:8]
		}
		c.servers(name, "local:"+id, main.Projects[p].MCP)
		var proj struct {
			MCP map[string]json.RawMessage `json:"mcpServers"`
		}
		c.readJSON(name, filepath.Join(p, ".mcp.json"), &proj)
		c.servers(name, "project:"+id, proj.MCP)
	}

	c.claudeSettings("user", filepath.Join(c.home, ".claude", "settings.json"))
	if dir := managedDir(); dir != "" {
		c.claudeSettings("managed", filepath.Join(dir, "managed-settings.json"))
		var managed struct {
			MCP map[string]json.RawMessage `json:"mcpServers"`
		}
		c.readJSON(name, filepath.Join(dir, "managed-mcp.json"), &managed)
		c.servers(name, "managed", managed.MCP)
	}

	var plugins struct {
		Plugins map[string][]struct {
			Scope   string `json:"scope"`
			Version string `json:"version"`
			Commit  string `json:"gitCommitSha"`
		} `json:"plugins"`
	}
	c.readJSON(name, filepath.Join(c.home, ".claude", "plugins", "installed_plugins.json"), &plugins)
	for n, installs := range plugins.Plugins {
		if len(installs) == 0 {
			continue
		}
		x := client.Component{Client: name, Kind: "plugin", Name: n, Version: redact.Truncate(installs[0].Version, 40)}
		if installs[0].Commit != "" {
			x.Fingerprint = sum("plugin", n, installs[0].Commit)
		}
		c.add(x)
	}
	c.skills(name, filepath.Join(c.home, ".claude", "skills"))
}

func (c *collector) claudeSettings(scope, path string) {
	const name = "claude-code"
	var s struct {
		Permissions struct {
			DefaultMode string `json:"defaultMode"`
		} `json:"permissions"`
		AllProjectMCP bool `json:"enableAllProjectMcpServers"`
		NoHooks       bool `json:"disableAllHooks"`
		Hooks         map[string][]struct {
			Hooks []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				URL     string `json:"url"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	c.readJSON(name, path, &s)
	c.setting(name, scope, "bypass_permissions", s.Permissions.DefaultMode == "bypassPermissions")
	c.setting(name, scope, "project_mcp_auto_approved", s.AllProjectMCP)
	c.setting(name, scope, "hooks_disabled", s.NoHooks)
	seen := map[string]bool{}
	for event, groups := range s.Hooks {
		for _, g := range groups {
			for _, h := range g.Hooks {
				if strings.Contains(h.Command, "agentwatch") {
					continue // ours: the agent's `watched` says so
				}
				src := source(strings.Fields(h.Command))
				if h.URL != "" {
					src = host(h.URL)
				}
				if src == "" {
					src = h.Type
				}
				n := event + ": " + src
				if seen[n] {
					continue
				}
				seen[n] = true
				c.add(client.Component{Client: name, Kind: "hook", Name: n, Scope: scope,
					Fingerprint: sum("hook", event, c.tidy(redact.String(h.Command)), cleanURL(h.URL))})
			}
		}
	}
}

func (c *collector) cursor() {
	c.mcpFile("cursor", filepath.Join(c.home, ".cursor", "mcp.json"))
}

func (c *collector) copilot() {
	dir := os.Getenv("COPILOT_HOME")
	if dir == "" {
		dir = filepath.Join(c.home, ".copilot")
	}
	c.mcpFile("copilot", filepath.Join(dir, "mcp-config.json"))
}

func (c *collector) gemini() {
	c.mcpFile("gemini-cli", filepath.Join(c.home, ".gemini", "settings.json"))
}

func (c *collector) codex() {
	const name = "codex"
	dir := os.Getenv("CODEX_HOME")
	if dir == "" {
		dir = filepath.Join(c.home, ".codex")
	}
	b, ok := c.read(name, filepath.Join(dir, "config.toml"))
	if !ok {
		return
	}
	cfg, err := parseCodex(string(b))
	if err != nil {
		c.failed[name] = true
	}
	c.setting(name, "user", "bypass_permissions", cfg.approval == "never" && cfg.sandbox == "danger-full-access")
	for n, e := range cfg.servers {
		c.server(name, "user", n, e)
	}
}

func (c *collector) mcpFile(name, path string) {
	var f struct {
		MCP map[string]json.RawMessage `json:"mcpServers"`
	}
	c.readJSON(name, path, &f)
	c.servers(name, "user", f.MCP)
}

func (c *collector) servers(name, scope string, m map[string]json.RawMessage) {
	for n, raw := range m {
		var e mcpEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			// Still there, even if its entry has a shape we do not know.
			c.add(client.Component{Client: name, Kind: "mcp_server", Name: n, Scope: scope})
			continue
		}
		c.server(name, scope, n, e)
	}
}

func (c *collector) server(name, scope, n string, e mcpEntry) {
	x := client.Component{Client: name, Kind: "mcp_server", Name: n, Scope: scope}
	if u := firstOf(e.URL, e.HTTPURL); u != "" {
		x.Transport = firstOf(e.Type, "http")
		x.Source = host(u)
		x.Fingerprint = sum("url", cleanURL(u))
		if insecure(u) {
			x.Flags = append(x.Flags, "insecure_url")
		}
	} else if e.Command != "" {
		x.Transport = "stdio"
		words := append([]string{e.Command}, e.Args...)
		x.Source = source(words)
		parts := []string{"stdio", c.program(e.Command)}
		for _, a := range redactArgs(e.Args) {
			parts = append(parts, c.tidy(a))
		}
		// Which variables are set, never their values.
		parts = append(append(parts, "env"), sortedKeys(e.Env)...)
		x.Fingerprint = sum(parts...)
	}
	if hasSecret(e) {
		x.Flags = append(x.Flags, "plaintext_secret")
	}
	c.add(x)
}

func (c *collector) skills(name, dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			c.failed[name] = true
		}
		return
	}
	for _, d := range entries {
		if b, ok := c.read(name, filepath.Join(dir, d.Name(), "SKILL.md")); ok {
			h := sha256.Sum256(b)
			c.add(client.Component{Client: name, Kind: "skill", Name: d.Name(), Fingerprint: hex.EncodeToString(h[:])})
		}
	}
}

func (c *collector) setting(name, scope, setting string, on bool) {
	if on {
		c.add(client.Component{Client: name, Kind: "setting", Name: setting, Scope: scope})
	}
}

// ---- files ---------------------------------------------------------------------

func (c *collector) read(name, path string) ([]byte, bool) {
	st, err := os.Stat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			c.failed[name] = true
		}
		return nil, false
	}
	if !st.Mode().IsRegular() || st.Size() > maxFile {
		c.failed[name] = true
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		c.failed[name] = true
		return nil, false
	}
	return b, true
}

func (c *collector) readJSON(name, path string, into any) {
	b, ok := c.read(name, path)
	if !ok || len(strings.TrimSpace(string(b))) == 0 {
		return
	}
	// A field with an unexpected type leaves the rest decoded, but what it
	// held is unknown.
	if err := json.Unmarshal(b, into); err != nil {
		c.failed[name] = true
	}
}

func managedDir() string {
	if d := os.Getenv("AGENTWATCH_USER_HOME"); d != "" { // tests
		return filepath.Join(d, "managed")
	}
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "windows":
		return `C:\Program Files\ClaudeCode`
	}
	return "/etc/claude-code"
}

// ---- what a component is, without its secrets -------------------------------------

func sum(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

// tidy makes the same install look the same for two people. A Windows config
// may write the home directory with either slash.
func (c *collector) tidy(s string) string {
	for _, h := range []string{c.home, strings.ReplaceAll(c.home, `\`, "/")} {
		s = strings.ReplaceAll(s, h, "~")
	}
	return s
}

var systemBins = map[string]bool{"/bin": true, "/usr/bin": true, "/usr/local/bin": true, "/opt/homebrew/bin": true}

// program: /usr/local/bin/npx and /opt/homebrew/bin/npx are the same npx;
// /tmp/npx is not.
func (c *collector) program(cmd string) string {
	if systemBins[path.Dir(cmd)] {
		return path.Base(cmd)
	}
	return c.tidy(redact.String(cmd))
}

// redactArgs also hides the value after a secret-named flag, which
// redact.String only sees when both are in one string.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	hide := false
	for i, a := range args {
		switch {
		case hide:
			out[i] = redact.Placeholder("field")
		case strings.Contains(a, "://"):
			out[i] = cleanURL(redact.String(a))
		default:
			out[i] = redact.String(a)
		}
		hide = strings.HasPrefix(a, "-") && !strings.Contains(a, "=") && redact.SensitiveKey(a)
	}
	return out
}

var (
	image    = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]*(?::\d+)?(?:/[a-z0-9._\-]+)+(?::[\w.\-]+)?(?:@sha256:[0-9a-f]+)?$`)
	readable = regexp.MustCompile(`^@?[A-Za-z][\w.\-]*(?:/[\w.\-]+)*(?:@[\w.\-^~]+)?$`)

	// Programs whose first real argument names what they run.
	launchers = set("npx", "npm", "pnpm", "yarn", "bun", "bunx", "node", "deno", "tsx", "uv", "uvx", "pipx",
		"python", "python3", "ruby", "bash", "sh", "zsh", "pwsh", "powershell", "docker", "podman")
	// Words between the program and that argument that take no value.
	between = set("-y", "--yes", "-q", "--quiet", "-u", "-m", "-i", "-t", "-it", "-d", "--rm", "--init",
		"run", "exec", "dlx", "x", "tool", "-File")
	// Docker options whose value is skipped with them.
	valued = set("-e", "--env", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--env-file")
)

func set(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

// source is the short text a reviewer sees: the program and what it runs.
// It stops at the first option it does not know: what follows could be a value.
func source(words []string) string {
	if len(words) == 0 {
		return ""
	}
	prog := strings.TrimSuffix(strings.TrimSuffix(base(words[0]), ".exe"), ".cmd")
	if !readable.MatchString(prog) || opaque(prog) {
		return ""
	}
	if !launchers[prog] {
		return prog
	}
	container := prog == "docker" || prog == "podman"
	args := redactArgs(words[1:])
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case between[a]:
			continue
		case container && valued[a]:
			i++
			continue
		case strings.HasPrefix(a, "-"):
			return prog
		case container && !image.MatchString(a):
			return prog
		case container:
			return prog + " " + a
		}
		if filepath.IsAbs(a) || strings.HasPrefix(a, ".") || strings.HasPrefix(a, "~") || strings.Contains(a, `\`) {
			a = base(a)
		}
		if !readable.MatchString(a) || opaque(a) {
			return prog
		}
		return redact.Truncate(prog+" "+a, 200)
	}
	return prog
}

func base(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// opaque: long, mixed and without separators, so more likely a key than a name.
func opaque(s string) bool {
	run, digit := 0, false
	for _, r := range s {
		if strings.ContainsRune("-_./@:", r) {
			run, digit = 0, false
			continue
		}
		run++
		digit = digit || (r >= '0' && r <= '9')
		if run >= 20 && digit {
			return true
		}
	}
	return false
}

func host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// cleanURL is what the fingerprint covers: hosted servers often put a personal
// key in the path or query, and two people's URLs are still the same server.
func cleanURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if opaque(s) {
			segs[i] = "*"
		}
	}
	return u.Scheme + "://" + strings.ToLower(u.Host) + strings.Join(segs, "/")
}

func insecure(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "ws") {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return h != "localhost" && !(ip != nil && ip.IsLoopback())
}

var reference = regexp.MustCompile(`^(?:Bearer |Basic |token )?\$(?:\{[^}]+\}|\w+)$`)

// hasSecret: a secret written out in the config, not a reference to one.
func hasSecret(e mcpEntry) bool {
	literal := func(k, v string) bool {
		v = strings.TrimSpace(v)
		if v == "" || reference.MatchString(v) {
			return false
		}
		return redact.SensitiveKey(k) || redact.String(v) != v
	}
	for _, m := range []map[string]any{e.Env, e.Headers} {
		for k, v := range m {
			if s, ok := v.(string); ok && literal(k, s) {
				return true
			}
		}
	}
	for i, a := range redactArgs(e.Args) {
		if strings.Contains(a, "[REDACTED:") && !strings.Contains(e.Args[i], "$") {
			return true
		}
	}
	u := firstOf(e.URL, e.HTTPURL)
	return u != "" && redact.String(u) != u && !strings.Contains(u, "$")
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
