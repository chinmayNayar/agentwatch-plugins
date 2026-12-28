// Package localrules applies signed rules from the server when preflight
// cannot answer (WS1.4): reading secret files, writing a denied path by any
// route (editor, Bash, MCP) and a few destructive shell patterns are refused
// even with the API down.
//
// The server sends {kid, payload, sig}: payload is the exact signed JSON text
// {"kid":..,"rules":..}, verified with Ed25519 against keys pinned at build
// time, and parsed only after it verifies.
package localrules

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/chinmayNayar/agentwatch-plugins/internal/event"
	"github.com/chinmayNayar/agentwatch-plugins/internal/selfprotect"
)

// TrustedKeys is "kid:base64pub[,kid:base64pub]", set at release build time:
//
//	-ldflags "-X github.com/chinmayNayar/agentwatch-plugins/internal/localrules.TrustedKeys=..."
//
// Empty: no rules are trusted and the sensor behaves as before.
var TrustedKeys = ""

// Bundle is what the passport carries.
type Bundle struct {
	KID     string `json:"kid"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// Rules is the verified content.
type Rules struct {
	Version         int      `json:"version"`
	SecretReadPaths []string `json:"secret_read_paths"`
	// WriteDenyPaths (item A2): a path glob here is refused however the
	// agent tries to write it -- Edit/Write, a Bash command (>, >>, tee,
	// sed -i, cp, mv, find -delete/-exec, xargs, an interpreter one-liner:
	// the same resolution self-protection uses) or an MCP tool naming it.
	// Closes "editor write blocked, so the agent used the shell instead".
	WriteDenyPaths []string `json:"write_deny_paths"`
	ShellDeny      []string `json:"shell_deny"`
	MCP            struct {
		Deny []string `json:"deny"`
	} `json:"mcp"`

	shell     []*regexp.Regexp
	paths     []*regexp.Regexp
	writeDeny []*regexp.Regexp
}

var ErrUntrusted = errors.New("local rules: no trusted key for this bundle")

// Verify checks the signature against the trusted keys and parses the rules.
func Verify(b *Bundle, trusted string) (*Rules, error) {
	if b == nil || b.Payload == "" {
		return nil, errors.New("local rules: empty bundle")
	}
	pub, ok := keyFor(trusted, b.KID)
	if !ok {
		return nil, ErrUntrusted
	}
	sig, err := base64.StdEncoding.DecodeString(b.Sig)
	if err != nil || !ed25519.Verify(pub, []byte(b.Payload), sig) {
		return nil, errors.New("local rules: signature does not verify")
	}
	var inner struct {
		KID   string `json:"kid"`
		Rules Rules  `json:"rules"`
	}
	if err := json.Unmarshal([]byte(b.Payload), &inner); err != nil {
		return nil, fmt.Errorf("local rules: %w", err)
	}
	if inner.KID != b.KID {
		return nil, errors.New("local rules: key id mismatch")
	}
	r := inner.Rules
	for _, p := range r.ShellDeny {
		if rx, err := regexp.Compile("(?i)" + p); err == nil {
			r.shell = append(r.shell, rx)
		}
	}
	return &r, nil
}

func keyFor(trusted, kid string) (ed25519.PublicKey, bool) {
	for _, item := range strings.Split(trusted, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), ":")
		if !ok || k != kid {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, false
		}
		return ed25519.PublicKey(raw), true
	}
	return nil, false
}

// Match returns a reason when the call breaks a rule, "" otherwise.
func (r *Rules) Match(ev *event.Event, home string) string {
	if r == nil {
		return ""
	}
	if hit := r.writeDenyHit(ev, home); hit != "" {
		return "AgentWatch could not be reached, and this call would write " + hit + ", which a rule blocks without a server check"
	}
	if ev.Class == event.ClassShell || ev.Command != "" {
		for _, rx := range r.shell {
			if rx.MatchString(ev.Command) {
				return "AgentWatch could not be reached, and this command matches a rule that blocks it without a server check"
			}
		}
		for _, tok := range strings.Fields(ev.Command) {
			if r.secretPath(strings.Trim(tok, `"'`), ev.Cwd, home) {
				return "AgentWatch could not be reached, and this command touches a secret file"
			}
		}
	}
	if ev.Path != "" && r.secretPath(ev.Path, ev.Cwd, home) {
		return "AgentWatch could not be reached, and this call touches a secret file"
	}
	if ev.MCPServer != "" {
		for _, d := range r.MCP.Deny {
			if strings.EqualFold(d, ev.MCPServer) {
				return "AgentWatch could not be reached, and this MCP server is blocked"
			}
		}
	}
	return ""
}

func (r *Rules) secretPath(p, cwd, home string) bool {
	if p == "" || strings.HasPrefix(p, "-") {
		return false
	}
	if r.paths == nil {
		for _, g := range r.SecretReadPaths {
			r.paths = append(r.paths, globRegexp(expand(g, home)))
		}
	}
	p = expand(p, home)
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	p = filepath.ToSlash(filepath.Clean(p))
	for _, rx := range r.paths {
		if rx.MatchString(p) {
			return true
		}
	}
	return false
}

// writeDenyHit returns the path a rule blocks, or "" -- whichever way the
// event would write it: the editor's own Path, every target
// selfprotect.WriteTargets resolves from a shell command (so >, >>, tee,
// sed -i, cp, mv, find and the rest count, not just a bare Edit/Write), or
// an MCP tool naming the path directly.
func (r *Rules) writeDenyHit(ev *event.Event, home string) string {
	if len(r.WriteDenyPaths) == 0 {
		return ""
	}
	if r.writeDeny == nil {
		for _, g := range r.WriteDenyPaths {
			r.writeDeny = append(r.writeDeny, globRegexp(expand(g, home)))
		}
	}
	for _, p := range selfprotect.WriteTargets(ev, home) {
		p = filepath.ToSlash(filepath.Clean(p))
		for _, rx := range r.writeDeny {
			if rx.MatchString(p) {
				return p
			}
		}
	}
	return ""
}

func expand(p, home string) string {
	switch {
	case p == "~":
		return home
	case strings.HasPrefix(p, "~/"):
		return home + p[1:]
	case strings.HasPrefix(p, "$HOME/"):
		return home + p[5:]
	}
	return p
}

// globRegexp: ** = any path, * = one segment, matched case-insensitively.
func globRegexp(g string) *regexp.Regexp {
	g = filepath.ToSlash(g)
	var b strings.Builder
	b.WriteString("(?i)^")
	if strings.HasPrefix(g, "**/") {
		b.WriteString("(?:.*/)?")
		g = g[3:]
	}
	for i := 0; i < len(g); i++ {
		switch c := g[i]; {
		case c == '*' && i+1 < len(g) && g[i+1] == '*':
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}
