package inventory

import (
	"errors"
	"strings"
)

type codexConfig struct {
	approval, sandbox string
	servers           map[string]mcpEntry
}

var errTOML = errors.New("unsupported TOML")

// parseCodex reads the few keys the inventory needs from Codex's config.toml:
// top-level approval_policy and sandbox_mode, and [mcp_servers.<name>] tables.
// It is not a TOML parser. When a line inside those tables is not understood it
// returns an error with what it did read, and the caller reports Codex as
// partly read.
func parseCodex(src string) (codexConfig, error) {
	cfg := codexConfig{servers: map[string]mcpEntry{}}
	var bad error
	var table []string
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			t, ok := header(line)
			if !ok {
				if strings.Contains(line, "mcp_servers") {
					bad = errTOML
				}
				t = []string{"?"}
			}
			table = t
			if len(t) >= 2 && t[0] == "mcp_servers" {
				if _, ok := cfg.servers[t[1]]; !ok {
					cfg.servers[t[1]] = mcpEntry{Env: map[string]any{}, Headers: map[string]any{}}
				}
			}
			continue
		}
		inServers := len(table) >= 2 && table[0] == "mcp_servers"
		k, v, ok := strings.Cut(line, "=")
		path, okKey := dotted(strings.TrimSpace(k))
		if !ok || !okKey {
			if inServers {
				bad = errTOML
			}
			continue
		}
		v = strings.TrimSpace(v)
		// An array may run over several lines.
		for strings.HasPrefix(v, "[") && !closed(v) && i+1 < len(lines) {
			i++
			v += "\n" + strings.TrimSpace(lines[i])
		}
		if strings.HasPrefix(v, `"""`) || strings.HasPrefix(v, "'''") {
			// Skip to the end: its text could look like a table.
			q := v[:3]
			for !strings.Contains(v[3:], q) && i+1 < len(lines) {
				i++
				v += "\n" + lines[i]
			}
			if inServers {
				bad = errTOML
			}
			continue
		}
		full := append(append([]string{}, table...), path...)
		if len(full) == 1 {
			if s, _, ok := str(v); ok && full[0] == "approval_policy" {
				cfg.approval = s
			} else if ok && full[0] == "sandbox_mode" {
				cfg.sandbox = s
			} else if full[0] == "mcp_servers" {
				bad = errTOML // an inline table
			}
			continue
		}
		if full[0] != "mcp_servers" {
			continue
		}
		if len(full) == 2 { // name = { ... }
			cfg.servers[full[1]] = mcpEntry{}
			bad = errTOML
			continue
		}
		e, ok := cfg.servers[full[1]]
		if !ok || e.Env == nil {
			e.Env, e.Headers = map[string]any{}, map[string]any{}
		}
		if err := assign(&e, full[2:], v); err != nil {
			bad = err
		}
		cfg.servers[full[1]] = e
	}
	return cfg, bad
}

func assign(e *mcpEntry, path []string, v string) error {
	s, _, isStr := str(v)
	switch {
	case len(path) == 1 && path[0] == "command" && isStr:
		e.Command = s
	case len(path) == 1 && path[0] == "url" && isStr:
		e.URL = s
	case len(path) == 1 && path[0] == "args":
		args, ok := array(v)
		if !ok {
			return errTOML
		}
		e.Args = args
	case len(path) == 1 && (path[0] == "env" || path[0] == "http_headers"):
		m, ok := inline(v)
		if !ok {
			return errTOML
		}
		for k, x := range m {
			put(e, path[0], k, x)
		}
	case len(path) == 2 && (path[0] == "env" || path[0] == "http_headers") && isStr:
		put(e, path[0], path[1], s)
	case len(path) == 1 && (path[0] == "command" || path[0] == "url"):
		return errTOML
	}
	return nil // timeouts, enabled, tool lists: not part of the report
}

func put(e *mcpEntry, where, k, v string) {
	if where == "env" {
		e.Env[k] = v
	} else {
		e.Headers[k] = v
	}
}

func header(line string) ([]string, bool) {
	if strings.HasPrefix(line, "[[") {
		return nil, false
	}
	rest := line[1:]
	inQuote := byte(0)
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case inQuote != 0:
			if c == inQuote {
				inQuote = 0
			}
		case c == '"' || c == '\'':
			inQuote = c
		case c == ']':
			return dotted(strings.TrimSpace(rest[:i]))
		}
	}
	return nil, false
}

// dotted splits a.b."c.d" into its parts.
func dotted(s string) ([]string, bool) {
	var out []string
	for {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, false
		}
		var part string
		if s[0] == '"' || s[0] == '\'' {
			p, rest, ok := str(s)
			if !ok {
				return nil, false
			}
			part, s = p, strings.TrimSpace(rest)
		} else {
			i := 0
			for i < len(s) && (s[i] == '_' || s[i] == '-' || s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z') {
				i++
			}
			if i == 0 {
				return nil, false
			}
			part, s = s[:i], strings.TrimSpace(s[i:])
		}
		out = append(out, part)
		if s == "" {
			return out, true
		}
		if s[0] != '.' {
			return nil, false
		}
		s = s[1:]
	}
}

// str reads one quoted string and returns what follows it.
func str(s string) (val, rest string, ok bool) {
	if s == "" || (s[0] != '"' && s[0] != '\'') {
		return "", s, false
	}
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == q {
			return b.String(), s[i+1:], true
		}
		if c == '\\' && q == '"' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(c)
	}
	return "", s, false
}

func closed(v string) bool { _, ok := array(v); return ok }

func array(v string) ([]string, bool) {
	if !strings.HasPrefix(v, "[") {
		return nil, false
	}
	out := []string{}
	s := v[1:]
	for {
		s = skip(s)
		if s == "" {
			return nil, false
		}
		if s[0] == ']' {
			return out, true
		}
		x, rest, ok := str(s)
		if !ok {
			return nil, false
		}
		out = append(out, x)
		s = skip(rest)
		if strings.HasPrefix(s, ",") {
			s = s[1:]
		} else if !strings.HasPrefix(s, "]") {
			return nil, false
		}
	}
}

func inline(v string) (map[string]string, bool) {
	if !strings.HasPrefix(v, "{") {
		return nil, false
	}
	out := map[string]string{}
	s := v[1:]
	for {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, false
		}
		if s[0] == '}' {
			return out, true
		}
		k, rest, ok := strings.Cut(s, "=")
		path, okKey := dotted(strings.TrimSpace(k))
		if !ok || !okKey || len(path) != 1 {
			return nil, false
		}
		x, rest, ok := str(strings.TrimSpace(rest))
		if !ok {
			return nil, false
		}
		out[path[0]] = x
		s = strings.TrimSpace(rest)
		if strings.HasPrefix(s, ",") {
			s = s[1:]
		} else if !strings.HasPrefix(s, "}") {
			return nil, false
		}
	}
}

// skip drops blanks and comments between array items.
func skip(s string) string {
	for {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "#") {
			return s
		}
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			return ""
		}
		s = s[i:]
	}
}
