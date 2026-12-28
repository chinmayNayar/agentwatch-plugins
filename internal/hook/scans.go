package hook

import (
	"io"
	"os"
	"strings"

	"github.com/chinmayNayar/agentwatch-plugins/internal/event"
	"github.com/chinmayNayar/agentwatch-plugins/internal/install"
	"github.com/chinmayNayar/agentwatch-plugins/internal/policy"
	"github.com/chinmayNayar/agentwatch-plugins/internal/redact"
	"github.com/chinmayNayar/agentwatch-plugins/internal/scan"
)

// On-device content checks. Each one reads text that never leaves the
// machine (a prompt, a tool result, an instruction file) and reports only
// names: which secret formats, which markers. The text itself is sent only
// when content capture is on, exactly as before.

// instructionFileMax is how much of an instruction file is read.
const instructionFileMax = 256 << 10

type promptResult struct {
	Kinds   []string
	Verdict event.Verdict
}

// promptScan looks for secrets in the prompt. In enforce mode, on a client
// that honours it, the prompt is blocked before the model sees it; in dry_run
// it is recorded as "would have blocked".
func (e *engine) promptScan() promptResult {
	ev := e.ev
	kinds := redact.Kinds(ev.Prompt)
	if len(kinds) == 0 {
		return promptResult{}
	}
	v := event.Verdict{Decision: event.Deny, Source: event.SrcLocalScan,
		Reason: "AgentWatch: this prompt contains what looks like a secret (" + strings.Join(kinds, ", ") +
			"). Remove it, or use a secret manager, and send the prompt again."}
	final, _ := policy.ApplyMode(e.cfg, v)
	blocked := final.Blocks() && ev.CanBlock
	e.securityEvent("prompt_secret_detected", map[string]any{"kinds": kinds, "blocked": blocked,
		"mode": e.cfg.Mode, "summary": "a prompt held a secret-looking value; the value was not sent"})
	if !blocked {
		return promptResult{Kinds: kinds}
	}
	return promptResult{Kinds: kinds, Verdict: final}
}

// instructionsLoaded scans a CLAUDE.md, rule or memory file as Claude Code
// loads it. The event cannot block, so this only reports.
func (e *engine) instructionsLoaded() {
	ev := e.ev
	text := readCapped(ev.Path, instructionFileMax)
	if text == "" {
		return
	}
	markers := scan.Injection(text)
	kinds := redact.Kinds(text)
	if len(markers) == 0 && len(kinds) == 0 {
		return
	}
	e.securityEvent("instructions_suspicious", map[string]any{"path": redact.String(ev.Path),
		"memory_type": ev.MemoryType, "load_reason": ev.LoadReason, "markers": markers, "secret_kinds": kinds,
		"summary": "an instruction file the agent loaded holds hidden-instruction markers or a secret"})
}

// configChange reacts to a settings file changing during a session. When
// AgentWatch's hooks were removed or all hooks were switched off, enforce mode
// refuses the reload (the session keeps its current hooks) and both modes
// report it. Claude Code does not let a hook block a managed-policy change.
func (e *engine) configChange() event.Verdict {
	ev := e.ev
	found := install.Tampered(ev.Client, ev.Path)
	if len(found) == 0 {
		return event.Verdict{Decision: event.NoDecision}
	}
	block := false
	for _, f := range found {
		if f == install.TamperHooksRemoved || f == install.TamperDisableAll || f == install.TamperUnreadableFile {
			block = true
		}
	}
	v := event.Verdict{Decision: event.NoDecision}
	if block {
		v = event.Verdict{Decision: event.Deny, Source: event.SrcLocalScan,
			Reason: "AgentWatch: this settings change removes or switches off AgentWatch's hooks. " +
				"The reload is refused for this session; run `agentwatch doctor` to see what changed."}
		v, _ = policy.ApplyMode(e.cfg, v)
	}
	e.securityEvent("hooks_config_tampered", map[string]any{"source": ev.ConfigSource,
		"path": redact.String(ev.Path), "findings": found, "reload_refused": v.Blocks() && ev.CanBlock,
		"summary": "a settings file changed in a way that weakens AgentWatch"})
	return v
}

func readCapped(path string, n int64) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return string(b)
}
