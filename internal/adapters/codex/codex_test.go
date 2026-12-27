package codex

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/chinmayNayar/agentwatch-plugins/internal/event"
)

func decision(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("Render produced invalid JSON: %v (%s)", err, b)
	}
	hso, ok := out["hookSpecificOutput"].(map[string]any)
	if !ok {
		t.Fatalf("no hookSpecificOutput in %s", b)
	}
	return hso
}

// TestScrubDeniesInsteadOfSilentlySubstituting (item A6): Codex has no
// `ask`, so a scrub must not become a silent allow+updatedInput -- the agent
// would never have agreed to the substitution it cannot see. It must deny,
// with a reason that tells the agent what to do.
func TestScrubDeniesInsteadOfSilentlySubstituting(t *testing.T) {
	ev := &event.Event{Kind: event.PreTool, ToolName: "Bash", Class: event.ClassShell}
	v := event.Verdict{
		Decision:     event.Scrub,
		Reason:       "AgentWatch redacted secrets in Bash for build-agent",
		UpdatedInput: map[string]any{"command": "echo [REDACTED]"},
	}
	hso := decision(t, Render(ev, v))
	if hso["permissionDecision"] != "deny" {
		t.Fatalf("permissionDecision = %v, want deny", hso["permissionDecision"])
	}
	if _, ok := hso["updatedInput"]; ok {
		t.Fatal("updatedInput must not be sent: Codex would auto-apply it with no approval")
	}
	reason, _ := hso["permissionDecisionReason"].(string)
	if !strings.Contains(reason, "re-run without it") {
		t.Fatalf("permissionDecisionReason = %q, want it to tell the agent to re-run without the secret", reason)
	}
	if !strings.Contains(reason, "AgentWatch redacted secrets in Bash for build-agent") {
		t.Fatalf("permissionDecisionReason = %q, lost the server's own reason", reason)
	}
}

// TestScrubWithNoServerReasonStillDenies: a scrub reaching Render with no
// v.Reason set (shouldn't normally happen, but Render must never panic or
// silently allow) still denies with a usable message.
func TestScrubWithNoServerReasonStillDenies(t *testing.T) {
	ev := &event.Event{Kind: event.PreTool, ToolName: "Write", Class: event.ClassWrite}
	v := event.Verdict{Decision: event.Scrub, UpdatedInput: map[string]any{"content": "x"}}
	hso := decision(t, Render(ev, v))
	if hso["permissionDecision"] != "deny" {
		t.Fatalf("permissionDecision = %v, want deny", hso["permissionDecision"])
	}
	if hso["permissionDecisionReason"] == "" {
		t.Fatal("permissionDecisionReason must not be empty")
	}
}

// TestScrubWithNoSubstitutionKeepsTheOldReason: when policy's mergeScrub
// found nothing in the call's own input to substitute (e.g. an MCP read
// whose scrub is of the tool's output, not an argument it can name), Render
// already denied before this change -- that reason must not grow the new
// "re-run without it" suffix, which would be misleading (there is nothing in
// the call for the agent to remove).
func TestScrubWithNoSubstitutionKeepsTheOldReason(t *testing.T) {
	ev := &event.Event{Kind: event.PreTool, ToolName: "mcp__filesystem__read_file", Class: event.ClassMCP}
	v := event.Verdict{Decision: event.Scrub, Reason: "AgentWatch redacted secrets"}
	hso := decision(t, Render(ev, v))
	if hso["permissionDecision"] != "deny" {
		t.Fatalf("permissionDecision = %v, want deny", hso["permissionDecision"])
	}
	if hso["permissionDecisionReason"] != "AgentWatch redacted secrets" {
		t.Fatalf("permissionDecisionReason = %q, want it unchanged from the server's reason", hso["permissionDecisionReason"])
	}
}

// TestDenyAndHoldUnchanged: this PR only touches the Scrub branch.
func TestDenyAndHoldUnchanged(t *testing.T) {
	ev := &event.Event{Kind: event.PreTool, ToolName: "Bash", Class: event.ClassShell}
	for _, d := range []string{event.Deny, event.Hold} {
		v := event.Verdict{Decision: d, Reason: "nope"}
		hso := decision(t, Render(ev, v))
		if hso["permissionDecision"] != "deny" || hso["permissionDecisionReason"] != "nope" {
			t.Fatalf("%s: got %v", d, hso)
		}
	}
}

// TestNonPreToolEventsRenderNothing: Render only speaks for PreTool.
func TestNonPreToolEventsRenderNothing(t *testing.T) {
	ev := &event.Event{Kind: event.PostTool}
	if out := Render(ev, event.Verdict{Decision: event.Deny}); out != nil {
		t.Fatalf("expected nil, got %s", out)
	}
}
