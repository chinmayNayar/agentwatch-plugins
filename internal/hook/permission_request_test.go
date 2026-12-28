package hook

import (
	"encoding/json"
	"strings"
	"testing"
)

// Claude Code's PermissionRequest hook (docs/research/claude-code.md,
// code.claude.com/docs/en/hooks) fires right before Claude Code shows its
// own permission prompt to the user — distinct from PreToolUse, which is
// AgentWatch's own check and runs earlier. AgentWatch was never registered
// for this event (internal/install/install.go's claudeEvents), so every
// "the user was asked whether to allow X" moment was invisible to the audit
// trail, including the common case where the user approves: PreToolUse
// covers only the calls AgentWatch itself denies, holds or asks about, not
// every one Claude Code's own permission system asks the human about.

func permissionRequestPayload(sessionID, toolName string, toolInput map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"session_id": sessionID, "hook_event_name": "PermissionRequest",
		"cwd": "/tmp", "tool_name": toolName, "tool_input": toolInput})
	return b
}

// ingestRecords returns the "ingest" (telemetry) records whose event_type
// matches typ. events() in scans_test.go covers "event" (security event)
// records; this is the report() side.
func ingestRecords(t *testing.T, typ string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range spooled(t) {
		if r["type"] != "ingest" {
			continue
		}
		body, ok := r["body"].(map[string]any)
		if !ok || body["event_type"] != typ {
			continue
		}
		out = append(out, body)
	}
	return out
}

func TestPermissionRequestIsReported(t *testing.T) {
	api := newFakeAPI(t)
	sandbox(t, api.srv.URL, "enforce", "fail_open")
	out, code := invoke(t, []string{"claude-code"},
		permissionRequestPayload("pr1", "Bash", map[string]any{"command": "rm -rf /tmp/scratch"}))

	if code != 0 || strings.TrimSpace(out) != "" {
		t.Fatalf("PermissionRequest cannot block; printing anything is wrong: code %d out %q", code, out)
	}
	recs := ingestRecords(t, "permission_requested")
	if len(recs) != 1 {
		t.Fatalf("want one permission_requested report, got %d: %v", len(recs), recs)
	}
	if recs[0]["tool_name"] != "Bash" {
		t.Fatalf("tool_name missing or wrong: %v", recs[0]["tool_name"])
	}
	in, _ := recs[0]["input_data"].(map[string]any)
	if in == nil || in["command"] != "rm -rf /tmp/scratch" {
		t.Fatalf("command missing from the report: %v", recs[0]["input_data"])
	}
}

func TestPermissionRequestInDryRunIsAlsoJustReported(t *testing.T) {
	// Nothing about this event is ever enforced one way or the other — it
	// is pure telemetry about a decision Claude Code's own UI is about to
	// make, so dry_run and enforce behave identically.
	api := newFakeAPI(t)
	sandbox(t, api.srv.URL, "dry_run", "fail_open")
	out, code := invoke(t, []string{"claude-code"},
		permissionRequestPayload("pr2", "Write", map[string]any{"file_path": "/tmp/x"}))

	if code != 0 || strings.TrimSpace(out) != "" {
		t.Fatalf("code %d out %q", code, out)
	}
	if len(ingestRecords(t, "permission_requested")) != 1 {
		t.Fatal("dry_run must still report the request")
	}
}
