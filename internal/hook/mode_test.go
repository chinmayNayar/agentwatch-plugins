package hook

import (
	"testing"
	"time"

	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
	"github.com/chinmayNayar/agentwatch-plugins/internal/state"
)

// WS1.3: the hook applies the mode the server sets, not only the local one.

func denyAll(map[string]any) (int, any) {
	return 200, map[string]any{"decision": "deny", "reasons": []string{"policy"}, "display_reason": "AgentWatch blocked it"}
}

func TestLockedEnforcePassportBlocksWhenLocalIsDryRun(t *testing.T) {
	f := newFakeAPI(t)
	sandbox(t, f.srv.URL, "dry_run", "fail_open")
	f.policy["policy_mode"] = "enforce"
	f.policy["enforce_mode"] = "fail_open"
	f.policy["mode_lock"] = true
	f.preflight = denyAll
	args, payload := chaosPayload("claude-code")
	invoke(t, args, payload) // first call fetches and caches the passport
	out, code := invoke(t, args, payload)
	if code != 0 || !blocked(t, "claude-code", out) {
		t.Fatalf("locked enforce passport must block; code=%d out=%s", code, out)
	}
	ms := state.LoadModeStates()
	m, ok := ms[config.Load().AgentName("claude-code")]
	if !ok || m.EffectiveMode != "enforce" || !m.LocalOverrideAttempted || m.ModeSource != "server passport (locked)" {
		t.Fatalf("mode state not recorded for the heartbeat: %+v", ms)
	}
}

func TestPassportFromAnOldServerDoesNotChangeTheMode(t *testing.T) {
	f := newFakeAPI(t) // no mode_lock field: a platform without WS1.3
	sandbox(t, f.srv.URL, "dry_run", "fail_open")
	f.policy["policy_mode"] = "enforce"
	f.preflight = denyAll
	args, payload := chaosPayload("claude-code")
	invoke(t, args, payload)
	out, _ := invoke(t, args, payload)
	if blocked(t, "claude-code", out) {
		t.Fatalf("dry_run must not block when the server has no say: %s", out)
	}
}

func TestOfflineWithPersistedLockedEnforceFailClosedDenies(t *testing.T) {
	f := newFakeAPI(t)
	sandbox(t, f.srv.URL, "dry_run", "fail_open")
	agent := config.Load().AgentName("claude-code")
	lock := true
	state.SavePolicy(&client.Policy{AgentName: agent, PolicyMode: "enforce", EnforceMode: "fail_closed", ModeLock: &lock,
		AllowedTools: []string{"*"}, FetchedAt: time.Now().Add(-time.Hour).UnixMilli()})
	f.srv.Close() // the API is gone
	args, payload := chaosPayload("claude-code")
	out, code := invoke(t, args, payload)
	if code != 0 || !blocked(t, "claude-code", out) {
		t.Fatalf("offline, locked enforce+fail_closed must deny; out=%s", out)
	}
}
