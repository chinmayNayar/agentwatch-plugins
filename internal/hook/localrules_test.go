package hook

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
	"github.com/chinmayNayar/agentwatch-plugins/internal/localrules"
	"github.com/chinmayNayar/agentwatch-plugins/internal/state"
)

// WS1.4: with preflight down, signed local rules still refuse the obvious.

func rulesFixture(t *testing.T) (string, localrules.Bundle) {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "testdata", "localrules", "signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		TrustedKey string            `json:"trusted_key"`
		Bundle     localrules.Bundle `json:"bundle"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.TrustedKey, f.Bundle
}

type shellCall struct {
	args    []string
	payload []byte
}

func sh(cmd string) shellCall {
	a, p := shellPayload(cmd)
	return shellCall{a, p}
}

func shellPayload(cmd string) ([]string, []byte) {
	return []string{"claude-code"}, mustJSON(map[string]any{"hook_event_name": "PreToolUse", "session_id": "s1",
		"tool_name": "Bash", "tool_use_id": "u1", "cwd": "/tmp/p", "tool_input": map[string]any{"command": cmd}})
}

func offlineWithRules(t *testing.T, bundle localrules.Bundle, trusted string) {
	t.Helper()
	f := newFakeAPI(t)
	f.preflight = func(map[string]any) (int, any) { return 503, map[string]any{"detail": "down"} }
	sandbox(t, f.srv.URL, "enforce", "fail_open")
	old := localrules.TrustedKeys
	localrules.TrustedKeys = trusted
	t.Cleanup(func() { localrules.TrustedKeys = old })
	b := bundle
	state.SavePolicy(&client.Policy{AgentName: config.Load().AgentName("claude-code"), PolicyMode: "dry_run",
		EnforceMode: "fail_open", AllowedTools: []string{"*"}, LocalRules: &b, FetchedAt: time.Now().UnixMilli()})
}

func TestOfflineLocalRulesDenySecretReadButAllowOrdinaryWork(t *testing.T) {
	trusted, bundle := rulesFixture(t)
	offlineWithRules(t, bundle, trusted)
	out, code := invokeCall(t, sh("cat ~/.ssh/id_ed25519"))
	if code != 0 || !blocked(t, "claude-code", out) {
		t.Fatalf("secret read must be denied offline: %s", out)
	}
	out, _ = invokeCall(t, sh("go test ./..."))
	if blocked(t, "claude-code", out) {
		t.Fatalf("ordinary command must fail open: %s", out)
	}
}

func TestTamperedLocalRulesAreIgnoredAndReported(t *testing.T) {
	trusted, bundle := rulesFixture(t)
	bundle.Payload = strings.Replace(bundle.Payload, "ssh", "xxx", 1)
	offlineWithRules(t, bundle, trusted)
	out, _ := invokeCall(t, sh("cat ~/.ssh/id_ed25519"))
	if blocked(t, "claude-code", out) {
		t.Fatalf("tampered rules must not be applied (fail_open): %s", out)
	}
	found := false
	for _, ev := range spooled(t) {
		if b, _ := json.Marshal(ev); strings.Contains(string(b), "local_rules_invalid") {
			found = true
		}
	}
	if !found {
		t.Fatal("a tampered bundle must raise local_rules_invalid")
	}
}

func TestUntrustedBuildIgnoresRules(t *testing.T) {
	_, bundle := rulesFixture(t)
	offlineWithRules(t, bundle, "") // a build without pinned keys
	out, _ := invokeCall(t, sh("cat ~/.ssh/id_ed25519"))
	if blocked(t, "claude-code", out) {
		t.Fatalf("without a pinned key the rules are not trusted: %s", out)
	}
}

func invokeCall(t *testing.T, c shellCall) (string, int) { return invoke(t, c.args, c.payload) }
