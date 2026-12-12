package flush

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
	"github.com/chinmayNayar/agentwatch-plugins/internal/install"
	"github.com/chinmayNayar/agentwatch-plugins/internal/spool"
)

// WS2.3: the heartbeat carries the running binary's hash and each client's
// managed / locked state, so the console can alert on tampering.
func TestHeartbeatCarriesBinaryHashAndManagedState(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("AGENTWATCH_HOME", filepath.Join(home, ".aw"))
	t.Setenv("AGENTWATCH_USER_HOME", home)
	old := install.MachineRoot
	install.MachineRoot = filepath.Join(home, "machine")
	defer func() { install.MachineRoot = old }()
	install.AllowUnelevatedForTests(true)
	defer install.AllowUnelevatedForTests(false)
	if _, err := install.Install(install.Options{Client: "claude-code", Scope: install.ScopeMachine,
		Exe: install.MachineBinary("linux")}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Load()
	if err := Heartbeat(context.Background(), client.New(srv.URL, "t"), cfg, spool.New(filepath.Join(home, "sp"))); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(got["binary_sha256"].(string)) {
		t.Fatalf("binary_sha256: %v", got["binary_sha256"])
	}
	found := false
	for _, c := range got["clients"].([]any) {
		m := c.(map[string]any)
		if m["client"] == "claude-code" {
			found = m["managed"] == true && m["locked"] == true
		}
	}
	if !found {
		t.Fatalf("claude-code must be reported managed+locked: %v", got["clients"])
	}
}
