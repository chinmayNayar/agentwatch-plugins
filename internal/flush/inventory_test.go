package flush

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chinmayNayar/agentwatch-plugins/internal/client"
	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
	"github.com/chinmayNayar/agentwatch-plugins/internal/state"
)

func TestInventoryIsSentWhenItChanges(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AGENTWATCH_USER_HOME", home)
	t.Setenv("AGENTWATCH_HOME", filepath.Join(home, ".agentwatch"))
	mcp := filepath.Join(home, ".cursor", "mcp.json")
	write := func(body string) {
		_ = os.MkdirAll(filepath.Dir(mcp), 0o755)
		if err := os.WriteFile(mcp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status, got := 200, []client.InventoryIn{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in client.InventoryIn
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.URL.Path == "/devices/inventory" {
			got = append(got, in)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	old := InventoryEvery
	defer func() { InventoryEvery = old }()
	InventoryEvery = 0
	api, cfg := client.New(srv.URL, "t"), &config.Config{DeviceName: "laptop"}
	send := func() bool { return Inventory(context.Background(), api, cfg) }

	write(`{"mcpServers":{"a":{"command":"npx"}}}`)
	status = 404 // an API from before this endpoint
	if send() {
		t.Fatal("a refused report counted as sent")
	}
	status = 200
	if !send() || send() {
		t.Fatal("want one report, and none while nothing changed")
	}
	if last := got[len(got)-1]; last.DeviceName != "laptop" || len(last.Components) == 0 {
		t.Fatalf("%+v", last)
	}
	write(`{"mcpServers":{"a":{"command":"npx"},"b":{"command":"uvx"}}}`)
	if !send() {
		t.Fatal("a new server was not reported")
	}
	InventoryEvery = time.Hour
	write(`{"mcpServers":{}}`)
	if send() {
		t.Fatal("config files were read again too soon")
	}
	InventoryEvery = 0
	off := false
	cfg.Inventory = &off
	if n := len(got); send() || len(got) != n {
		t.Fatal("sent although it is turned off")
	}
	if state.ReadStamp("inventory-sent").IsZero() {
		t.Fatal("no record of the last report")
	}
}
