package login

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chinmayNayar/agentwatch-plugins/internal/config"
)

// MDM enrolment: an enrolment token becomes a device token stored like a
// normal sign-in, without a person approving a code.
func TestEnrollStoresTheDeviceToken(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/devices/enroll":
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"access_token":"awdv_` + strings.Repeat("a", 48) + `","device_id":"dev-1","user_label":"dev"}`))
		case "/devices/policy":
			_, _ = w.Write([]byte(`{"agent_name":"claude-code@dev","policy_mode":"dry_run"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("AGENTWATCH_HOME", filepath.Join(home, ".aw"))
	t.Setenv("AGENTWATCH_USER_HOME", home)
	t.Setenv("AGENTWATCH_NO_KEYCHAIN", "1")
	t.Setenv("AGENTWATCH_NO_FLUSH", "1")
	t.Setenv("AGENTWATCH_API_URL", srv.URL)
	cfg := config.Load()
	res, err := Enroll(context.Background(), cfg, "awet_"+strings.Repeat("e", 48), "hw-1234567890", "mac-1")
	if err != nil {
		t.Fatal(err)
	}
	if res.DeviceID != "dev-1" || res.Kind != "device" {
		t.Fatalf("result %+v", res)
	}
	if got["hardware_id"] != "hw-1234567890" || got["device_name"] != "mac-1" || got["enroll_token"] == nil {
		t.Fatalf("request %+v", got)
	}
	cred, err := config.LoadCredential()
	if err != nil || cred.DeviceID != "dev-1" || !strings.HasPrefix(cred.Token, "awdv_") {
		t.Fatalf("credential not stored: %+v %v", cred, err)
	}
}

func TestEnrollRejectedTokenSaysSo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"detail":"invalid_enrollment_token"}`))
	}))
	defer srv.Close()
	t.Setenv("AGENTWATCH_HOME", filepath.Join(t.TempDir(), ".aw"))
	t.Setenv("AGENTWATCH_NO_KEYCHAIN", "1")
	t.Setenv("AGENTWATCH_API_URL", srv.URL)
	_, err := Enroll(context.Background(), config.Load(), "awet_bad_token_value", "hw-1234567890", "mac-1")
	if err == nil || !strings.Contains(err.Error(), "enrol") {
		t.Fatalf("want a clear enrolment error, got %v", err)
	}
}
