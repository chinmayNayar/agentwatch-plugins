package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func script(body string) []byte { return []byte("#!/bin/sh\n" + body + "\n") }

func hexsum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func setup(t *testing.T, newBin []byte) (exe string, offer Offer) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script stand-in binaries")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(newBin) }))
	t.Cleanup(srv.Close)
	old := allowLoopbackHTTP
	allowLoopbackHTTP = true
	t.Cleanup(func() { allowLoopbackHTTP = old })
	dir := t.TempDir()
	exe = filepath.Join(dir, "agentwatch")
	if err := os.WriteFile(exe, script(`echo "agentwatch 9.0.0 (v9.0.0) x"`), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe, Offer{Update: true, Version: "9.0.1", URL: srv.URL + "/agentwatch-9.0.1", SHA256: hexsum(newBin)}
}

func TestApplySwapsKeepsPreviousAndHealthChecks(t *testing.T) {
	newBin := script(`echo "agentwatch 9.0.1 (v9.0.1) x"`)
	exe, offer := setup(t, newBin)
	if err := Apply(context.Background(), offer, exe); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != string(newBin) {
		t.Fatal("binary not swapped")
	}
	prev, err := os.ReadFile(exe + ".prev")
	if err != nil || !strings.Contains(string(prev), "9.0.0") {
		t.Fatal("previous binary not kept for rollback")
	}
}

func TestChecksumMismatchLeavesTheBinaryAlone(t *testing.T) {
	exe, offer := setup(t, script(`echo "agentwatch 9.0.1"`))
	offer.SHA256 = strings.Repeat("0", 64)
	if err := Apply(context.Background(), offer, exe); err == nil {
		t.Fatal("a checksum mismatch must be refused")
	}
	got, _ := os.ReadFile(exe)
	if !strings.Contains(string(got), "9.0.0") {
		t.Fatal("the running binary must be untouched")
	}
}

func TestFailedHealthCheckRollsBack(t *testing.T) {
	exe, offer := setup(t, script(`exit 3`))
	if err := Apply(context.Background(), offer, exe); err == nil {
		t.Fatal("a binary that fails its health check must be rolled back")
	}
	got, _ := os.ReadFile(exe)
	if !strings.Contains(string(got), "9.0.0") {
		t.Fatal("rollback must restore the previous binary")
	}
}

func TestPluginBinariesUpdateWithThePlugin(t *testing.T) {
	exe := filepath.Join(t.TempDir(), ".claude", "plugins", "data", "agentwatch-agentwatch", "bin", "agentwatch-9.0.0-darwin-arm64")
	if err := Apply(context.Background(), Offer{Update: true}, exe); !errors.Is(err, ErrPluginManaged) {
		t.Fatalf("want ErrPluginManaged, got %v", err)
	}
}

func TestOnlyHTTPSFromGitHubReleaseHosts(t *testing.T) {
	for _, u := range []string{"http://github.com/x", "https://evil.example/agentwatch", "ftp://github.com/x"} {
		if allowedURL(u) {
			t.Errorf("allowed %s", u)
		}
	}
	if !allowedURL("https://github.com/chinmayNayar/agentwatch-plugins/releases/download/v9.0.1/agentwatch-9.0.1-darwin-arm64") {
		t.Error("the release URL must be allowed")
	}
}
