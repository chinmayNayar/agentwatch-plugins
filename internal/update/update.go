// Package update replaces the sensor binary with a newer release (WS2.5):
// standalone and managed (machine-wide) installs only. Plugin-installed
// binaries are pinned by the plugin and update with it.
//
// Apply downloads over https from GitHub's release hosts, checks the SHA-256
// the platform gave, swaps atomically (keeping <exe>.prev), runs the new
// binary's `version` as a health check, and restores the previous binary if
// that fails.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Offer is the platform's answer to GET /devices/update.
type Offer struct {
	Update     bool   `json:"update"`
	Version    string `json:"version"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Channel    string `json:"channel"`
	MinVersion string `json:"min_version"`
}

// ErrPluginManaged: this binary belongs to a plugin, which pins its version.
var ErrPluginManaged = errors.New("this binary is managed by a plugin; it updates when the plugin does")

var allowLoopbackHTTP = false // tests only

var releaseHosts = map[string]bool{"github.com": true, "objects.githubusercontent.com": true,
	"release-assets.githubusercontent.com": true}

func allowedURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if allowLoopbackHTTP && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
		return true
	}
	return u.Scheme == "https" && releaseHosts[u.Hostname()]
}

func pluginManaged(exe string) bool {
	p := filepath.ToSlash(exe)
	return strings.Contains(p, "/plugins/data/") || strings.Contains(p, "/plugin-data/")
}

// Apply installs offer over exe.
func Apply(ctx context.Context, offer Offer, exe string) error {
	if pluginManaged(exe) {
		return ErrPluginManaged
	}
	if !offer.Update {
		return nil
	}
	if !allowedURL(offer.URL) {
		return fmt.Errorf("refusing to download from %q", offer.URL)
	}
	client := &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 || !allowedURL(r.URL.String()) {
			return fmt.Errorf("redirect to %s refused", r.URL.Host)
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, offer.URL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 200<<20))
	if err := f.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil {
		_ = os.Remove(tmp)
		return cerr
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, offer.SHA256) {
		_ = os.Remove(tmp)
		return fmt.Errorf("checksum mismatch (got %s, want %s): refused", got[:12], offer.SHA256)
	}
	prev := exe + ".prev"
	_ = os.Remove(prev)
	if err := os.Rename(exe, prev); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(prev, exe)
		return err
	}
	if err := healthCheck(ctx, exe); err != nil {
		_ = os.Remove(exe)
		if rerr := os.Rename(prev, exe); rerr != nil {
			return fmt.Errorf("new binary failed its check (%v) and rollback failed: %w", err, rerr)
		}
		return fmt.Errorf("new binary failed its check, rolled back: %w", err)
	}
	return nil
}

func healthCheck(ctx context.Context, exe string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, exe, "version").Output()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(string(out)), "agentwatch ") {
		return fmt.Errorf("unexpected version output %q", strings.TrimSpace(string(out)))
	}
	return nil
}
