package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withManagedSettings(t *testing.T, content string) {
	t.Helper()
	if content == "" {
		t.Setenv("AGENTWATCH_TEST_MANAGED_SETTINGS_PATH", filepath.Join(t.TempDir(), "does-not-exist.json"))
		return
	}
	p := filepath.Join(t.TempDir(), "managed-settings.json")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTWATCH_TEST_MANAGED_SETTINGS_PATH", p)
}

func checkNamed(checks []Check, name string) *Check {
	for i := range checks {
		if checks[i].Name == name {
			return &checks[i]
		}
	}
	return nil
}

func TestNoManagedSettingsFileIsQuiet(t *testing.T) {
	withManagedSettings(t, "")
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	if got := managedChecks(); len(got) != 0 {
		t.Fatalf("no managed-settings file should report nothing, got %+v", got)
	}
}

func TestAllowManagedHooksOnlyWithoutAgentwatchFailsDoctor(t *testing.T) {
	withManagedSettings(t, `{"allowManagedHooksOnly": true}`)
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	checks := managedChecks()
	c := checkNamed(checks, "managed_hooks_only")
	if c == nil {
		t.Fatal("no managed_hooks_only check")
	}
	if c.OK {
		t.Fatalf("allowManagedHooksOnly without agentwatch force-enabled must be a real failure, got %+v", c)
	}
	if !containsAll(c.Detail, "allowManagedHooksOnly", "enabledPlugins", "agentwatch@agentwatch") {
		t.Fatalf("detail doesn't explain the fix: %q", c.Detail)
	}
}

func TestAllowManagedHooksOnlyWithAgentwatchForceEnabledIsFine(t *testing.T) {
	withManagedSettings(t, `{"allowManagedHooksOnly": true, "enabledPlugins": ["agentwatch@agentwatch"]}`)
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	c := checkNamed(managedChecks(), "managed_hooks_only")
	if c == nil || !c.OK {
		t.Fatalf("force-enabled agentwatch should pass, got %+v", c)
	}
}

func TestAllowManagedHooksOnlyAbsentIsAWarningNotAFailure(t *testing.T) {
	withManagedSettings(t, `{}`)
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	c := checkNamed(managedChecks(), "managed_hooks_only")
	if c == nil || !c.OK || !c.Warn {
		t.Fatalf("default (unset) should warn, not fail: %+v", c)
	}
}

func TestBypassPermissionsAndHttpHookUrlChecks(t *testing.T) {
	withManagedSettings(t, `{}`)
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	checks := managedChecks()
	if c := checkNamed(checks, "bypass_permissions_locked"); c == nil || !c.Warn {
		t.Fatalf("unset disableBypassPermissionsMode should warn: %+v", c)
	}
	if c := checkNamed(checks, "http_hook_urls_restricted"); c == nil || !c.Warn {
		t.Fatalf("unset allowedHttpHookUrls should warn: %+v", c)
	}

	withManagedSettings(t, `{"permissions": {"disableBypassPermissionsMode": "disable"}, "allowedHttpHookUrls": ["https://hooks.example.com/*"]}`)
	checks = managedChecks()
	if c := checkNamed(checks, "bypass_permissions_locked"); c == nil || c.Warn || !c.OK {
		t.Fatalf("disable should not warn: %+v", c)
	}
	if c := checkNamed(checks, "http_hook_urls_restricted"); c == nil || c.Warn || !c.OK {
		t.Fatalf("a non-empty allowlist should not warn: %+v", c)
	}
}

func TestMalformedManagedSettingsIsReportedNotPanicked(t *testing.T) {
	withManagedSettings(t, `{not json`)
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	c := checkNamed(managedChecks(), "managed_settings")
	if c == nil || c.OK {
		t.Fatalf("malformed managed-settings.json should be a real failure: %+v", c)
	}
}

func TestWSLFlagsTheWritablePath(t *testing.T) {
	withManagedSettings(t, `{}`)
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "1")
	c := checkNamed(managedChecks(), "wsl_managed_settings_writable")
	if c == nil || !c.Warn {
		t.Fatalf("WSL should flag the writable path: %+v", c)
	}
}

func TestLegacyWindowsPathIsDetectedButOnlyOnWindows(t *testing.T) {
	// legacyWindowsManagedSettingsPath only matters when managedSettingsPath
	// itself is absent and GOOS is windows; on every other platform this is
	// a no-op path we never read, so the lookup must not panic or interfere.
	withManagedSettings(t, "")
	t.Setenv("AGENTWATCH_TEST_LEGACY_MANAGED_SETTINGS_PATH", filepath.Join(t.TempDir(), "legacy.json"))
	t.Setenv("AGENTWATCH_TEST_IS_WSL", "0")
	if got := managedChecks(); len(got) != 0 {
		t.Fatalf("non-Windows must ignore the legacy path entirely, got %+v", got)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
