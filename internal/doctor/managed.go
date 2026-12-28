package doctor

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Item A4: a Claude Code organisation can deploy "managed settings" that sit
// above every other settings file (code.claude.com/docs/en/managed-settings).
// By default managed settings merge with user/project/local hooks rather
// than excluding them, but an admin can set allowManagedHooksOnly: true,
// which silently drops AgentWatch's own hooks (installed as a plain user or
// project hook) unless the admin also force-enables the plugin or deploys
// the hooks directly in the managed file. Doctor must say so plainly instead
// of just reporting "hooks not installed" with no explanation.
//
// The same file carries org-wide hook-security settings that have nothing
// to do with AgentWatch directly but are worth a posture note either way:
// permissions.disableBypassPermissionsMode and allowedHttpHookUrls.

// managedSettingsPath is the one path Claude Code reads for this file per
// OS, verified against code.claude.com/docs/en/managed-settings (2026-12-27).
// Overridable for tests.
func managedSettingsPath() string {
	if p := os.Getenv("AGENTWATCH_TEST_MANAGED_SETTINGS_PATH"); p != "" {
		return p
	}
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode/managed-settings.json"
	case "windows":
		return `C:\Program Files\ClaudeCode\managed-settings.json`
	default: // linux, including WSL
		return "/etc/claude-code/managed-settings.json"
	}
}

// legacyWindowsManagedSettingsPath: the docs say explicitly Claude Code does
// not read this path. A file only here is a silent no-op for the admin who
// put it there.
func legacyWindowsManagedSettingsPath() string {
	if p := os.Getenv("AGENTWATCH_TEST_LEGACY_MANAGED_SETTINGS_PATH"); p != "" {
		return p
	}
	return `C:\ProgramData\ClaudeCode\managed-settings.json`
}

func isWSL() bool {
	if v := os.Getenv("AGENTWATCH_TEST_IS_WSL"); v != "" {
		return v == "1"
	}
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/version")
	return err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft")
}

type managedPolicy struct {
	AllowManagedHooksOnly *bool           `json:"allowManagedHooksOnly"`
	AllowedHTTPHookURLs   []string        `json:"allowedHttpHookUrls"`
	EnabledPlugins        []string        `json:"enabledPlugins"`
	Hooks                 json.RawMessage `json:"hooks"`
	Permissions           struct {
		DisableBypassPermissionsMode string `json:"disableBypassPermissionsMode"`
	} `json:"permissions"`
}

// managedChecks never blocks doctor's run: a missing file just means "not
// managed from this path" (the common case), and a malformed one is
// reported, not panicked on.
func managedChecks() []Check {
	path := managedSettingsPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return []Check{{Name: "managed_settings", OK: true, Warn: true,
				Detail: "could not read " + path + ": " + err.Error()}}
		}
		if runtime.GOOS == "windows" {
			if legacy, lerr := os.ReadFile(legacyWindowsManagedSettingsPath()); lerr == nil && len(legacy) > 0 {
				return []Check{{Name: "managed_settings", OK: true, Warn: true,
					Detail: "found managed-settings.json at the legacy path " + legacyWindowsManagedSettingsPath() +
						"; Claude Code does not read it there (only " + path + "), so the org's policy is not applied"}}
			}
		}
		return nil
	}
	var p managedPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return []Check{{Name: "managed_settings", OK: false, Detail: path + " does not parse as JSON: " + err.Error()}}
	}

	var out []Check
	out = append(out, managedHooksOnlyCheck(p, path))
	if p.Permissions.DisableBypassPermissionsMode != "disable" {
		out = append(out, Check{Name: "bypass_permissions_locked", OK: true, Warn: true,
			Detail: "permissions.disableBypassPermissionsMode is not set in " + path +
				": a developer can still start a session with --dangerously-skip-permissions (AW-D05 only sees it after the fact)"})
	} else {
		out = append(out, Check{Name: "bypass_permissions_locked", OK: true,
			Detail: "permissions.disableBypassPermissionsMode: disable is enforced org-wide"})
	}
	if len(p.AllowedHTTPHookURLs) == 0 {
		out = append(out, Check{Name: "http_hook_urls_restricted", OK: true, Warn: true,
			Detail: "allowedHttpHookUrls is not set in " + path + ": an HTTP-type hook from any source can target any URL"})
	} else {
		out = append(out, Check{Name: "http_hook_urls_restricted", OK: true,
			Detail: fmt.Sprintf("allowedHttpHookUrls restricts HTTP hooks to %d pattern(s)", len(p.AllowedHTTPHookURLs))})
	}
	if isWSL() {
		out = append(out, Check{Name: "wsl_managed_settings_writable", OK: true, Warn: true,
			Detail: "/etc/claude-code is user-writable on WSL unless the Windows side sets wslInheritsWindowsSettings; " +
				path + " may not be admin-controlled"})
	}
	return out
}

func managedHooksOnlyCheck(p managedPolicy, path string) Check {
	if p.AllowManagedHooksOnly == nil || !*p.AllowManagedHooksOnly {
		return Check{Name: "managed_hooks_only", OK: true, Warn: true,
			Detail: "allowManagedHooksOnly is not set in " + path +
				": any user, project or local settings file can add a hook your organisation did not approve " +
				"(AgentWatch's own hooks run fine either way)"}
	}
	for _, name := range p.EnabledPlugins {
		if strings.HasPrefix(name, "agentwatch@") {
			return Check{Name: "managed_hooks_only", OK: true,
				Detail: "allowManagedHooksOnly is set, and agentwatch is force-enabled via enabledPlugins, so AgentWatch's hooks still run"}
		}
	}
	if strings.Contains(strings.ToLower(string(p.Hooks)), "agentwatch") {
		return Check{Name: "managed_hooks_only", OK: true, Warn: true,
			Detail: "allowManagedHooksOnly is set; the managed file's own hooks mention \"agentwatch\", which may be AgentWatch's -- verify the command matches what `agentwatch install` would have written"}
	}
	return Check{Name: "managed_hooks_only", OK: false,
		Detail: "the org's managed settings set allowManagedHooksOnly: true, so only managed and force-enabled-plugin hooks run; " +
			"AgentWatch's own hooks (installed as a user/project/local hook) will not load. " +
			"Ask your admin to add \"agentwatch@agentwatch\" to enabledPlugins in " + path +
			", or deploy AgentWatch's hooks directly in the managed file."}
}
