package install

import (
	"os"
	"path/filepath"
	"strings"
)

// Tamper findings for a settings file that changed while a session ran.
const (
	TamperHooksRemoved   = "hooks_removed"     // AgentWatch installed here; its hooks are gone
	TamperDisableAll     = "disable_all_hooks" // disableAllHooks: true
	TamperBypassDefault  = "bypass_default"    // permissions.defaultMode: bypassPermissions
	TamperUnreadableFile = "unreadable"        // the file we installed into cannot be parsed
)

// Tampered checks one settings file after a ConfigChange. It reads only the
// file the client named. hooks_removed needs an install record for that path,
// so a file AgentWatch never touched is not reported for missing hooks.
func Tampered(clientName, path string) []string {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	installed := hasRecord(clientName, path)
	if err != nil {
		if installed && os.IsNotExist(err) {
			return []string{TamperHooksRemoved}
		}
		return nil
	}
	doc, err := Parse(b)
	if err != nil {
		if installed {
			return []string{TamperUnreadableFile}
		}
		return nil
	}
	var out []string
	if installed {
		if _, ours := findOurs(doc, clientName); !ours {
			out = append(out, TamperHooksRemoved)
		}
	}
	if v, ok := doc.Get("disableAllHooks"); ok && v == true {
		out = append(out, TamperDisableAll)
	}
	if p, err := doc.ObjAt("permissions"); err == nil && p != nil {
		if m, ok := p.Get("defaultMode"); ok && m == "bypassPermissions" {
			out = append(out, TamperBypassDefault)
		}
	}
	return out
}

func hasRecord(clientName, path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(recordPath(clientName, "x", abs)), clientName+"-*.json"))
	for _, m := range matches {
		scope := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), clientName+"-"), ".json")
		if i := strings.LastIndex(scope, "-"); i > 0 {
			scope = scope[:i]
		}
		if r := loadRecord(clientName, scope, abs); r != nil && sameFile(r.Path, abs) {
			return true
		}
	}
	return false
}

func sameFile(a, b string) bool {
	if a == b {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	return err1 == nil && err2 == nil && ra == rb
}
