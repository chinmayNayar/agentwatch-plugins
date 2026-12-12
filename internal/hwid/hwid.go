// Package hwid reads a stable machine identifier for MDM enrolment, so
// re-running the MDM script on the same machine rotates its token instead of
// creating another device. The server stores only a hash of it.
package hwid

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

var uuidRe = regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"`)
var guidRe = regexp.MustCompile(`MachineGuid\s+REG_SZ\s+([0-9A-Fa-f-]{36})`)

// ID returns the machine id, or an error when none can be read.
func ID() (string, error) {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err != nil {
			return "", err
		}
		if m := uuidRe.FindSubmatch(out); m != nil {
			return string(m[1]), nil
		}
	case "linux":
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= 8 {
				return strings.TrimSpace(string(b)), nil
			}
		}
	case "windows":
		out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
		if err != nil {
			return "", err
		}
		if m := guidRe.FindSubmatch(out); m != nil {
			return string(m[1]), nil
		}
	}
	return "", errors.New("no machine id found")
}
