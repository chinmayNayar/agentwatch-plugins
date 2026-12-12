//go:build !windows

package install

import "os"

func isElevated() bool { return os.Geteuid() == 0 }
