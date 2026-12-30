package about

import (
	"os"
	"os/exec"
	"strings"
)

// kernelVersion is empty if the kernel has no WireGuard. The module is only
// loaded with the first tunnel, until then modinfo knows it.
func kernelVersion() string {
	out, err := os.ReadFile("/sys/module/wireguard/version")
	if err != nil {
		// OpenWrt removes the version from its modules, so take that of Linux.
		if _, err := os.Stat("/sys/module/wireguard"); err == nil {
			out, _ = os.ReadFile("/proc/sys/kernel/osrelease")
			return strings.TrimSpace(string(out))
		}
		out, _ = exec.Command("modinfo", "-F", "version", "wireguard").Output()
	}
	return strings.TrimSpace(string(out))
}
