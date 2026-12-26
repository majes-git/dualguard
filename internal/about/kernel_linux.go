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
		out, _ = exec.Command("modinfo", "-F", "version", "wireguard").Output()
	}
	return strings.TrimSpace(string(out))
}
