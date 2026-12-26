// Package about describes this build to the user.
package about

import (
	"runtime/debug"
	"strings"
)

const (
	Repository = "https://github.com/majes-git/dualguard"
	Copyright  = "Copyright © 2026 Mathias Jeschke" // as in LICENSE
)

// The packaging scripts set these with -ldflags.
var (
	Version = "dev"
	driver  string // the WireGuard driver in the Windows installer
)

// WireGuard names the implementation of WireGuard that tunnels use.
func WireGuard() string {
	if driver != "" {
		return "WireGuardNT " + driver
	}
	if v := kernelVersion(); v != "" {
		return "Linux " + v
	}
	info, _ := debug.ReadBuildInfo()
	if info != nil {
		for _, m := range info.Deps {
			if m.Path == "golang.zx2c4.com/wireguard" {
				commit := m.Version[strings.LastIndex(m.Version, "-")+1:]
				return "wireguard-go " + commit[:min(8, len(commit))]
			}
		}
	}
	return "wireguard-go"
}
