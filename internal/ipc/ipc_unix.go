//go:build !windows

package ipc

import (
	"net"
	"os"
	"os/user"
	"runtime"
	"strconv"
)

// SocketPath is the socket of the client service.
const SocketPath = "/var/run/dualguard.sock"

// Listen creates the socket. Besides root, the members of one group may use
// the client: "staff" on macOS, which has all local users, and "dualguard" on
// Linux, if that group exists.
func Listen() (net.Listener, error) {
	os.Remove(SocketPath)
	l, err := net.Listen("unix", SocketPath)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	name := "dualguard"
	if runtime.GOOS == "darwin" {
		name = "staff"
	}
	if g, err := user.LookupGroup(name); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil && os.Chown(SocketPath, 0, gid) == nil {
			mode = 0o660
		}
	}
	if err := os.Chmod(SocketPath, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func dial() (net.Conn, error) { return net.Dial("unix", SocketPath) }
