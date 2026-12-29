//go:build !windows

package ipc

import (
	"net"
	"os/user"
	"runtime"
	"slices"
	"strconv"
)

// isAdmin reports whether an administrator is at the other end. On macOS these
// are the members of the group admin, on other systems only root is one.
func isAdmin(c net.Conn) bool {
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var uid uint32
	var peerErr error
	if err := raw.Control(func(fd uintptr) { uid, peerErr = peerUser(int(fd)) }); err != nil || peerErr != nil {
		return false
	}
	if uid == 0 || runtime.GOOS != "darwin" {
		return uid == 0
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false
	}
	groups, err := u.GroupIds()
	return err == nil && slices.Contains(groups, "80")
}
