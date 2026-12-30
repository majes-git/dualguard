//go:build !windows

package ipc

import (
	"net"
	"os/user"
	"runtime"
	"slices"
	"strconv"
)

// peerRights reports whether an administrator is at the other end, and whether
// it is root. On macOS the members of the group admin are administrators, on
// other systems only root is one.
func peerRights(c net.Conn) (admin, elevated bool) {
	conn, ok := c.(*net.UnixConn)
	if !ok {
		return false, false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false, false
	}
	var uid uint32
	var peerErr error
	if err := raw.Control(func(fd uintptr) { uid, peerErr = peerUser(int(fd)) }); err != nil || peerErr != nil {
		return false, false
	}
	if uid == 0 || runtime.GOOS != "darwin" {
		return uid == 0, uid == 0
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false, false
	}
	groups, err := u.GroupIds()
	return err == nil && slices.Contains(groups, "80"), false
}
