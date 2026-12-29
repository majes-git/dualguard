package ipc

import (
	"log"
	"net"
	"runtime"

	"golang.org/x/sys/windows"
)

var impersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

type rights struct{ admin, elevated bool }

// peerRights reports whether an administrator is at the other end, and whether
// the program runs with these rights. Usually it does not, but the group is
// still in the token.
func peerRights(c net.Conn) (admin, elevated bool) {
	pipe, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return false, false
	}
	found := make(chan rights)
	go func() { // whose thread takes over the identity of the client for a moment
		runtime.LockOSThread()
		var result rights
		if ok, _, _ := impersonateNamedPipeClient.Call(pipe.Fd()); ok != 0 {
			result = threadRights()
			if err := windows.RevertToSelf(); err != nil {
				log.Printf("ipc: %v", err)
				found <- rights{}
				return // still locked, so the thread ends as well
			}
		}
		runtime.UnlockOSThread()
		found <- result
	}()
	r := <-found
	return r.admin, r.elevated
}

// threadRights is about the thread, which only has to identify its user.
func threadRights() rights {
	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); err != nil {
		return rights{}
	}
	defer token.Close()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return rights{}
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return rights{true, g.Attributes&windows.SE_GROUP_ENABLED != 0}
		}
	}
	return rights{}
}
