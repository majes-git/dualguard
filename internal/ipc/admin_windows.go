package ipc

import (
	"log"
	"net"
	"runtime"

	"golang.org/x/sys/windows"
)

var impersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// isAdmin reports whether an administrator is at the other end. Their programs
// usually run without these rights, but the group is still in the token.
func isAdmin(c net.Conn) bool {
	pipe, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	admin := make(chan bool)
	go func() { // whose thread takes over the identity of the client for a moment
		runtime.LockOSThread()
		result := false
		if ok, _, _ := impersonateNamedPipeClient.Call(pipe.Fd()); ok != 0 {
			result = inAdministrators()
			if err := windows.RevertToSelf(); err != nil {
				log.Printf("ipc: %v", err)
				admin <- false
				return // still locked, so the thread ends as well
			}
		}
		runtime.UnlockOSThread()
		admin <- result
	}()
	return <-admin
}

// inAdministrators is about the thread, which only has to identify its user.
func inAdministrators() bool {
	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); err != nil {
		return false
	}
	defer token.Close()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return true
		}
	}
	return false
}
