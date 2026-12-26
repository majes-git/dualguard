package ipc

import (
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

const pipePath = `\\.\pipe\ProtectedPrefix\Administrators\dualguard`

// Listen creates the pipe. Administrators and users who are logged on at this
// computer may use the client, users from the network may not.
func Listen() (net.Listener, error) {
	return winio.ListenPipe(pipePath, &winio.PipeConfig{
		SecurityDescriptor: "O:SYG:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)",
	})
}

func dial() (net.Conn, error) {
	timeout := 5 * time.Second
	return winio.DialPipe(pipePath, &timeout)
}
