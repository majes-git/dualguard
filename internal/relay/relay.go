// Package relay carries WireGuard packets over TLS for networks that block
// UDP. Both ends are proxies on the local computer: WireGuard talks UDP to
// them and does not notice the difference. One WebSocket message holds one
// packet, so the server can share its port with web pages and can be behind a
// reverse proxy.
//
// The relay is not part of the security of the VPN. It only sees packets that
// WireGuard has encrypted and authenticates.
package relay

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/coder/websocket"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Tunnels of the server, see package proto.
const (
	Login = "login"
	Data  = "data"
)

const (
	pathPrefix = "/tunnel/"
	idHeader   = "DualGuard-Connection"
	maxPacket  = 1 << 16

	writeTimeout = 10 * time.Second
	pingInterval = 10 * time.Second
	pingTimeout  = 15 * time.Second
)

// secretPath hides the relay from everyone who has no profile. WireGuard also
// answers only to those who know the public key of the server.
func secretPath(server wgtypes.Key) string {
	sum := sha256.Sum256(append([]byte("dualguard relay path"), server[:]...))
	return pathPrefix + base64.RawURLEncoding.EncodeToString(sum[:16]) + "/"
}

// localAddress is where the server sends the packets of a connection from.
// WireGuard identifies a client by its address, so it must stay the same when
// the client connects again, even after a restart of the server.
func localAddress(id string) netip.AddrPort {
	sum := sha256.Sum256([]byte("dualguard relay address" + id))
	host := binary.BigEndian.Uint32(sum[:])&0x003fffff | 0x7f400000 // 127.64.0.0/10
	port := 32768 + binary.BigEndian.Uint16(sum[4:])%28000
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, host))), port)
}

func write(c *websocket.Conn, packet []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	return c.Write(ctx, websocket.MessageBinary, packet)
}
