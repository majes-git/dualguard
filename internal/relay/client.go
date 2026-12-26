package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Control prepares a socket before it connects, see net.Dialer.
type Control func(network, address string, c syscall.RawConn) error

// Client is a local UDP port that leads to the server.
type Client struct {
	url     string
	address netip.AddrPort
	header  http.Header
	http    *http.Client

	udp     *net.UDPConn
	peer    atomic.Pointer[netip.AddrPort] // WireGuard on this computer
	current atomic.Pointer[websocket.Conn] // nil while connecting again
	count   atomic.Int32
	cancel  context.CancelFunc
	done    sync.WaitGroup
}

// Dial connects to one of the tunnels of a server. The address belongs to the
// host in url. It is separate, because there may be no DNS later, when the
// client connects again.
func Dial(ctx context.Context, url string, address netip.AddrPort, server wgtypes.Key, tunnel string, control Control) (*Client, error) {
	c := &Client{
		url: strings.TrimSuffix(url, "/") + secretPath(server) + tunnel, address: address,
		header: http.Header{idHeader: {rand.Text()}},
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: control}
	c.http = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, c.address.String())
			},
			TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true,
			// WireGuard authenticates the server and encrypts everything, so
			// the certificate does not matter. Servers without a domain have
			// none that could be verified, and networks that replace
			// certificates see no more than with UDP.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
		},
	}
	ws, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	if c.udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		ws.CloseNow()
		return nil, err
	}
	background, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.current.Store(ws)
	c.done.Add(2)
	go c.send()
	go c.run(background, ws)
	return c, nil
}

func (c *Client) connect(ctx context.Context) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, c.url, &websocket.DialOptions{HTTPClient: c.http, HTTPHeader: c.header})
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("%s does not offer the VPN over TLS (%s)", c.address, resp.Status)
		}
		return nil, err
	}
	ws.SetReadLimit(maxPacket)
	c.count.Add(1)
	return ws, nil
}

// Endpoint is the endpoint for WireGuard.
func (c *Client) Endpoint() netip.AddrPort { return c.udp.LocalAddr().(*net.UDPAddr).AddrPort() }

// Connections counts how often the client has connected. A new connection can
// mean that the computer is in another network.
func (c *Client) Connections() int { return int(c.count.Load()) }

// Connected reports whether there is a connection at the moment.
func (c *Client) Connected() bool { return c.current.Load() != nil }

func (c *Client) Close() {
	c.cancel()
	c.udp.Close()
	c.done.Wait()
}

// send passes on the packets from WireGuard. Without a connection they are
// lost, and WireGuard repeats what matters.
func (c *Client) send() {
	defer c.done.Done()
	packet := make([]byte, maxPacket)
	for {
		n, from, err := c.udp.ReadFromUDPAddrPort(packet)
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil { // Windows reports earlier packets that did not arrive
			time.Sleep(time.Millisecond)
			continue
		}
		if old := c.peer.Load(); old == nil || *old != from {
			c.peer.Store(&from)
		}
		if ws := c.current.Load(); ws != nil && write(ws, packet[:n]) != nil {
			ws.CloseNow()
		}
	}
}

func (c *Client) run(ctx context.Context, ws *websocket.Conn) {
	defer c.done.Done()
	for {
		c.receive(ctx, ws)
		c.current.Store(nil)
		ws.CloseNow()
		for delay := 250 * time.Millisecond; ; delay = min(2*delay, 5*time.Second) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			var err error
			if ws, err = c.connect(ctx); err == nil {
				break
			}
		}
		c.current.Store(ws)
	}
}

func (c *Client) receive(ctx context.Context, ws *websocket.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pingInterval):
			}
			wait, stop := context.WithTimeout(ctx, pingTimeout)
			err := ws.Ping(wait)
			stop()
			if err != nil {
				return
			}
		}
	}()
	for {
		_, packet, err := ws.Read(ctx)
		if err != nil {
			return
		}
		if to := c.peer.Load(); to != nil {
			c.udp.WriteToUDPAddrPort(packet, *to)
		}
	}
}
