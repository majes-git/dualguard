package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
)

const (
	watchRetry    = time.Second
	watchMaxRetry = 30 * time.Second
	checkTimeout  = 30 * time.Second
)

// Without an answer to these, the connection ends after half a minute. That
// happens if the message about the end of the session was lost.
var watchKeepAlive = net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}

// sessionChecker is a tunnel whose own process has to ask, because the others
// cannot reach the server beside it.
type sessionChecker interface {
	checkSession(ctx context.Context, w *path, token []byte) error
}

// waitForEnd returns why the server has ended the session, or nil if ctx is done or
// the server is too old to tell.
func (s *Session) waitForEnd(ctx context.Context, t tunnel) *ServerError {
	check := (*path).checkSession
	if c, ok := t.(sessionChecker); ok {
		check = func(w *path, ctx context.Context, token []byte) error { return c.checkSession(ctx, w, token) }
	}
	for delay := time.Duration(0); ; {
		watched, err := s.watchOnce(ctx)
		if watched {
			delay = 0
		}
		var refused *ServerError
		if !errors.As(err, &refused) && ctx.Err() == nil {
			// The network may have changed, the server may have started again, or
			// the session is gone.
			if err := check(&s.Path, ctx, s.Token); err != nil {
				errors.As(err, &refused)
			}
			if refused != nil && refused.Code != proto.ErrNoSession {
				refused = nil
			}
		}
		switch {
		case ctx.Err() != nil:
			return nil
		case refused != nil && refused.Code == proto.ErrNoSession:
			return refused
		case refused != nil:
			return nil
		}
		delay = min(max(2*delay, watchRetry), watchMaxRetry)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}

// watchOnce waits on one connection through the tunnel. It returns a ServerError if
// the session has ended or the server refuses to tell, and whether it was willing to.
func (s *Session) watchOnce(ctx context.Context) (watched bool, err error) {
	d := net.Dialer{Timeout: proto.Timeout, KeepAliveConfig: watchKeepAlive}
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(s.Service, proto.Port).String())
	if err != nil {
		return false, err
	}
	defer conn.Close() // tells the server that the message has arrived
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	conn.SetDeadline(time.Now().Add(proto.Timeout))
	if err := proto.WriteMessage(conn, &proto.Request{Version: proto.Version, Type: proto.TypeWatch, Token: s.Token}); err != nil {
		return false, err
	}
	messages := json.NewDecoder(conn)
	for {
		var resp proto.Response
		if err := messages.Decode(&resp); err != nil {
			return watched, err
		}
		if resp.Error != "" {
			return watched, loginError(&resp, time.Now())
		}
		watched = true
		conn.SetDeadline(time.Time{})
	}
}

// checkSession asks the server beside the tunnel whether the session still exists.
// If not, the error is a ServerError with proto.ErrNoSession.
func (w *path) checkSession(ctx context.Context, token []byte) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	req := &proto.Request{Type: proto.TypeCheck, Token: token}
	err := w.ask(ctx, w.LoginEndpoint, req, func(n *wg.Netstack) error { return leaveTunnel(n, w.LoginEndpoint.Addr()) })
	if w.FallbackURL == "" || !w.FallbackAddress.IsValid() || !errors.Is(err, ErrUnreachable) {
		return err
	}
	r, err := relay.Dial(ctx, w.FallbackURL, w.FallbackAddress, w.ServerKey, relay.Login, outsideTunnel(w.FallbackAddress.Addr()))
	if err != nil {
		return err
	}
	defer r.Close()
	return w.ask(ctx, r.Endpoint(), req, nil)
}

func (w *path) ask(ctx context.Context, endpoint netip.AddrPort, req *proto.Request, prepare func(*wg.Netstack) error) error {
	n, err := w.loginTunnel(endpoint, prepare)
	if err != nil {
		return err
	}
	defer n.Close()
	_, err = exchange(ctx, n, req, probeTimeout)
	return err
}
