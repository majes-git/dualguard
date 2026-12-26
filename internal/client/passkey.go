package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
)

// The server ends the login after three minutes.
const browserTimeout = 3 * time.Minute

// browserLogin waits for the browser, which comes back to this computer after
// it has verified the passkey on the page of the server.
type browserLogin struct {
	url    string
	server *http.Server
	proof  chan []byte
}

func startBrowserLogin(ctx context.Context, p *conf.Profile) (*browserLogin, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	random := make([]byte, 24)
	rand.Read(random)
	path := base64.RawURLEncoding.EncodeToString(random)
	b := &browserLogin{proof: make(chan []byte, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+path, func(w http.ResponseWriter, r *http.Request) {
		proof, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("proof"))
		if err != nil || len(proof) == 0 {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		select {
		case b.proof <- proof:
		default:
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Connection", "close")
		fmt.Fprint(w, donePage)
	})
	b.server = &http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	go b.server.Serve(l)

	resp, _, err := loginRequest(ctx, p, &proto.Request{
		Type: proto.TypePasskey, Callback: fmt.Sprintf("%d/%s", l.Addr().(*net.TCPAddr).Port, path),
	})
	if err != nil {
		b.server.Close()
		var refused *ServerError
		if errors.As(err, &refused) && refused.Code == proto.ErrBadRequest { // older server
			refused.Code = proto.ErrNoPasskey
		}
		return nil, err
	}
	if b.url, err = checkPage(resp.URL); err != nil {
		b.server.Close()
		return nil, err
	}
	return b, nil
}

// checkPage checks the address of a page on the server. The user interface
// opens it, so it must not be a file or program.
func checkPage(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "localhost") {
		return "", errors.New("invalid page from the server")
	}
	return u.String(), nil
}

// wait returns the proof. The browser still gets its answer afterwards.
func (b *browserLogin) wait(ctx context.Context) ([]byte, error) {
	defer func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			b.server.Shutdown(ctx)
		}()
	}()
	select {
	case proof := <-b.proof:
		return proof, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

const donePage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DualGuard</title>
<style>
:root { color-scheme: light dark; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 17px/1.5 system-ui, sans-serif; }
main { width: min(26rem, 100vw - 3rem); }
h1 { font-size: 1.5rem; }
</style>
</head>
<body>
<main>
<h1>DualGuard</h1>
<p>Your passkey is confirmed. You can close this page.</p>
<p lang="de">Dein Passkey ist bestätigt. Du kannst diese Seite schließen.</p>
</main>
</body>
</html>
`
