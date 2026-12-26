package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// tlsConfig returns nil if mode is off.
func tlsConfig(mode, webURL string) (*tls.Config, error) {
	switch mode {
	case "off":
		return nil, nil
	case "auto":
		if webURL == "" { // only for the VPN over TLS, which does not depend on it
			cert, err := selfSigned()
			if err != nil {
				return nil, err
			}
			return &tls.Config{Certificates: []tls.Certificate{*cert}}, nil
		}
		u, err := url.Parse(webURL)
		if err != nil {
			return nil, err
		}
		m := &autocert.Manager{
			Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(u.Hostname()),
			Cache: autocert.DirCache(filepath.Join(stateDir, "certificates")),
		}
		return &tls.Config{
			NextProtos: []string{"h2", "http/1.1", acme.ALPNProto},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert, err := m.GetCertificate(hello)
				if err != nil && hello.ServerName == u.Hostname() {
					log.Printf("certificate for %s: %v", u.Hostname(), err)
				}
				return cert, err
			},
		}, nil
	}
	files := strings.Fields(mode)
	loader := &certificateFiles{certificate: files[0], key: files[1]}
	if _, err := loader.get(nil); err != nil {
		return nil, err
	}
	return &tls.Config{GetCertificate: loader.get}, nil
}

func selfSigned() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// startWeb serves the pages for passkeys with the VPN over TLS, or the REST API.
func startWeb(address, tlsMode, webURL string, handler http.Handler) (*http.Server, error) {
	web := &http.Server{
		Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(quietLog{}, "", 0),
	}
	var err error
	if web.TLSConfig, err = tlsConfig(tlsMode, webURL); err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	go func() {
		var err error
		if web.TLSConfig != nil {
			err = web.ServeTLS(l, "", "")
		} else {
			err = web.Serve(l)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("web server: %v", err)
		}
	}()
	return web, nil
}

// quietLog drops the errors that scanners on the Internet cause.
type quietLog struct{}

func (quietLog) Write(b []byte) (int, error) { return len(b), nil }

// certificateFiles notices renewed certificates.
type certificateFiles struct {
	certificate, key string

	mu       sync.Mutex
	modified time.Time
	loaded   *tls.Certificate
}

func (f *certificateFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, err := os.Stat(f.certificate)
	if err == nil && f.loaded != nil && info.ModTime().Equal(f.modified) {
		return f.loaded, nil
	}
	if err == nil {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(f.certificate, f.key); err == nil {
			f.loaded, f.modified = &c, info.ModTime()
			return f.loaded, nil
		}
	}
	if f.loaded != nil { // for example in the middle of a renewal
		log.Printf("certificate: %v", err)
		return f.loaded, nil
	}
	return nil, err
}
