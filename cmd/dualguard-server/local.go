package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/majes-git/dualguard/internal/about"
	"github.com/skip2/go-qrcode"
)

// localStatus is what a page about this server shows.
type localStatus struct {
	Version      string             `json:"version"`
	Started      string             `json:"started"`
	Kind         string             `json:"wireguard"`
	Passkeys     bool               `json:"passkeys"` // there is a page for them
	Forbid       []string           `json:"forbid_2fa"`
	Certificates []localCertificate `json:"certificates"`
	Problems     []string           `json:"problems"`
	Users        []*apiUser         `json:"users"`
}

type localCertificate struct {
	Path    string `json:"path"`
	Expires string `json:"expires"`
}

// localAPI is the REST API for root on this computer, for example for LuCI on
// OpenWrt. It also has what the management UI shows, and QR codes.
func (d *daemon) localAPI() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, f endpoint) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			endpoint(func(r *http.Request) (int, any, error) {
				status, answer, err := f(r)
				if access, ok := answer.(userAccess); ok && err == nil {
					answer, err = withCodes(access)
				}
				return status, answer, err
			}).serve(w, r, "local")
		})
	}
	d.handleUsers(handle)
	handle("GET /v1/users/{name}/profile", func(r *http.Request) (int, any, error) {
		german, err := isGerman(r.URL.Query().Get("language"))
		if err != nil {
			return 0, nil, err
		}
		p, err := storedProfile(r.PathValue("name"), german)
		return http.StatusOK, p, err
	})
	handle("GET /v1/status", func(*http.Request) (int, any, error) {
		users, err := d.users()
		if err != nil {
			return 0, nil, err
		}
		c, state := d.config.Load(), d.check()
		answer := &localStatus{
			Version: state.Version, Started: state.Started.UTC().Format(http.TimeFormat), Kind: about.WireGuard(),
			Passkeys: c.WebURL != "", Forbid: notNull(c.Forbid), Certificates: []localCertificate{},
			Problems: notNull(state.Problems), Users: users,
		}
		for _, cert := range state.Certificates {
			answer.Certificates = append(answer.Certificates, localCertificate{cert.Path, cert.Expires.UTC().Format(http.TimeFormat)})
		}
		return http.StatusOK, answer, nil
	})
	return mux
}

// accessWithCodes adds the QR codes as PNG.
type accessWithCodes struct {
	userAccess
	File   string `json:"file"` // name for the profile
	QR     []byte `json:"qr,omitempty"`
	TOTPQR []byte `json:"totp_qr,omitempty"`
}

func withCodes(access userAccess) (*accessWithCodes, error) {
	result := &accessWithCodes{userAccess: access, File: profileFile(access.Name, access.WireGuard)}
	var err error
	if access.WireGuard || access.Import != "" {
		if result.QR, err = qrcode.Encode(cmp.Or(access.Import, access.Profile), qrcode.Low, -6); err != nil {
			return nil, err
		}
	}
	if access.TOTPURL != "" {
		result.TOTPQR, err = qrcode.Encode(access.TOTPURL, qrcode.Medium, 440)
	}
	return result, err
}

// answerWriter keeps the answer of a handler.
type answerWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *answerWriter) Header() http.Header         { return w.header }
func (w *answerWriter) WriteHeader(status int)      { w.status = status }
func (w *answerWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

func request(handler http.Handler, method, path, body string) (int, []byte, error) {
	target, err := url.ParseRequestURI(path)
	if err != nil {
		return 0, nil, err
	}
	r, err := http.NewRequest(method, target.String(), strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	w := &answerWriter{header: http.Header{}, status: http.StatusOK}
	handler.ServeHTTP(w, r)
	if w.header.Get("Content-Type") != "application/json" && w.body.Len() > 0 { // from the ServeMux
		return 0, nil, fmt.Errorf("%s %s: %s", method, path, bytes.TrimSpace(w.body.Bytes()))
	}
	return w.status, w.body.Bytes(), nil
}

// callAPI is the command "api".
func callAPI(method, path, body string) error {
	resp, err := admin(adminRequest{Command: "api", Method: method, Path: path, Body: body})
	if err != nil {
		return err
	}
	fmt.Print(string(resp.Answer))
	if resp.Status >= http.StatusBadRequest {
		return errors.New(http.StatusText(resp.Status))
	}
	return nil
}
