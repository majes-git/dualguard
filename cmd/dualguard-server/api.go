package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/passkey"
	"github.com/majes-git/dualguard/internal/server"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// vpn is what the API needs from server.Server.
type vpn interface {
	Reload(*conf.Server) error
	Status() ([]server.UserStatus, error)
	Kick(name string) error
	Passkey(name string, remove bool) (string, error)
	RemoveBiometric(name, id string) error
}

type daemon struct {
	server    vpn
	tokens    atomic.Pointer[[]*conf.Token]
	admin     atomic.Pointer[conf.Admin]  // of the management UI, may be nil
	config    atomic.Pointer[conf.Server] // what the server works with
	reloading sync.Mutex
	changed   func()                   // waits for the other server of a pair, may be nil
	routes    func(*conf.Server)       // for the addresses of the users, may be nil
	firewall  func(*conf.Server) error // for BasicAllow, may be nil

	started  time.Time
	failures []string          // what did not start
	peer     func() *peerState // may be nil
}

func newDaemon(s vpn, c *conf.Server) *daemon {
	d := &daemon{server: s, started: time.Now()}
	d.tokens.Store(&c.Tokens)
	d.admin.Store(c.Admin)
	d.config.Store(c)
	return d
}

// reload applies changes of this computer and tells the other server of a pair.
func (d *daemon) reload() error {
	err := d.apply()
	if err == nil && d.changed != nil {
		d.changed()
	}
	return err
}

// apply reads the users, the tokens and the access to the management UI again.
func (d *daemon) apply() error {
	d.reloading.Lock() // so that an older file never replaces a newer one
	defer d.reloading.Unlock()
	c, err := load()
	if err != nil {
		return err
	}
	d.tokens.Store(&c.Tokens)
	d.admin.Store(c.Admin)
	next := reloaded(d.config.Load(), c)
	if d.firewall != nil { // before it admits anybody
		if err := d.firewall(next); err != nil {
			return err
		}
	}
	if err := d.server.Reload(c); err != nil {
		return err
	}
	if d.routes != nil {
		d.routes(next)
	}
	d.config.Store(next)
	return nil
}

// reloaded returns the configuration after server.Reload. Everything else in
// next only applies after a restart.
func reloaded(running, next *conf.Server) *conf.Server {
	c := *running
	if next.TunnelKey != (wgtypes.Key{}) {
		c.TunnelKey = next.TunnelKey
	}
	c.RequireTPM, c.RequireYubiKey, c.Forbid = next.RequireTPM, next.RequireYubiKey, next.Forbid
	c.Admin, c.Tokens, c.Users = next.Admin, next.Tokens, next.Users
	return &c
}

// addresses is a list in a request. A single one can also be a string.
type addresses []string

func (a *addresses) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil && one != "" {
		*a = strings.Split(one, ",")
		return nil
	}
	return json.Unmarshal(data, (*[]string)(a))
}

var errNoAddress = errors.New("addresses is missing: it needs an address, a network for the next free one in it, or auto")

// apiUser is a user in the API.
type apiUser struct {
	Name          string           `json:"name"`
	Addresses     []string         `json:"addresses"`
	Enabled       bool             `json:"enabled"`
	Mode          string           `json:"mode"`                   // wireguard, basic or strong
	WireGuard     bool             `json:"wireguard"`              // the same as the mode
	ImportUntil   *time.Time       `json:"import_until,omitempty"` // the one-time code waits for its use
	TOTP          bool             `json:"totp"`
	Passkeys      int              `json:"passkeys"`
	Biometrics    []biometric.Info `json:"biometric_keys"` // keys that can log in without a browser
	Forbid        []string         `json:"forbid_2fa"`     // second factors, by the rules of the user
	Allow         []string         `json:"allow_2fa"`      // although they are forbidden for all
	Forbidden     []string         `json:"forbidden_2fa"`  // the result, with the rules for all
	ProfileStored bool             `json:"profile_stored"` // for the management UI
	LoggedIn      bool             `json:"logged_in"`      // has a session
	Connected     bool             `json:"connected"`      // was there a moment ago
	SessionEnds   *time.Time       `json:"session_ends,omitempty"`
	Endpoint      string           `json:"endpoint,omitempty"`
	LastHandshake *time.Time       `json:"last_handshake,omitempty"`
	BytesReceived uint64           `json:"bytes_received"`
	BytesSent     uint64           `json:"bytes_sent"`
}

// userAccess is a user with new credentials. The API shows them only once.
type userAccess struct {
	*apiUser
	Profile string `json:"profile,omitempty"`
	Import  string `json:"import,omitempty"` // with a one-time code, instead of the profile
	TOTPURL string `json:"totp_url,omitempty"`
}

// syncState is everything a standby server needs.
type syncState struct {
	Config     string          `json:"config"`
	Passkeys   json.RawMessage `json:"passkeys,omitempty"`
	Biometrics json.RawMessage `json:"biometric_keys,omitempty"`
}

// endpoint answers a request with JSON.
type endpoint func(r *http.Request) (status int, answer any, err error)

func (d *daemon) api() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern, role string, f endpoint) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			token := d.authenticate(r)
			if token == nil {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSON(w, http.StatusUnauthorized, apiError("invalid token"))
				return
			}
			if token.Role != role {
				writeJSON(w, http.StatusForbidden, apiError("the token has the wrong role"))
				return
			}
			f.serve(w, r, "API: "+token.Name)
		})
	}

	d.handleUsers(func(pattern string, f endpoint) { handle(pattern, conf.RoleUsers, f) })
	handle("GET /v1/sync", conf.RoleSync, func(*http.Request) (int, any, error) {
		config, err := os.ReadFile(configPath)
		if err != nil {
			return 0, nil, err
		}
		passkeys, err := readOptional(passkeysPath())
		if err != nil {
			return 0, nil, err
		}
		biometrics, err := readOptional(biometricsPath())
		return http.StatusOK, syncState{Config: string(config), Passkeys: passkeys, Biometrics: biometrics}, err
	})
	return mux
}

// readOptional returns nothing for a file that does not exist.
func readOptional(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// serve runs the endpoint and logs changes and errors.
func (f endpoint) serve(w http.ResponseWriter, r *http.Request, who string) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	status, answer, err := f(r)
	if err != nil {
		status, answer = errorStatus(err), apiError(err.Error())
	}
	if r.Method != http.MethodGet || err != nil {
		log.Printf("%s: %s %s: %d", who, r.Method, r.URL.EscapedPath(), status)
	}
	writeJSON(w, status, answer)
}

// handleUsers adds what the REST API and the management UI have in common.
func (d *daemon) handleUsers(handle func(pattern string, f endpoint)) {
	settings := func() (int, any, error) {
		c, err := load()
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string][]string{"forbid_2fa": notNull(c.Forbid)}, nil
	}
	handle("GET /v1/settings", func(*http.Request) (int, any, error) { return settings() })
	handle("PATCH /v1/settings", func(r *http.Request) (int, any, error) {
		req := struct {
			Forbid []string `json:"forbid_2fa"`
		}{}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			return 0, nil, inputError{err}
		}
		if req.Forbid == nil {
			return 0, nil, inputError{errors.New("forbid_2fa is missing")}
		}
		forbid, err := parseFactors(req.Forbid)
		if err != nil {
			return 0, nil, err
		}
		if err := setForbidden(forbid); err != nil {
			return 0, nil, err
		}
		if err := d.reload(); err != nil {
			return 0, nil, err
		}
		return settings()
	})
	handle("GET /v1/users", func(*http.Request) (int, any, error) {
		users, err := d.users()
		return http.StatusOK, map[string]any{"users": users}, err
	})
	handle("GET /v1/users/{name}", func(r *http.Request) (int, any, error) {
		u, err := d.user(r.PathValue("name"))
		return http.StatusOK, u, err
	})
	handle("POST /v1/users", func(r *http.Request) (int, any, error) {
		req := struct {
			Name      string    `json:"name"`
			Addresses addresses `json:"addresses"`
			TOTP      *bool     `json:"totp"` // true by default
			WireGuard bool      `json:"wireguard"`
			Mode      string    `json:"mode"` // strong by default
			Code      bool      `json:"import_code"`
			Language  string    `json:"language"` // of the comments in the profile
			Forbid    []string  `json:"forbid_2fa"`
			Allow     []string  `json:"allow_2fa"`
		}{}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			return 0, nil, inputError{err}
		}
		german, err := isGerman(req.Language)
		if err != nil {
			return 0, nil, err
		}
		if req.Addresses == nil {
			return 0, nil, inputError{errNoAddress}
		}
		var rules factorRules
		if rules.forbid, err = parseFactors(req.Forbid); err != nil {
			return 0, nil, err
		}
		if rules.allow, err = parseFactors(req.Allow); err != nil {
			return 0, nil, err
		}
		second := withTOTP
		switch req.Mode {
		case "", conf.ModeStrong, conf.ModeBasic, conf.ModeWireGuard:
		default:
			return 0, nil, inputError{errors.New("the mode must be wireguard, basic or strong")}
		}
		if req.WireGuard && req.Mode != "" && req.Mode != conf.ModeWireGuard {
			return 0, nil, inputError{errors.New("wireguard and mode contradict each other")}
		}
		req.WireGuard = req.WireGuard || req.Mode == conf.ModeWireGuard
		switch {
		case req.Mode == conf.ModeBasic && (len(rules.forbid)+len(rules.allow) > 0 || req.TOTP != nil && *req.TOTP):
			return 0, nil, inputError{errors.New("a device in the mode Basic has no second factor")}
		case req.Mode == conf.ModeBasic:
			second = withBasic
		case req.WireGuard && len(rules.forbid)+len(rules.allow) > 0:
			return 0, nil, inputError{errors.New("a WireGuard device has no second factor")}
		case req.WireGuard && req.TOTP != nil && *req.TOTP:
			return 0, nil, inputError{errors.New("a WireGuard device cannot have TOTP")}
		case req.WireGuard:
			second = withNone
		case req.TOTP != nil && !*req.TOTP:
			second = withPasskey
		}
		created, err := createUser(req.Name, req.Addresses, second, rules, access{german, req.Code})
		if err != nil {
			return 0, nil, err
		}
		if err := d.reload(); err != nil {
			return 0, nil, err
		}
		u, err := d.user(req.Name)
		return http.StatusCreated, userAccess{u, string(created.profile), string(created.code), created.totpURL}, err
	})
	handle("PATCH /v1/users/{name}", func(r *http.Request) (int, any, error) {
		req := struct {
			Enabled   *bool     `json:"enabled"`
			Addresses addresses `json:"addresses"`
			Forbid    []string  `json:"forbid_2fa"`
			Allow     []string  `json:"allow_2fa"`
		}{}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			return 0, nil, inputError{err}
		}
		if req.Enabled == nil && req.Addresses == nil && req.Forbid == nil && req.Allow == nil {
			return 0, nil, inputError{errors.New("enabled, addresses, forbid_2fa or allow_2fa is missing")}
		}
		name := r.PathValue("name")
		var changes []func([]byte) ([]byte, error)
		if req.Addresses != nil {
			changes = append(changes, addressChange(name, req.Addresses))
		}
		if req.Forbid != nil || req.Allow != nil {
			var lists [2][]string
			for i, names := range [][]string{req.Forbid, req.Allow} {
				if names == nil {
					continue
				}
				var err error
				if lists[i], err = parseFactors(names); err != nil {
					return 0, nil, err
				}
			}
			changes = append(changes, factorChange(name, lists[0], lists[1]))
		}
		if len(changes) > 0 { // first, because it can be refused, and then as a whole
			if err := changeConfig(func(data []byte) (_ []byte, err error) {
				for _, change := range changes {
					if data, err = change(data); err != nil {
						return nil, err
					}
				}
				return data, nil
			}); err != nil {
				return 0, nil, err
			}
		}
		if req.Enabled != nil {
			if err := setEnabled(name, *req.Enabled); err != nil {
				return 0, nil, err
			}
		}
		if err := d.reload(); err != nil {
			return 0, nil, err
		}
		u, err := d.user(name)
		return http.StatusOK, u, err
	})
	handle("DELETE /v1/users/{name}", func(r *http.Request) (int, any, error) {
		if err := deleteUser(r.PathValue("name")); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, d.reload()
	})
	// For a lost device: nothing that the user had before works any longer.
	handle("POST /v1/users/{name}/reset", func(r *http.Request) (int, any, error) {
		req := struct {
			Language string `json:"language"` // of the comments in the profile
			Code     bool   `json:"import_code"`
		}{}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil && err != io.EOF { // the body is optional
			return 0, nil, inputError{err}
		}
		german, err := isGerman(req.Language)
		if err != nil {
			return 0, nil, err
		}
		name := r.PathValue("name")
		reset, err := resetUser(name, access{german, req.Code})
		if err != nil {
			return 0, nil, err
		}
		if err := d.reload(); err != nil {
			return 0, nil, err
		}
		u, err := d.user(name)
		return http.StatusOK, userAccess{u, string(reset.profile), string(reset.code), reset.totpURL}, err
	})
	handle("POST /v1/users/{name}/totp", func(r *http.Request) (int, any, error) {
		url, err := resetTOTP(r.PathValue("name"))
		if err == nil {
			err = d.reload()
		}
		return http.StatusOK, map[string]string{"totp_url": url}, err
	})
	handle("POST /v1/users/{name}/passkey-link", func(r *http.Request) (int, any, error) {
		url, err := d.server.Passkey(r.PathValue("name"), false)
		return http.StatusOK, map[string]string{"url": url}, err
	})
	handle("DELETE /v1/users/{name}/passkeys", func(r *http.Request) (int, any, error) {
		_, err := d.server.Passkey(r.PathValue("name"), true)
		if errors.Is(err, passkey.ErrNone) {
			err = nil
		}
		return http.StatusNoContent, nil, err
	})
	removeBiometric := func(r *http.Request) (int, any, error) {
		id := r.PathValue("id") // empty for all
		err := d.server.RemoveBiometric(r.PathValue("name"), id)
		if errors.Is(err, biometric.ErrNone) && id == "" {
			err = nil
		}
		return http.StatusNoContent, nil, err
	}
	handle("DELETE /v1/users/{name}/biometric-keys", removeBiometric)
	handle("DELETE /v1/users/{name}/biometric-keys/{id}", removeBiometric)
	handle("DELETE /v1/users/{name}/session", func(r *http.Request) (int, any, error) {
		err := d.server.Kick(r.PathValue("name"))
		if errors.Is(err, server.ErrNotConnected) {
			err = nil
		}
		return http.StatusNoContent, nil, err
	})
}

func (d *daemon) authenticate(r *http.Request) *conf.Token {
	scheme, secret, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return nil
	}
	hash := sha256.Sum256([]byte(strings.TrimSpace(secret)))
	for _, t := range *d.tokens.Load() {
		if subtle.ConstantTimeCompare(t.Hash[:], hash[:]) == 1 {
			return t
		}
	}
	return nil
}

func (d *daemon) users() ([]*apiUser, error) {
	c, err := load()
	if err != nil {
		return nil, err
	}
	states, err := d.server.Status()
	if err != nil {
		return nil, err
	}
	byName := map[string]*server.UserStatus{}
	for i := range states {
		byName[states[i].Name] = &states[i]
	}
	users := []*apiUser{}
	for _, cu := range c.Users {
		u := &apiUser{Name: cu.Name, Biometrics: []biometric.Info{}, Enabled: !cu.Disabled, Mode: cu.Mode(), WireGuard: cu.WireGuard, ImportUntil: optional(cu.ImportUntil), TOTP: cu.TOTP != nil, ProfileStored: cu.PrivateKey != (wgtypes.Key{})}
		u.Forbid, u.Allow, u.Forbidden = notNull(cu.Forbid), notNull(cu.Allow), []string{}
		if !cu.Device() {
			u.Forbidden = cu.Forbidden(c.Forbid)
		}
		for _, a := range cu.Addresses {
			u.Addresses = append(u.Addresses, a.Addr().String())
		}
		if st := byName[cu.Name]; st != nil {
			if st.Biometrics != nil {
				u.Biometrics = st.Biometrics
			}
			u.Passkeys, u.LoggedIn, u.Connected, u.Endpoint = st.Passkeys, st.LoggedIn, st.Connected, st.Endpoint
			u.SessionEnds, u.LastHandshake = optional(st.Expires), optional(st.LastHandshake)
			u.BytesReceived, u.BytesSent = st.Rx, st.Tx
		}
		users = append(users, u)
	}
	return users, nil
}

func (d *daemon) user(name string) (*apiUser, error) {
	users, err := d.users()
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u.Name == name {
			return u, nil
		}
	}
	return nil, conf.ErrNotFound
}

// notNull makes JSON show an empty list.
func notNull(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC().Truncate(time.Second)
	return &t
}

func isGerman(language string) (bool, error) {
	switch language {
	case "", "en":
		return false, nil
	case "de":
		return true, nil
	}
	return false, inputError{errors.New("the language must be en or de")}
}

func apiError(message string) map[string]string { return map[string]string{"error": message} }

func errorStatus(err error) int {
	var input inputError
	switch {
	case errors.As(err, &input):
		return http.StatusBadRequest
	case errors.Is(err, conf.ErrNotFound), errors.Is(err, biometric.ErrNone):
		return http.StatusNotFound
	case errors.Is(err, errExists), errors.Is(err, server.ErrNoWebURL), errors.Is(err, server.ErrDevice), errors.Is(err, server.ErrNotImported),
		errors.Is(err, server.ErrForbidden), errors.Is(err, errLockedOut), errors.Is(err, errLocalFactors):
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	if v == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("API: %v", err)
	}
}
