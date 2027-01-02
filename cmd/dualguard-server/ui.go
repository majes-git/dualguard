package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/totp"
	"github.com/skip2/go-qrcode"
	"golang.org/x/term"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The management UI is a page that uses the endpoints of the REST API with a
// cookie instead of a token. In addition it can show the profile and the TOTP
// secret of a user.

//go:embed ui
var uiFiles embed.FS

const (
	minPassword    = 12
	uiIdle         = 30 * time.Minute
	uiLifetime     = 12 * time.Hour
	uiCookie       = "dualguard"
	freePasswords  = 5 // wrong logins of an address before it has to wait
	passwordDelay  = time.Minute
	maxPasswordTry = time.Hour
)

type ui struct {
	d         *daemon
	webURL    bool // users can have passkeys
	endpoint  string
	passwords chan struct{} // limits the memory for hashing

	mu        sync.Mutex
	admin     *conf.Admin // that verifier and sessions belong to
	verifier  *totp.Verifier
	sessions  map[[sha256.Size]byte]*uiSession // by the hash of the cookie
	addresses map[netip.Prefix]*uiFailures
}

type uiSession struct{ used, started time.Time }

type uiFailures struct {
	count int
	until time.Time
}

// loginError is a refused login. The page translates the code.
type loginError struct {
	Code       string `json:"error"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

func (e *loginError) Error() string { return e.Code }

func (d *daemon) ui(c *conf.Server) http.Handler {
	return newUI(d, c).handler()
}

func newUI(d *daemon, c *conf.Server) *ui {
	return &ui{
		d: d, webURL: c.WebURL != "", endpoint: c.Endpoint, passwords: make(chan struct{}, 2),
		sessions: map[[sha256.Size]byte]*uiSession{}, addresses: map[netip.Prefix]*uiFailures{},
	}
}

func (u *ui) handler() http.Handler {
	mux := http.NewServeMux()
	for path, file := range map[string]string{"/{$}": "index.html", "/app.js": "app.js", "/app.css": "app.css", "/logo.svg": "logo.svg"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, uiFiles, "ui/"+file) })
	}
	mux.HandleFunc("GET /session", func(w http.ResponseWriter, r *http.Request) {
		answer := map[string]any{"valid": u.valid(r, true, time.Now()), "setup": u.d.admin.Load() != nil}
		if answer["valid"] == true {
			answer["passkeys"], answer["endpoint"] = u.webURL, u.endpoint
		}
		writeJSON(w, http.StatusOK, answer)
	})
	mux.HandleFunc("POST /session", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Password, Code string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError("invalid request"))
			return
		}
		address := remoteAddress(r)
		token, err := u.logIn(address, req.Password, req.Code, time.Now())
		if err != nil {
			log.Printf("UI: login from %s refused: %v", address, err)
			writeJSON(w, http.StatusUnauthorized, err)
			return
		}
		log.Printf("UI: login from %s", address)
		http.SetCookie(w, sessionCookie(r, token, int(uiLifetime.Seconds())))
		writeJSON(w, http.StatusNoContent, nil)
	})
	mux.HandleFunc("DELETE /session", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(uiCookie); err == nil {
			u.mu.Lock()
			delete(u.sessions, sha256.Sum256([]byte(c.Value)))
			u.mu.Unlock()
		}
		http.SetCookie(w, sessionCookie(r, "", -1))
		writeJSON(w, http.StatusNoContent, nil)
	})

	handle := func(pattern string, f endpoint) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			// The page asks for the list again and again, which is no sign that
			// somebody is there.
			if !u.valid(r, r.URL.Path != "/v1/users" || r.Method != http.MethodGet, time.Now()) {
				writeJSON(w, http.StatusUnauthorized, apiError("not logged in"))
				return
			}
			endpoint(func(r *http.Request) (int, any, error) {
				status, answer, err := f(r)
				if access, ok := answer.(userAccess); ok && err == nil {
					answer, err = withCodes(access)
				}
				return status, answer, err
			}).serve(w, r, "UI: "+remoteAddress(r).String())
		})
	}
	u.d.handleUsers(handle)
	handle("GET /v1/users/{name}/profile", func(r *http.Request) (int, any, error) {
		german, err := isGerman(r.URL.Query().Get("language"))
		if err != nil {
			return 0, nil, err
		}
		p, err := storedProfile(r.PathValue("name"), german)
		return http.StatusOK, p, err
	})
	handle("POST /v1/users/{name}/profile", func(r *http.Request) (int, any, error) {
		name := r.PathValue("name")
		german, err := isGerman(r.URL.Query().Get("language"))
		if err != nil {
			return 0, nil, err
		}
		reset, err := resetKeys(name, access{german, r.URL.Query().Has("code")})
		if err != nil {
			return 0, nil, err
		}
		if err := u.d.reload(); err != nil {
			return 0, nil, err
		}
		p, err := storedProfile(name, german)
		if err == nil && reset.code != nil {
			p.Import = string(reset.code)
			p.QR, err = qrcode.Encode(p.Import, qrcode.Low, -6)
		}
		return http.StatusOK, p, err
	})

	// SameSite in the cookie does not cover other ports and subdomains.
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		protected.ServeHTTP(w, r)
	})
}

func sessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	// Without TLS the server is on 127.0.0.1, behind a proxy or an SSH tunnel.
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	return &http.Cookie{
		Name: uiCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	}
}

// remoteAddress returns the address of the browser. Only a proxy on this
// computer may name another one.
func remoteAddress(r *http.Request) netip.Addr {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	a, _ := netip.ParseAddr(host)
	if a.IsLoopback() {
		forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if f, err := netip.ParseAddr(strings.TrimSpace(forwarded[len(forwarded)-1])); err == nil {
			a = f
		}
	}
	return a.Unmap().WithZone("")
}

// refresh drops everything that belongs to an earlier password. The caller
// holds the lock.
func (u *ui) refresh() *conf.Admin {
	admin := u.d.admin.Load()
	if admin == nil || u.admin == nil || admin.Password != u.admin.Password || string(admin.TOTP) != string(u.admin.TOTP) {
		clear(u.sessions)
		u.verifier = nil
		if admin != nil {
			u.verifier = totp.NewVerifier(admin.TOTP)
		}
	}
	u.admin = admin
	return admin
}

func (u *ui) valid(r *http.Request, extend bool, now time.Time) bool {
	c, err := r.Cookie(uiCookie)
	if err != nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.refresh()
	key := sha256.Sum256([]byte(c.Value))
	s := u.sessions[key]
	if s == nil {
		return false
	}
	if now.Sub(s.used) > uiIdle || now.Sub(s.started) > uiLifetime {
		delete(u.sessions, key)
		return false
	}
	if extend {
		s.used = now
	}
	return true
}

// logIn returns the cookie of a new session. Wrong passwords only lock out the
// address that they come from. The limit for codes applies to everybody, but
// it takes the password to reach it.
func (u *ui) logIn(address netip.Addr, password, code string, now time.Time) (string, error) {
	bits := 32
	if address.Is6() {
		bits = 64
	}
	network, _ := address.Prefix(bits)
	u.mu.Lock()
	admin := u.refresh()
	if admin == nil {
		u.mu.Unlock()
		return "", &loginError{Code: "setup"}
	}
	if len(u.addresses) > 10000 {
		for n, f := range u.addresses {
			if now.After(f.until) {
				delete(u.addresses, n)
			}
		}
	}
	f := u.addresses[network]
	if f == nil {
		f = &uiFailures{}
		u.addresses[network] = f
	}
	if wait := f.until.Sub(now); wait > 0 {
		u.mu.Unlock()
		return "", &loginError{"locked", int(wait.Seconds()) + 1}
	}
	// Count first, so that requests at the same time do not get around it.
	f.count++
	if n := f.count - freePasswords; n >= 0 {
		f.until = now.Add(min(passwordDelay<<min(n, 10), maxPasswordTry))
	}
	u.mu.Unlock()

	u.passwords <- struct{}{}
	right := conf.CheckPassword(admin.Password, password)
	<-u.passwords
	if !right {
		return "", &loginError{Code: "wrong"}
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if u.refresh() != admin {
		return "", &loginError{Code: "wrong"} // changed in the meantime
	}
	if err := u.verifier.Verify(code, now); err != nil {
		var locked *totp.LockedError
		switch {
		case errors.As(err, &locked):
			return "", &loginError{"locked", int(locked.RetryAfter.Seconds()) + 1}
		case errors.Is(err, totp.ErrReused):
			return "", &loginError{Code: "reused"}
		}
		if offset, found := u.verifier.FindOffset(code, now); found {
			log.Printf("UI: the code is right for a clock that differs by %v, check the time of this server and of the authenticator", offset)
		}
		return "", &loginError{Code: "wrong"}
	}
	delete(u.addresses, network)
	for key, s := range u.sessions {
		if now.Sub(s.used) > uiIdle {
			delete(u.sessions, key)
		}
	}
	token := rand.Text() + rand.Text()
	u.sessions[sha256.Sum256([]byte(token))] = &uiSession{used: now, started: now}
	return token, nil
}

// userSecrets is what a user needs to set up a client.
type userSecrets struct {
	Profile string `json:"profile,omitempty"` // empty without a stored key
	File    string `json:"file,omitempty"`    // name for the profile
	Import  string `json:"import,omitempty"`  // one-time code, shown only once
	QR      []byte `json:"qr,omitempty"`      // PNG of the profile for a WireGuard app, or of Import
	TOTPURL string `json:"totp_url,omitempty"`
	TOTPKey string `json:"totp_key,omitempty"`
	TOTPQR  []byte `json:"totp_qr,omitempty"` // PNG
}

func storedProfile(name string, german bool) (*userSecrets, error) {
	c, err := load()
	if err != nil {
		return nil, err
	}
	for _, u := range c.Users {
		if u.Name != name {
			continue
		}
		secrets := &userSecrets{}
		if u.PrivateKey != (wgtypes.Key{}) {
			profile, err := formatProfile(c, u, u.PrivateKey, german)
			if err != nil {
				return nil, err
			}
			secrets.Profile, secrets.File = string(profile), profileFile(u.Name, u.WireGuard)
			if u.WireGuard {
				if secrets.QR, err = qrcode.Encode(secrets.Profile, qrcode.Low, -6); err != nil {
					return nil, err
				}
			}
		}
		if u.TOTP != nil {
			secrets.TOTPKey = totp.FormatSecret(u.TOTP)
			secrets.TOTPURL = totp.URL(c.Issuer, name, secrets.TOTPKey)
			if secrets.TOTPQR, err = qrcode.Encode(secrets.TOTPURL, qrcode.Medium, 440); err != nil {
				return nil, err
			}
		}
		return secrets, nil
	}
	return nil, conf.ErrNotFound
}

// manageUI is the command "ui".
func manageUI(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: dualguard-server ui setup | totp | remove")
	}
	c, err := load()
	if err != nil {
		return err
	}
	switch args[0] {
	case "setup":
		password, err := readPassword()
		if err != nil {
			return err
		}
		hash, secret := conf.HashPassword(password), totp.NewSecret()
		if err := changeConfig(func(data []byte) ([]byte, error) { return conf.SetAdmin(data, hash, secret) }); err != nil {
			return err
		}
		if err := printUITOTP(c, secret); err != nil {
			return err
		}
		if c.UIListen == "" {
			fmt.Printf("The management UI is still off. Set UIListen in %s and restart the server.\n", configPath)
		}
		return reloadIfRunning()
	case "totp":
		if c.Admin == nil {
			return errors.New(`there is no access yet, use "dualguard-server ui setup"`)
		}
		return printUITOTP(c, totp.FormatSecret(c.Admin.TOTP))
	case "remove":
		if err := changeConfig(conf.RemoveAdmin); err != nil {
			return err
		}
		fmt.Println("Removed the access to the management UI and all stored private keys.")
		if c.UIListen != "" {
			fmt.Println("Remove UIListen as well and restart the server, or it stores the keys of new users.")
		}
		return reloadIfRunning()
	}
	return errors.New("usage: dualguard-server ui setup | totp | remove")
}

func printUITOTP(c *conf.Server, secret string) error {
	url := totp.URL(c.Issuer, "Management UI", secret)
	qr, err := qrcode.New(url, qrcode.Medium)
	if err != nil {
		return err
	}
	fmt.Printf("Scan this with your authenticator app to log in to the management UI:\n\n%s\nSecret: %s\n%s\n\n", qr.ToSmallString(false), secret, url)
	return nil
}

// readPassword asks twice on a terminal. Scripts can use a pipe.
func readPassword() (string, error) {
	var password string
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		var entries [2]string
		for i, prompt := range []string{"New password for the management UI: ", "Repeat the password: "} {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return "", err
			}
			entries[i] = string(b)
		}
		if entries[0] != entries[1] {
			return "", errors.New("the passwords differ")
		}
		password = entries[0]
	} else {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		password = strings.TrimRight(line, "\r\n")
	}
	if len([]rune(password)) < minPassword {
		return "", fmt.Errorf("the password needs at least %d characters", minPassword)
	}
	return password, nil
}
