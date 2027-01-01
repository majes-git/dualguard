// Package conf reads and writes the configuration of the server and the
// profiles of the users. Both use the INI style of WireGuard.
package conf

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/majes-git/dualguard/internal/totp"
	"golang.org/x/text/unicode/norm"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	DefaultPort      = 51820
	DefaultLoginPort = 51821
	DefaultMTU       = 1420
	DefaultLifetime  = 12 * time.Hour
	DefaultRenewal   = 10 * time.Minute
	DefaultInterface = "dg0"
)

type section struct {
	name        string
	first, last int // line numbers, last is exclusive
	keys        map[string]string
}

// parseSections splits a file. Keys in lists may be repeated, which joins their
// values with a comma.
func parseSections(data []byte, lists ...string) ([]*section, error) {
	var sections []*section
	var cur *section
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff"))))
	for ; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = &section{name: strings.ToLower(line[1 : len(line)-1]), first: n, keys: map[string]string{}}
			sections = append(sections, cur)
		} else if key, value, ok := strings.Cut(line, "="); ok && cur != nil {
			key = strings.ToLower(strings.TrimSpace(key))
			value = strings.TrimSpace(value)
			if first, dup := cur.keys[key]; dup && slices.Contains(lists, key) {
				value = first + ", " + value
			} else if dup {
				return nil, fmt.Errorf("line %d: %s is set twice", n+1, key)
			}
			cur.keys[key] = value
		} else {
			return nil, fmt.Errorf("line %d: expected a [Section] or Key = Value", n+1)
		}
		cur.last = n + 1
	}
	return sections, sc.Err()
}

// decode calls the parser of every key. Unknown and missing keys are errors.
func (s *section) decode(required []string, parsers map[string]func(string) error) error {
	for key, value := range s.keys {
		parse, ok := parsers[key]
		if !ok {
			return fmt.Errorf("[%s] line %d: unknown key %q", s.name, s.first+1, key)
		}
		if err := parse(value); err != nil {
			return fmt.Errorf("[%s] line %d: %s: %w", s.name, s.first+1, key, err)
		}
	}
	for _, key := range required {
		if s.keys[key] == "" {
			return fmt.Errorf("[%s] line %d: %s is missing", s.name, s.first+1, key)
		}
	}
	return nil
}

func str(dst *string) func(string) error {
	return func(s string) error { *dst = s; return nil }
}

func key(dst *wgtypes.Key) func(string) error {
	return func(s string) (err error) { *dst, err = wgtypes.ParseKey(s); return }
}

func port(dst *uint16) func(string) error {
	return func(s string) error {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n == 0 {
			return errors.New("invalid port")
		}
		*dst = uint16(n)
		return nil
	}
}

// endpoint accepts host:port.
func endpoint(dst *string) func(string) error {
	return func(s string) error {
		*dst = s
		host, portNumber, err := net.SplitHostPort(s)
		var n uint16
		if err != nil || !hostPattern.MatchString(host) || port(&n)(portNumber) != nil {
			return errors.New("must be host:port")
		}
		return nil
	}
}

func yesNo(dst *bool) func(string) error {
	return func(s string) error {
		switch strings.ToLower(s) {
		case "yes", "on":
			*dst = true
		case "no", "off":
			*dst = false
		default:
			return errors.New("must be yes or no")
		}
		return nil
	}
}

func duration(dst *time.Duration, min time.Duration) func(string) error {
	return func(s string) error {
		d, err := time.ParseDuration(s)
		if err != nil || d < min {
			return fmt.Errorf("must be a duration of at least %v", min)
		}
		*dst = d
		return nil
	}
}

func list[T any](dst *[]T, parse func(string) (T, error)) func(string) error {
	return func(s string) error {
		*dst = nil
		for _, item := range strings.Split(s, ",") {
			if item = strings.TrimSpace(item); item == "" {
				continue
			}
			v, err := parse(item)
			if err != nil {
				return err
			}
			*dst = append(*dst, v)
		}
		return nil
	}
}

// orWord sets dst if the value is the word, and otherwise calls parse.
func orWord(dst *bool, word string, parse func(string) error) func(string) error {
	return func(s string) error {
		if *dst = strings.EqualFold(s, word); *dst {
			return nil
		}
		return parse(s)
	}
}

// parseDomain also accepts the ways in which other programs write a domain with
// all names below it.
func parseDomain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(s, "."))
	for _, prefix := range []string{"~", "*.", "."} {
		d = strings.TrimPrefix(d, prefix)
	}
	if !ValidDomain(d) {
		return "", fmt.Errorf("%q is not a domain", s)
	}
	return d, nil
}

// ValidDomain reports whether the client can give this domain to the system.
func ValidDomain(s string) bool {
	return len(s) < 254 && domainPattern.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".")
}

func route(s string) (netip.Prefix, error) {
	p, err := address(s)
	return p.Masked(), err
}

// address parses an address with an optional prefix length.
func address(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(s)
}

type User struct {
	Name         string
	PublicKey    wgtypes.Key
	PresharedKey wgtypes.Key // of the login tunnel
	PrivateKey   wgtypes.Key // zero, unless the management UI may show the profile
	Addresses    []netip.Prefix
	TOTP         []byte // nil allows only passkeys
	WireGuard    bool   // a device with a common WireGuard app and no second factor
	Basic        bool   // a device with DualGuard but no second factor
	Disabled     bool   // keeps everything but gets no access
	// ImportUntil is set while the profile waits for its import with a one-time code.
	// Until then, PublicKey and PresharedKey belong to the code, see package proto.
	ImportUntil time.Time
	// Second factors, see Factors. These go before Forbid of the server.
	Forbid, Allow []string
}

// Second factors besides TOTP. All but the first are the kinds of package biometric.
const (
	Passkey      = "passkey"
	TouchID      = "touch_id"
	WindowsHello = "windows_hello"
	Android      = "android_biometrics" // fingerprint or face
	SecurityKey  = "security_key"
	// HardwareKey signs without a person, see package hwkey. It is for computers like
	// routers, so only Allow of a user permits it.
	HardwareKey = "hardware_key"
)

// Factors are the second factors that can be forbidden. TOTP cannot, because
// setting up the others takes a code.
var Factors = []string{Passkey, TouchID, WindowsHello, Android, SecurityKey, HardwareKey}

// ParseFactor checks the name of a second factor.
func ParseFactor(s string) (string, error) {
	if s = strings.ToLower(s); s == "totp" {
		return "", errors.New("totp cannot be forbidden, because setting up the others takes a code")
	} else if !slices.Contains(Factors, s) {
		return "", fmt.Errorf("unknown second factor %q, use %s", s, strings.Join(Factors, ", "))
	}
	return s, nil
}

// Device reports whether the user is a device that is admitted all the time, without
// a login and a second factor.
func (u *User) Device() bool { return u.WireGuard || u.Basic }

// Mode returns how the user connects.
func (u *User) Mode() string {
	switch {
	case u.WireGuard:
		return ModeWireGuard
	case u.Basic:
		return ModeBasic
	}
	return ModeStrong
}

// Modes of a User.
const (
	ModeWireGuard = "wireguard"
	ModeBasic     = "basic"
	ModeStrong    = "strong"
)

// Forbids reports whether the user may not use a second factor. The list
// is Forbid of the server.
func (u *User) Forbids(factor string, server []string) bool {
	if factor == HardwareKey {
		return !slices.Contains(u.Allow, factor)
	}
	return slices.Contains(u.Forbid, factor) || slices.Contains(server, factor) && !slices.Contains(u.Allow, factor)
}

// Forbidden returns everything that Forbids is true for, except for HardwareKey, which
// is not forbidden by a rule but waits for a permission.
func (u *User) Forbidden(server []string) []string {
	list := []string{}
	for _, f := range Factors {
		if f != HardwareKey && u.Forbids(f, server) {
			list = append(list, f)
		}
	}
	return list
}

// LockedOut returns the names of the users without TOTP who may not use passkeys
// either.
func (c *Server) LockedOut() (names []string) {
	for _, u := range c.Users {
		if u.TOTP == nil && !u.Device() && u.Forbids(Passkey, c.Forbid) {
			names = append(names, u.Name)
		}
	}
	return names
}

type Server struct {
	PrivateKey wgtypes.Key // of the login tunnel
	TunnelKey  wgtypes.Key // of the data tunnel, zero without WireGuard devices
	Interface  string
	Endpoint   string // public host name, for new profiles
	Issuer     string // shown in authenticator apps
	Port       uint16
	LoginPort  uint16
	Addresses  []netip.Prefix
	Routes     []netip.Prefix
	DNS        []netip.Addr
	DNSDomains []string // the clients ask DNS only for names in these, empty for all
	Basic      Basic
	MTU        int
	Lifetime   time.Duration
	KeyRenewal time.Duration // interval of the ML-KEM exchange in a session
	// ClientCommands allows the clients to run the commands that their own
	// administrators have set. ClientMetric is for the tunnels on Windows.
	ClientCommands bool
	ClientMetric   int

	PostUp     string
	PostDown   string
	WebURL     string // public address of the web server for passkeys
	WebListen  string
	WebTLS     string // "auto", "off", or the files with certificate and key
	WebPort    uint16 // where clients reach WebListen, if a router forwards another port, or 0
	Fallback   bool   // offer the VPN over TLS on WebListen
	RequireTPM bool   // for new and stored keys of Windows Hello
	// RequireYubiKey is for new and stored hardware keys: They have to come with a
	// proof from Yubico.
	RequireYubiKey bool
	Forbid         []string // second factors, see Factors
	APIListen      string   // empty without the REST API
	APITLS         string   // like WebTLS, which is the default
	UIListen       string   // empty without the management UI
	UITLS          string   // like APITLS
	Admin          *Admin   // nil until "ui setup"
	Tokens         []*Token
	Users          []*User
}

// Basic has the settings for users without a second factor, in the modes Basic and
// WireGuard. Everything in it is optional.
type Basic struct {
	Addresses  []netip.Prefix // networks for Auto, other users do not get addresses in them
	Allow      []netip.Prefix // where the server lets them go, empty for no restriction
	Routes     []netip.Prefix
	DNS        []netip.Addr
	NoDNS      bool
	DNSDomains []string
	AllDomains bool // although there are DNSDomains for the others
}

// Admin is the access to the management UI.
type Admin struct {
	Password string // from HashPassword
	TOTP     []byte
}

// Token gives access to the REST API. Only its hash is stored.
type Token struct {
	Name string
	Hash [sha256.Size]byte
	Role string
}

// Roles of a Token.
const (
	RoleUsers = "users" // manage the users
	RoleSync  = "sync"  // read everything, including the secrets
)

// Sync tells a standby server where to get the configuration.
type Sync struct {
	From  string // address of the REST API
	Token string
}

// Peer is the other server of a pair. Both serve the users and keep each other
// up to date.
type Peer struct {
	Listen  netip.AddrPort // of this server
	Address netip.AddrPort // of the other one
	// Both servers have the same key for their certificates and recognize each
	// other by it. These are the files, first the certificate.
	TLS      [2]string
	Endpoint string // for the first configuration
}

// checkWebURL accepts what browsers accept for passkeys: https with a domain,
// or localhost for tests.
func checkWebURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme+"://"+u.Host != s {
		return errors.New("must be like https://vpn.example.com")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return errors.New("needs a domain, not an address")
	}
	if u.Scheme != "https" && u.Hostname() != "localhost" {
		return errors.New("must start with https://")
	}
	return nil
}

func ParseServer(data []byte) (*Server, error) { return ParseServerWithLocal(data, nil) }

// ParseServerWithLocal parses a configuration and the settings of this
// computer, which replace those in the [Server] section.
func ParseServerWithLocal(data, local []byte) (*Server, error) {
	sections, err := parseSections(data)
	if err != nil {
		return nil, err
	}
	replacements, _, _, err := parseLocal(local)
	if err != nil {
		return nil, fmt.Errorf("local settings: %w", err)
	}
	c := &Server{
		Interface: DefaultInterface, Port: DefaultPort, LoginPort: DefaultLoginPort,
		MTU: DefaultMTU, Lifetime: DefaultLifetime, KeyRenewal: DefaultRenewal, Issuer: "VPN",
		WebListen: ":443", WebTLS: "auto", RequireTPM: true,
	}
	tlsMode := func(dst *string) func(string) error {
		return func(s string) error {
			*dst = s
			if s != "auto" && s != "off" && len(strings.Fields(s)) != 2 {
				return errors.New("must be auto, off, or CERTIFICATE KEY")
			}
			return nil
		}
	}
	listen := func(dst *string) func(string) error {
		return func(s string) error {
			*dst = s
			_, _, err := net.SplitHostPort(s)
			return err
		}
	}
	servers := 0
	for _, s := range sections {
		switch s.name {
		case "server":
			servers++
			maps.Copy(s.keys, replacements)
			err = s.decode([]string{"privatekey", "address", "routes"}, map[string]func(string) error{
				"privatekey": key(&c.PrivateKey),
				"tunnelkey":  key(&c.TunnelKey),
				"interface":  str(&c.Interface),
				"endpoint":   str(&c.Endpoint),
				"issuer":     str(&c.Issuer),
				"port":       port(&c.Port),
				"loginport":  port(&c.LoginPort),
				"address":    list(&c.Addresses, address),
				"routes":     list(&c.Routes, route),
				"dns":        list(&c.DNS, netip.ParseAddr),
				"dnsdomains": list(&c.DNSDomains, parseDomain),
				"basicaddress": func(s string) error {
					err := list(&c.Basic.Addresses, route)(s)
					if err == nil && slices.ContainsFunc(c.Basic.Addresses, netip.Prefix.IsSingleIP) {
						return errors.New("must be networks")
					}
					return err
				},
				"basicallow":      list(&c.Basic.Allow, route),
				"basicroutes":     list(&c.Basic.Routes, route),
				"basicdns":        orWord(&c.Basic.NoDNS, "none", list(&c.Basic.DNS, netip.ParseAddr)),
				"basicdnsdomains": orWord(&c.Basic.AllDomains, "all", list(&c.Basic.DNSDomains, parseDomain)),
				"mtu": func(s string) error {
					n, err := strconv.Atoi(s)
					if err != nil || n < 576 || n > 9000 {
						return errors.New("must be between 576 and 9000")
					}
					c.MTU = n
					return nil
				},
				"sessionlifetime": duration(&c.Lifetime, time.Minute),
				"keyrenewal":      duration(&c.KeyRenewal, 10*time.Second),
				"clientcommands":  yesNo(&c.ClientCommands),
				"clientmetric":    metric(&c.ClientMetric),
				"postup":          str(&c.PostUp),
				"postdown":        str(&c.PostDown),
				"weburl": func(s string) error {
					c.WebURL = strings.TrimSuffix(s, "/")
					return checkWebURL(c.WebURL)
				},
				"weblisten":      listen(&c.WebListen),
				"webtls":         tlsMode(&c.WebTLS),
				"webport":        port(&c.WebPort),
				"fallback":       yesNo(&c.Fallback),
				"requiretpm":     yesNo(&c.RequireTPM),
				"requireyubikey": yesNo(&c.RequireYubiKey),
				"forbid2fa":      list(&c.Forbid, ParseFactor),
				"apilisten":      listen(&c.APIListen),
				"apitls":         tlsMode(&c.APITLS),
				"uilisten":       listen(&c.UIListen),
				"uitls":          tlsMode(&c.UITLS),
			})
		case "admin":
			if c.Admin != nil {
				return nil, errors.New("there must be only one [Admin] section")
			}
			c.Admin = &Admin{}
			err = s.decode([]string{"password", "totp"}, map[string]func(string) error{
				"password": func(s string) error { c.Admin.Password = s; return checkPasswordHash(s) },
				"totp":     func(s string) (err error) { c.Admin.TOTP, err = totp.ParseSecret(s); return },
			})
		case "token":
			t := &Token{}
			err = s.decode([]string{"name", "hash", "role"}, map[string]func(string) error{
				"name": func(s string) error { t.Name = s; return CheckName(s) },
				"hash": func(s string) error {
					b, err := hex.DecodeString(s)
					if err != nil || copy(t.Hash[:], b) != len(t.Hash) || len(b) != len(t.Hash) {
						return errors.New("must be a SHA-256 hash")
					}
					return nil
				},
				"role": func(s string) error {
					t.Role = s
					if s != RoleUsers && s != RoleSync {
						return errors.New("must be users or sync")
					}
					return nil
				},
			})
			c.Tokens = append(c.Tokens, t)
		case "user":
			u := &User{}
			err = s.decode([]string{"name", "publickey", "presharedkey", "address"}, map[string]func(string) error{
				"name":         str(&u.Name),
				"publickey":    key(&u.PublicKey),
				"presharedkey": key(&u.PresharedKey),
				"address": func(s string) error {
					if err := list(&u.Addresses, address)(s); err != nil {
						return err
					}
					for _, a := range u.Addresses {
						if !a.IsSingleIP() {
							return errors.New("must be single addresses")
						}
					}
					return nil
				},
				"totp":       func(s string) (err error) { u.TOTP, err = totp.ParseSecret(s); return },
				"privatekey": key(&u.PrivateKey),
				"wireguard":  yesNo(&u.WireGuard),
				"basic":      yesNo(&u.Basic),
				"importuntil": func(s string) (err error) {
					u.ImportUntil, err = time.Parse(time.RFC3339, s)
					return
				},
				"disabled":  yesNo(&u.Disabled),
				"forbid2fa": list(&u.Forbid, ParseFactor),
				"allow2fa":  list(&u.Allow, ParseFactor),
			})
			for _, f := range u.Forbid {
				if err == nil && slices.Contains(u.Allow, f) {
					err = fmt.Errorf("user %s: %s is both in Forbid2FA and in Allow2FA", u.Name, f)
				}
			}
			if err == nil && u.WireGuard && u.Basic {
				err = fmt.Errorf("user %s: WireGuard and Basic exclude each other", u.Name)
			}
			if err == nil && u.Device() && u.TOTP != nil {
				err = fmt.Errorf("user %s: devices without a second factor have no TOTP", u.Name)
			}
			if err == nil && !u.ImportUntil.IsZero() && (u.WireGuard || u.PrivateKey != (wgtypes.Key{})) {
				err = fmt.Errorf("user %s: ImportUntil does not go together with WireGuard or PrivateKey", u.Name)
			}
			if err == nil && u.PrivateKey != (wgtypes.Key{}) && u.PrivateKey.PublicKey() != u.PublicKey {
				err = fmt.Errorf("user %s: PrivateKey and PublicKey do not belong together", u.Name)
			}
			c.Users = append(c.Users, u)
		default:
			err = fmt.Errorf("line %d: unknown section [%s]", s.first+1, s.name)
		}
		if err != nil {
			return nil, err
		}
	}
	if servers != 1 {
		return nil, errors.New("there must be exactly one [Server] section")
	}
	if c.Port == c.LoginPort {
		return nil, errors.New("Port and LoginPort must differ")
	}
	if err := c.checkAPI(); err != nil {
		return nil, err
	}
	if c.Fallback && c.FallbackURL() == "" {
		return nil, errors.New("Fallback needs WebURL or Endpoint")
	}
	if err := c.checkDevices(); err != nil {
		return nil, err
	}
	return c, c.checkUnique()
}

// ParseSync returns the [Sync] section of the local settings.
func ParseSync(local []byte) (*Sync, error) {
	_, sync, _, err := parseLocal(local)
	if err == nil && sync == nil {
		err = errors.New("the [Sync] section is missing")
	}
	return sync, err
}

// ParsePeer returns the [Peer] section of the local settings, or nil.
func ParsePeer(local []byte) (*Peer, error) {
	server, _, peer, err := parseLocal(local)
	if err != nil || peer == nil {
		return nil, err
	}
	files := strings.Fields(cmp.Or(server["apitls"], server["webtls"]))
	if len(files) != 2 {
		return nil, errors.New("[Peer] needs WebTLS with a certificate and a key in the local settings")
	}
	peer.TLS, peer.Endpoint = [2]string(files), server["endpoint"]
	return peer, nil
}

func parseLocal(data []byte) (map[string]string, *Sync, *Peer, error) {
	sections, err := parseSections(data)
	if err != nil {
		return nil, nil, nil, err
	}
	var server map[string]string
	var sync *Sync
	var peer *Peer
	addrPort := func(dst *netip.AddrPort) func(string) error {
		return func(s string) (err error) { *dst, err = netip.ParseAddrPort(s); return }
	}
	for _, s := range sections {
		switch {
		case s.name == "server" && server == nil:
			server = s.keys
		case s.name == "sync" && sync == nil:
			sync = &Sync{}
			if err := s.decode([]string{"from", "token"}, map[string]func(string) error{
				"from": func(s string) error {
					u, err := url.Parse(s)
					if err != nil || u.Host == "" || u.Scheme+"://"+u.Host != strings.TrimSuffix(s, "/") {
						return errors.New("must be like https://vpn1.example.com:8444")
					}
					if u.Scheme != "https" && !isLoopback(u.Hostname()) {
						return errors.New("must start with https://")
					}
					sync.From = strings.TrimSuffix(s, "/")
					return nil
				},
				"token": str(&sync.Token),
			}); err != nil {
				return nil, nil, nil, err
			}
		case s.name == "peer" && peer == nil:
			peer = &Peer{}
			if err := s.decode([]string{"listen", "address"}, map[string]func(string) error{
				"listen": addrPort(&peer.Listen), "address": addrPort(&peer.Address),
			}); err != nil {
				return nil, nil, nil, err
			}
			if peer.Listen == peer.Address {
				return nil, nil, nil, errors.New("Listen and Address in [Peer] must differ")
			}
		default:
			return nil, nil, nil, fmt.Errorf("line %d: unexpected section [%s]", s.first+1, s.name)
		}
	}
	return server, sync, peer, nil
}

func isLoopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.IsLoopback()
}

func (c *Server) checkAPI() error {
	names := map[string]bool{}
	for _, t := range c.Tokens {
		if names[t.Name] {
			return fmt.Errorf("token %s: name is used twice", t.Name)
		}
		names[t.Name] = true
	}
	if err := c.checkListener("API", c.APIListen, &c.APITLS); err != nil {
		return err
	}
	return c.checkListener("UI", c.UIListen, &c.UITLS)
}

// checkListener makes sure that secrets only travel encrypted.
func (c *Server) checkListener(name, listen string, tls *string) error {
	if listen == "" {
		return nil
	}
	if *tls == "" {
		*tls = c.WebTLS
	}
	if *tls == "auto" && c.WebURL == "" {
		return fmt.Errorf("the %s needs %[1]sTLS with a certificate, or WebURL", name)
	}
	host, _, _ := net.SplitHostPort(listen)
	if *tls == "off" && !isLoopback(host) {
		return fmt.Errorf("without TLS, %sListen must be on 127.0.0.1", name)
	}
	return nil
}

// FallbackURL is where clients reach the VPN over TLS. It is empty if that is
// off.
func (c *Server) FallbackURL() string {
	switch {
	case !c.Fallback:
		return ""
	case c.WebURL != "" || c.Endpoint == "":
		return c.WebURL
	}
	host := c.Endpoint
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	_, port, _ := net.SplitHostPort(c.WebListen)
	if c.WebTLS == "off" { // a reverse proxy has the usual port
		port = "443"
	}
	if c.WebPort != 0 {
		port = strconv.Itoa(int(c.WebPort))
	}
	if port != "443" {
		host += ":" + port
	}
	return "https://" + host
}

// CheckFallback checks an address from FallbackURL.
func CheckFallback(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || !hostPattern.MatchString(u.Hostname()) || "https://"+u.Host != s {
		return errors.New("must be like https://vpn.example.com")
	}
	return nil
}

func (c *Server) checkUnique() error {
	names, keys, addrs := map[string]bool{}, map[wgtypes.Key]bool{}, map[netip.Addr]bool{}
	for _, a := range c.Addresses {
		addrs[a.Addr()] = true
	}
	for _, u := range c.Users {
		if err := CheckName(u.Name); err != nil {
			return err
		}
		if names[u.Name] || keys[u.PublicKey] {
			return fmt.Errorf("user %s: name or public key is used twice", u.Name)
		}
		names[u.Name], keys[u.PublicKey] = true, true
		for _, a := range u.Addresses {
			if addrs[a.Addr()] {
				return fmt.Errorf("user %s: address %s is used twice", u.Name, a.Addr())
			}
			addrs[a.Addr()] = true
			if c.Manual(a.Addr().Is4()) && !a.Addr().IsGlobalUnicast() {
				return fmt.Errorf("user %s: address %s is not possible", u.Name, a.Addr())
			}
			if !c.contains(a.Addr()) && !c.Manual(a.Addr().Is4()) && !(u.Device() && within(c.Basic.Addresses, a.Addr())) {
				return fmt.Errorf("user %s: address %s is outside of the networks in Address", u.Name, a.Addr())
			}
		}
	}
	return nil
}

// checkDevices makes sure that the profiles of WireGuard devices stay valid.
func (c *Server) checkDevices() error {
	if c.TunnelKey == c.PrivateKey {
		return errors.New("TunnelKey and PrivateKey must differ")
	}
	for _, u := range c.Users {
		if u.Device() && c.TunnelKey == (wgtypes.Key{}) {
			return fmt.Errorf("user %s: devices without a second factor need TunnelKey in [Server]", u.Name)
		}
	}
	return nil
}

func (c *Server) contains(a netip.Addr) bool { return within(c.Addresses, a) }

func within(networks []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return n.Contains(a) })
}

// ForDevices returns what users without a second factor get instead of Routes, DNS and
// DNSDomains. The routes always cover the DNS servers.
func (c *Server) ForDevices() (routes []netip.Prefix, dns []netip.Addr, domains []string) {
	b := &c.Basic
	for _, list := range [][]netip.Prefix{b.Routes, b.Allow, c.Routes} {
		if len(list) > 0 {
			routes = slices.Clone(list)
			break
		}
	}
	if dns = b.DNS; len(dns) == 0 && !b.NoDNS {
		dns = c.DNS
	}
	for _, a := range dns {
		if !within(routes, a) {
			routes = append(routes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if domains = b.DNSDomains; len(domains) == 0 && !b.AllDomains {
		domains = c.DNSDomains
	}
	return routes, dns, domains
}

// Manual reports whether users can have any IPv4 address, or IPv6 address, because
// the server has a single one like 10.9.0.1/32 instead of a network.
func (c *Server) Manual(v4 bool) bool {
	return slices.ContainsFunc(c.Addresses, func(a netip.Prefix) bool { return a.Addr().Is4() == v4 && a.IsSingleIP() })
}

// Auto stands for the next free addresses in the networks of the server.
const Auto = "auto"

// Assign returns the addresses that a user gets for a list of addresses, networks
// and Auto. A network stands for its next free address. Auto adds an address for
// each IP version that the list does not have, if the server has a network for it.
// A user who already has a matching address keeps it. Users without a second factor get theirs
// from the networks for them, if there are any, and the others do not.
func (c *Server) Assign(u *User, items []string) ([]netip.Prefix, error) {
	used := map[netip.Addr]bool{}
	for _, n := range c.Addresses {
		used[n.Addr()] = true
	}
	for _, other := range c.Users {
		if other.Name == u.Name {
			continue
		}
		for _, a := range other.Addresses {
			used[a.Addr()] = true
		}
	}
	networks, other := c.Addresses, c.Basic.Addresses
	if u.Device() {
		if other = nil; len(c.Basic.Addresses) > 0 {
			networks = c.Basic.Addresses
		}
	}
	var wanted []netip.Prefix
	auto := false
	for _, s := range items {
		if s = strings.TrimSpace(s); strings.EqualFold(s, Auto) {
			auto = true
			continue
		}
		p, err := address(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not a valid address", s)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("%s is not a network, that would be %s", p, p.Masked())
		}
		if p.IsSingleIP() {
			if used[p.Addr()] {
				return nil, fmt.Errorf("address %s is used twice", p.Addr())
			}
			used[p.Addr()] = true
		}
		wanted = append(wanted, p)
	}
	next := func(network netip.Prefix, skip []netip.Prefix) (netip.Prefix, bool) {
		for _, a := range u.Addresses {
			if network.Contains(a.Addr()) && !used[a.Addr()] && !within(skip, a.Addr()) {
				used[a.Addr()] = true
				return a, true
			}
		}
		// The first and the last address of a network have a special meaning.
		for a := network.Masked().Addr().Next(); network.Contains(a.Next()); a = a.Next() {
			if i := slices.IndexFunc(skip, func(n netip.Prefix) bool { return n.Contains(a) }); i >= 0 {
				a = last(skip[i])
				continue
			}
			if !used[a] {
				used[a] = true
				return netip.PrefixFrom(a, a.BitLen()), true
			}
		}
		return netip.Prefix{}, false
	}
	var result []netip.Prefix
	for _, p := range wanted {
		if !p.IsSingleIP() {
			var ok bool
			if p, ok = next(p, nil); !ok {
				return nil, errNoFreeAddress
			}
		}
		result = append(result, p)
	}
	for _, v4 := range []bool{true, false} {
		if !auto || slices.ContainsFunc(result, func(a netip.Prefix) bool { return a.Addr().Is4() == v4 }) {
			continue
		}
		found, full := false, false
		for _, network := range networks {
			if network.Addr().Is4() != v4 || network.IsSingleIP() || found {
				continue
			}
			var a netip.Prefix
			if a, found = next(network, other); found {
				result = append(result, a)
			}
			full = !found
		}
		if full {
			return nil, errNoFreeAddress
		}
	}
	if len(result) == 0 {
		if auto {
			return nil, errors.New("auto needs a network in Address of the server, not only single addresses")
		}
		return nil, errors.New("the user needs an address, or auto for the next free one")
	}
	return result, nil
}

// last returns the last address of a network.
func last(network netip.Prefix) netip.Addr {
	b := network.Addr().AsSlice()
	for i := network.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

var errNoFreeAddress = errors.New("no free address in the network")

// HostRoutes returns the addresses of users that are outside of the networks of the
// server. The system needs routes for them.
func (c *Server) HostRoutes() []netip.Prefix {
	var routes []netip.Prefix
	for _, u := range c.Users {
		for _, a := range u.Addresses {
			if !c.contains(a.Addr()) {
				routes = append(routes, a)
			}
		}
	}
	return routes
}

// CheckService makes sure that a client reaches the server through the tunnel,
// to renew its key. The server listens on its first address.
func (c *Server) CheckService(u *User) error {
	service := c.Addresses[0].Addr()
	for _, a := range u.Addresses {
		if a.Addr().Is4() == service.Is4() {
			return nil
		}
	}
	if u.Device() { // has nothing to renew
		return nil
	}
	version := "IPv6"
	if service.Is4() {
		version = "IPv4"
	}
	return fmt.Errorf("the user needs an %s address to reach the server at %s", version, service)
}

func texts[T fmt.Stringer](items []T) []string {
	var s []string
	for _, item := range items {
		s = append(s, item.String())
	}
	return s
}

func join[T fmt.Stringer](items []T) string { return strings.Join(texts(items), ", ") }

// FormatUser returns the [User] section of a new user. Without a secret, the
// user needs a passkey, unless it is a device.
func FormatUser(u *User, secret string) string {
	text := fmt.Sprintf("\n[User]\nName = %s\nPublicKey = %s\nPresharedKey = %s\nAddress = %s\n",
		u.Name, u.PublicKey, u.PresharedKey, join(u.Addresses))
	if secret != "" {
		text += "TOTP = " + secret + "\n"
	}
	if u.WireGuard {
		text += "WireGuard = yes\n"
	}
	if u.Basic {
		text += "Basic = yes\n"
	}
	if !u.ImportUntil.IsZero() {
		text += "ImportUntil = " + u.ImportUntil.UTC().Format(time.RFC3339) + "\n"
	}
	if len(u.Forbid) > 0 {
		text += "Forbid2FA = " + strings.Join(u.Forbid, ", ") + "\n"
	}
	if len(u.Allow) > 0 {
		text += "Allow2FA = " + strings.Join(u.Allow, ", ") + "\n"
	}
	if u.PrivateKey != (wgtypes.Key{}) {
		text += "PrivateKey = " + u.PrivateKey.String() + "\n"
	}
	return text
}

// FormatToken returns the [Token] section of a new token.
func FormatToken(name, token, role string) string {
	return fmt.Sprintf("\n[Token]\nName = %s\nHash = %x\nRole = %s\n", name, sha256.Sum256([]byte(token)), role)
}

// ErrNotFound means that there is no user or token with the name.
var ErrNotFound = errors.New("not found")

// SetAdmin replaces the access to the management UI.
func SetAdmin(data []byte, passwordHash, secret string) ([]byte, error) {
	if rest, err := removeSection(data, "admin", ""); err == nil {
		data = rest
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	return fmt.Appendf(data, "\n[Admin]\nPassword = %s\nTOTP = %s\n", passwordHash, secret), nil
}

// RemoveAdmin removes the access to the management UI and the private keys
// that are stored for it.
func RemoveAdmin(data []byte) ([]byte, error) {
	if rest, err := removeSection(data, "admin", ""); err == nil {
		data = rest
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	sections, err := parseSections(data)
	if err != nil {
		return nil, err
	}
	lines := strings.SplitAfter(string(data), "\n")
	for _, s := range sections {
		for i := s.first; i < s.last && s.name == "user"; i++ {
			if key, _, _ := strings.Cut(lines[i], "="); strings.EqualFold(strings.TrimSpace(key), "privatekey") {
				lines[i] = ""
			}
		}
	}
	return []byte(strings.Join(lines, "")), nil
}

// SetUserKey replaces or adds one line of a user. An empty value removes it.
func SetUserKey(data []byte, name, key, value string) ([]byte, error) {
	return setKey(data, "user", name, key, value)
}

// SetServerKey does the same in the [Server] section.
func SetServerKey(data []byte, key, value string) ([]byte, error) {
	return setKey(data, "server", "", key, value)
}

func setKey(data []byte, kind, name, key, value string) ([]byte, error) {
	sections, err := parseSections(data)
	if err != nil {
		return nil, err
	}
	for _, s := range sections {
		if s.name != kind || s.keys["name"] != name {
			continue
		}
		lines := strings.Split(string(data), "\n")
		line, found := key+" = "+value, false
		for i := s.first; i < s.last; i++ {
			if k, _, _ := strings.Cut(lines[i], "="); strings.EqualFold(strings.TrimSpace(k), key) {
				if value == "" {
					lines = slices.Delete(lines, i, i+1)
					break // a key exists only once
				}
				lines[i], found = line, true
			}
		}
		if !found && value != "" {
			lines = slices.Insert(lines, s.last, line)
		}
		return []byte(strings.Join(lines, "\n")), nil
	}
	return nil, fmt.Errorf("%s %q: %w", kind, name, ErrNotFound)
}

// RemoveUser cuts the section of a user out of a server configuration and
// leaves the rest as it is.
func RemoveUser(data []byte, name string) ([]byte, error) { return removeSection(data, "user", name) }

// RemoveToken does the same for a token.
func RemoveToken(data []byte, name string) ([]byte, error) {
	return removeSection(data, "token", name)
}

func removeSection(data []byte, kind, name string) ([]byte, error) {
	sections, err := parseSections(data)
	if err != nil {
		return nil, err
	}
	for _, s := range sections {
		if s.name == kind && s.keys["name"] == name {
			lines := strings.SplitAfter(string(data), "\n")
			first := s.first
			if first > 0 && strings.TrimSpace(lines[first-1]) == "" {
				first--
			}
			return []byte(strings.Join(lines[:first], "") + strings.Join(lines[s.last:], "")), nil
		}
	}
	return nil, fmt.Errorf("%s %q: %w", kind, name, ErrNotFound)
}

// Profile is what a client needs to log in. It does not contain the TOTP
// secret, because that belongs on another device. With WireGuard set, it is for
// a common WireGuard server without a login, and only Name, PrivateKey and
// LocalNetwork are in use besides.
type Profile struct {
	Name         string
	PrivateKey   wgtypes.Key
	PresharedKey wgtypes.Key
	ServerKey    wgtypes.Key
	Endpoint     string // host:port of the login tunnel

	// Fallback is the address for the VPN over TLS. The server sends it with
	// every login, so it follows changes there.
	Fallback   string
	NoFallback bool // never use it

	// These replace the values from the server if they are set.
	Routes []netip.Prefix
	DNS    []netip.Addr
	NoDNS  bool // keep the DNS servers of the computer
	// DNSDomains limits the DNS servers of the VPN to names in these domains.
	DNSDomains   []string
	NoDNSDomains bool // ask them for all names

	// LocalNetwork allows the local network beside a full tunnel on Windows.
	// The other systems never block it.
	LocalNetwork bool

	// Metric is the priority of the tunnel on Windows, which decides about the
	// order of the DNS servers. 0 takes the one from the server, if it has any.
	Metric   int
	NoMetric bool // leave it to the system in any case

	// Basic means that the server has admitted this device and wants no login. The
	// client only asks it for the settings.
	Basic bool

	German bool // language of the comments

	WireGuard *WireGuard
}

// NoLogin reports whether the profile connects without a second factor.
func (p *Profile) NoLogin() bool { return p.WireGuard != nil || p.Basic }

// Hidden stands for the secrets of a profile while a user edits it.
const Hidden = "(hidden)"

func ParseProfile(data []byte) (*Profile, error) {
	p, _, err := ParseImported(data)
	return p, err
}

// ParseImported also returns the names of the settings that are ignored.
// WireGuard configurations may lack a name.
func ParseImported(data []byte) (p *Profile, ignored []string, err error) {
	return parseProfile(data, nil)
}

// ParseEdited parses an edited profile and takes hidden secrets from the old
// one.
func ParseEdited(data []byte, old *Profile) (*Profile, error) {
	p, _, err := parseProfile(data, old)
	if err == nil && p.Name == "" {
		err = errors.New("Name is missing")
	}
	return p, err
}

func parseProfile(data []byte, old *Profile) (*Profile, []string, error) {
	sections, err := parseSections(data, listSettings...)
	if err != nil {
		return nil, nil, err
	}
	if isWireGuard(sections) {
		return parseWireGuard(sections, old)
	}
	if len(sections) != 1 || sections[0].name != "profile" {
		return nil, nil, errors.New("neither a DualGuard profile nor a WireGuard configuration")
	}
	if err := refuseCommands(sections[0]); err != nil {
		return nil, nil, err
	}
	// The comments tell the language, so it stays when the client stores the file.
	p := &Profile{German: bytes.Contains(data, []byte(profileComments[true].server))}
	secret := func(dst *wgtypes.Key, get func(*Profile) wgtypes.Key) func(string) error {
		return func(s string) error {
			if s == Hidden && old != nil {
				*dst = get(old)
				return nil
			}
			return key(dst)(s)
		}
	}
	err = sections[0].decode([]string{"name", "privatekey", "presharedkey", "serverkey", "endpoint"}, map[string]func(string) error{
		"name": profileName(&p.Name),
		"mode": func(s string) error {
			if p.Basic = strings.EqualFold(s, ModeBasic); !p.Basic && !strings.EqualFold(s, ModeStrong) {
				return errors.New("must be basic or strong")
			}
			return nil
		},
		"privatekey":   secret(&p.PrivateKey, func(old *Profile) wgtypes.Key { return old.PrivateKey }),
		"presharedkey": secret(&p.PresharedKey, func(old *Profile) wgtypes.Key { return old.PresharedKey }),
		"serverkey":    key(&p.ServerKey),
		"routes":       list(&p.Routes, route),
		"localnetwork": yesNo(&p.LocalNetwork),
		"metric": func(s string) error {
			if p.NoMetric = strings.EqualFold(s, "auto"); p.NoMetric {
				return nil
			}
			return metric(&p.Metric)(s)
		},
		"fallback": func(s string) error {
			if p.NoFallback = strings.EqualFold(s, "off"); p.NoFallback {
				return nil
			}
			p.Fallback = strings.TrimSuffix(s, "/")
			return CheckFallback(p.Fallback)
		},
		"dns":        orWord(&p.NoDNS, "none", list(&p.DNS, netip.ParseAddr)),
		"dnsdomains": orWord(&p.NoDNSDomains, "all", list(&p.DNSDomains, parseDomain)),
		"endpoint":   endpoint(&p.Endpoint),
	})
	if err != nil {
		return nil, nil, err
	}
	return p, nil, nil
}

func (p *Profile) Format() []byte {
	return append([]byte(profileComments[p.German].secret+"\n"), p.format(wgtypes.Key.String)...)
}

// profileComments are the comments in English and German.
var profileComments = map[bool]struct{ secret, server, domains, fallback, local, metric string }{
	false: {
		"# Keep this file secret.",
		`# These replace the values from the server. "DNS = none" keeps the DNS servers of this computer.`,
		`# Only names in these domains go to the DNS servers of the VPN. "all" sends every name there.`,
		`# For networks that block the VPN. It comes from the server, "off" disables it.`,
		"# Windows: Devices with private addresses stay reachable beside the tunnel.",
		"# Windows: Networks with a smaller number come first, for example for DNS.",
	},
	true: {
		"# Diese Datei geheim halten.",
		`# Diese Werte ersetzen die vom Server. "DNS = none" behält die DNS-Server dieses Computers.`,
		`# Nur Namen aus diesen Domains gehen an die DNS-Server des VPN. "all" schickt alle dorthin.`,
		`# Für Netze, die das VPN blockieren. Der Wert kommt vom Server, "off" schaltet es ab.`,
		"# Windows: Geräte mit privaten Adressen bleiben neben dem Tunnel erreichbar.",
		"# Windows: Netze mit einer kleineren Zahl haben Vorrang, zum Beispiel bei DNS.",
	},
}

// FormatEditable returns the profile without its secrets, for ParseEdited.
func (p *Profile) FormatEditable() []byte {
	return p.format(func(wgtypes.Key) string { return Hidden })
}

func (p *Profile) format(secret func(wgtypes.Key) string) []byte {
	if p.WireGuard != nil {
		return p.WireGuard.format(p, secret)
	}
	routes, dns := "#Routes = 10.0.0.0/8, 192.168.0.0/16", "#DNS = 10.0.0.53"
	if len(p.Routes) > 0 {
		routes = "Routes = " + join(p.Routes)
	}
	if p.NoDNS {
		dns = "DNS = none"
	} else if len(p.DNS) > 0 {
		dns = "DNS = " + join(p.DNS)
	}
	domains := strings.Join(p.DNSDomains, ", ")
	if p.NoDNSDomains {
		domains = "all"
	}
	if domains != "" {
		domains = "\n" + profileComments[p.German].domains + "\nDNSDomains = " + domains + "\n"
	}
	fallback := ""
	if p.NoFallback {
		fallback = "off"
	} else if p.Fallback != "" {
		fallback = p.Fallback
	}
	if fallback != "" {
		fallback = "\n" + profileComments[p.German].fallback + "\nFallback = " + fallback + "\n"
	}
	local := ""
	if p.LocalNetwork {
		local = "\n" + profileComments[p.German].local + "\nLocalNetwork = yes\n"
	}
	metric := ""
	if p.NoMetric {
		metric = "auto"
	} else if p.Metric != 0 {
		metric = strconv.Itoa(p.Metric)
	}
	if metric != "" {
		metric = "\n" + profileComments[p.German].metric + "\nMetric = " + metric + "\n"
	}
	mode := ""
	if p.Basic {
		mode = "\nMode = " + ModeBasic
	}
	return fmt.Appendf(nil, `[Profile]
Name = %s%s
PrivateKey = %s
PresharedKey = %s
ServerKey = %s
Endpoint = %s

%s
%s
%s
%s%s%s%s`, p.Name, mode, secret(p.PrivateKey), secret(p.PresharedKey), p.ServerKey, p.Endpoint, profileComments[p.German].server, routes, dns, domains, fallback, local, metric)
}

var (
	namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,47}$`)
	hostPattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)
)

// CheckName is for names on the server, which are also in URLs and commands. It
// makes sure that a name is also a harmless file name.
func CheckName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("invalid name %q: use up to 48 letters, digits and _.@-", name)
	}
	return nil
}

// profilePattern has no characters that a file name, a shell or a menu treats
// specially, except for single spaces inside.
var profilePattern = regexp.MustCompile(`^[\p{L}\p{N}]( ?[\p{L}\p{M}\p{N}_.@-])*$`)

// CheckProfileName is for names on the client, where only people read them. All
// names that CheckName allows are valid here, too.
func CheckProfileName(name string) error {
	if !profilePattern.MatchString(name) || utf8.RuneCountInString(name) > 48 {
		return fmt.Errorf("invalid name %q: use up to 48 letters, digits, single spaces and _.@-", name)
	}
	return nil
}

// ProfileName returns the form of a name that is the same on all systems. File
// names from macOS often have umlauts as two characters.
func ProfileName(name string) string { return norm.NFC.String(name) }

func profileName(dst *string) func(string) error {
	return func(s string) error { *dst = ProfileName(s); return CheckProfileName(*dst) }
}

// NumberedName adds a number to a name that is taken.
func NumberedName(name string, n int) string {
	if r := []rune(name); len(r) > 44 {
		name = strings.TrimRight(string(r[:44]), " ")
	}
	return fmt.Sprintf("%s-%d", name, n)
}

// WriteFile replaces a file with secret content atomically.
func WriteFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".dualguard-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err2 := f.Close(); err == nil {
		err = err2
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
