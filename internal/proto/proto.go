// Package proto is the login protocol between client and server.
//
// The protocol does not change WireGuard. It runs inside standard WireGuard
// tunnels and only produces the keys for another standard WireGuard tunnel:
//
//  1. The login tunnel uses the long-term key and the pre-shared key from the
//     profile of the user. It ends in the server process, not in a network
//     interface, so it leads nowhere but to the login service.
//  2. In it the client sends the TOTP code, a fresh WireGuard public key and a
//     fresh ML-KEM-1024 encapsulation key.
//  3. If the code is right, the server encapsulates to that key. Both sides
//     derive the pre-shared key of the data tunnel from the result.
//
// The data tunnel is therefore protected by X25519 and by ML-KEM-1024. While
// it is up, the client renews its pre-shared key regularly through the data
// tunnel itself.
package proto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	Version        = 1
	Port           = 51821    // TCP port of the service inside the tunnels
	MaxMessageSize = 96 << 10 // the proof from a TPM has a revocation list
	Timeout        = 10 * time.Second
	LoginMTU       = 1280
	MaxMetric      = 9999

	KeyExchange = "X25519 + ML-KEM-1024"
)

const (
	TypeLogin   = "login"
	TypePasskey = "passkey" // asks for a login page
	TypeRenew   = "renew"
	TypeLogout  = "logout"

	// TypeRegister asks for a page that adds a passkey. It needs a session and
	// a new code.
	TypeRegister = "register"

	// TypeBiometric asks for a challenge that a computer signs for its login
	// after it has checked the user, for example with Touch ID.
	// TypeRegisterBiometric adds the key for that. It needs a session and a new
	// code. Older servers answer both with ErrBadRequest.
	TypeBiometric         = "biometric"
	TypeRegisterBiometric = "register_biometric"

	// With the kind of a security key, TypeBiometric needs no key and returns the
	// credentials of the user as well. TypeSecurityKeys returns only these. It
	// needs a session, and prevents that the same security key is added twice.
	TypeSecurityKeys = "security_keys"

	// TypeReset removes all biometric keys and security keys of the user, but no
	// passkeys. It needs a session, and a new code or a signature of ResetMessage
	// with one of these keys. Inside a session, TypeBiometric returns the
	// challenge for that and needs the token.
	TypeReset = "reset"

	// TypeWatch tells the client when its session ends. It needs a session. The
	// server answers at once with an empty Response and keeps the connection. If it
	// ends the session, it sends another one with ErrNoSession and waits a moment
	// for the client to close the connection, before nothing gets through the tunnel
	// anymore. Older servers answer with ErrBadRequest.
	TypeWatch = "watch"

	// TypeCheck asks through the login tunnel whether a session still exists, for
	// the case that this message was lost. The answer is empty or ErrNoSession, or
	// ErrBadRequest from older servers.
	TypeCheck = "check"

	// TypeImport exchanges the keys of a one-time code, see ImportKeys, for the public
	// key of the client and a new pre-shared key. From then on, the code is useless.
	// If the answer is lost, the client can repeat the same request for a minute.
	TypeImport = "import"

	// TypeSettings asks for the settings of a device without a second factor. The
	// Session in the answer has nothing that belongs to a login: no token, no
	// service and no times.
	TypeSettings = "settings"
)

// Error codes of a Response.
const (
	ErrWrongCode     = "wrong_code"
	ErrCodeReused    = "code_reused"
	ErrLocked        = "locked"
	ErrNoPasskey     = "no_passkey"
	ErrNoBiometric   = "no_biometric"    // the server does not know the key of this computer
	ErrNoSecurityKey = "no_security_key" // the user has none, or not this one
	ErrNoTPM         = "no_tpm"          // the key of Windows Hello has no proof from the TPM
	ErrNoYubiKey     = "no_yubikey"      // the hardware key has no proof from Yubico
	ErrNoCode        = "no_code"         // the user can only use a passkey
	ErrNoSession     = "no_session"
	ErrBadRequest    = "bad_request"
	ErrVersion       = "version"
	ErrServerFault   = "server_fault"
	ErrImportUsed    = "import_used"    // another client has used the one-time code
	ErrImportExpired = "import_expired" // nobody has used it in time
)

type Request struct {
	Version          int    `json:"version"`
	Type             string `json:"type"`
	Code             string `json:"code,omitempty"`              // login, register, register_biometric, reset
	Proof            []byte `json:"proof,omitempty"`             // login with a passkey, instead of the code
	Callback         string `json:"callback,omitempty"`          // passkey, port and path of the client on 127.0.0.1
	PublicKey        []byte `json:"public_key,omitempty"`        // login, import; key for the data tunnel
	Token            []byte `json:"token,omitempty"`             // renew, logout, watch, check, register, register_biometric, reset, biometric in a session
	EncapsulationKey []byte `json:"encapsulation_key,omitempty"` // login, renew, import
	KeyHash          []byte `json:"key_hash,omitempty"`          // renew, KeyHash of the pre-shared key in use
	BiometricKey     []byte `json:"biometric_key,omitempty"`     // biometric, register_biometric, login; SubjectPublicKeyInfo
	KeyKind          string `json:"key_kind,omitempty"`          // biometric, register_biometric, see package biometric
	Attestation      []byte `json:"attestation,omitempty"`       // register_biometric, proof from the TPM or certificate of a hardware key
	AttestationChain []byte `json:"attestation_chain,omitempty"` // register_biometric, certificates for that; of a hardware key only the one from its maker
	Challenge        []byte `json:"challenge,omitempty"`         // login with biometrics, instead of the code
	Signature        []byte `json:"signature,omitempty"`         // login with biometrics, of BiometricMessage
	Credential       []byte `json:"credential,omitempty"`        // register_biometric, login with a security key
	AuthData         []byte `json:"auth_data,omitempty"`         // login with a security key, which signs this and biometric.SecurityKeyChallenge
	Device           string `json:"device,omitempty"`            // register_biometric, name of the computer
}

type Response struct {
	Error      string `json:"error,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"` // seconds
	// Forbidden explains ErrNoPasskey, ErrNoBiometric and ErrNoSecurityKey: the
	// administrator does not allow this second factor. It is no code of its own,
	// because clients ask for another factor after these.
	Forbidden   bool     `json:"forbidden,omitempty"`
	Kicked      bool     `json:"kicked,omitempty"`      // with ErrNoSession: the administrator has ended the session
	Time        int64    `json:"time,omitempty"`        // clock of the server, with ErrWrongCode
	Ciphertext  []byte   `json:"ciphertext,omitempty"`  // ML-KEM
	URL         string   `json:"url,omitempty"`         // passkey, register; page for the browser
	Challenge   []byte   `json:"challenge,omitempty"`   // biometric
	Credentials [][]byte `json:"credentials,omitempty"` // biometric, security_keys; IDs of the security keys
	Session     *Session `json:"session,omitempty"`     // login, settings
	Basic       bool     `json:"basic,omitempty"`       // import; the profile has no second factor
}

// ImportTimeout is how long the server answers a repeated TypeImport.
const ImportTimeout = time.Minute

// Session is what the client needs to configure the data tunnel, except for
// the host of the endpoint and the pre-shared key.
type Session struct {
	Token      []byte         `json:"token"`
	PublicKey  []byte         `json:"public_key"`
	Port       uint16         `json:"port"`
	Service    netip.Addr     `json:"service"` // address for requests through the tunnel
	Addresses  []netip.Prefix `json:"addresses"`
	Routes     []netip.Prefix `json:"routes"`
	DNS        []netip.Addr   `json:"dns,omitempty"`
	DNSDomains []string       `json:"dns_domains,omitempty"` // names for DNS, empty for all
	MTU        int            `json:"mtu"`
	Lifetime   int            `json:"lifetime"`             // seconds
	RenewEvery int            `json:"renew_every"`          // seconds
	Register   bool           `json:"register,omitempty"`   // the user can add passkeys
	Biometrics []string       `json:"biometrics,omitempty"` // kinds of biometric keys that the user can add
	Reset      bool           `json:"reset,omitempty"`      // the user can remove all of these keys
	Keys       []string       `json:"keys,omitempty"`       // kinds of those that the user has
	Fallback   string         `json:"fallback,omitempty"`   // address of the VPN over TLS
	Commands   bool           `json:"commands,omitempty"`   // the client may run the commands of its administrator
	Metric     int            `json:"metric,omitempty"`     // of the tunnel on Windows, 0 for the default
}

func WriteMessage(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func ReadMessage(r io.Reader, v any) error {
	return json.NewDecoder(io.LimitReader(r, MaxMessageSize)).Decode(v)
}

// Do sends a request over a new connection and waits for the response.
func Do(conn net.Conn, req *Request) (*Response, error) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(Timeout))
	req.Version = Version
	if err := WriteMessage(conn, req); err != nil {
		return nil, err
	}
	var resp Response
	if err := ReadMessage(conn, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

var loginPrefix = [6]byte{0xfd, 0x77, 0x67, 0x32, 0x66, 0x61}

// LoginServerAddr is the address of the server in every login tunnel.
var LoginServerAddr = netip.AddrFrom16([16]byte{0xfd, 0x77, 0x67, 0x32, 0x66, 0x61, 15: 1})

// LoginAddr is the address of a user in the login tunnel. It follows from the
// public key, so it needs no configuration.
func LoginAddr(publicKey wgtypes.Key) netip.Addr {
	sum := sha256.Sum256(append([]byte("dualguard login address"), publicKey[:]...))
	var a [16]byte
	copy(a[:], sum[:])
	copy(a[:], loginPrefix[:])
	return netip.AddrFrom16(a)
}

// PresharedKey derives the pre-shared key of the data tunnel from the ML-KEM
// shared secret and binds it to the whole exchange.
func PresharedKey(sharedSecret []byte, client, server wgtypes.Key, encapsulationKey, ciphertext, token []byte) (wgtypes.Key, error) {
	return exchangedKey("dualguard v1 preshared key", sharedSecret, client, server, encapsulationKey, ciphertext, token)
}

// ImportedKey does the same for the pre-shared key of an imported profile. The server
// has the key of the login tunnel, and code is the public key from ImportKeys.
func ImportedKey(sharedSecret []byte, client, server, code wgtypes.Key, encapsulationKey, ciphertext []byte) (wgtypes.Key, error) {
	return exchangedKey("dualguard v1 imported preshared key", sharedSecret, client, server, encapsulationKey, ciphertext, code[:])
}

func exchangedKey(label string, sharedSecret []byte, client, server wgtypes.Key, encapsulationKey, ciphertext, token []byte) (wgtypes.Key, error) {
	transcript := sha256.New()
	for _, part := range [][]byte{client[:], server[:], encapsulationKey, ciphertext, token} {
		sum := sha256.Sum256(part)
		transcript.Write(sum[:])
	}
	b, err := hkdf.Key(sha256.New, sharedSecret, transcript.Sum(nil), label, wgtypes.KeyLen)
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.NewKey(b)
}

// ImportCodeSize is the size of a one-time code in bytes.
const ImportCodeSize = 32

// ImportKeys returns the keys of the login tunnel that a one-time code stands for.
func ImportKeys(code []byte) (private, preshared wgtypes.Key, err error) {
	if len(code) != ImportCodeSize {
		return private, preshared, errors.New("wrong length of the one-time code")
	}
	b, err := hkdf.Key(sha256.New, code, nil, "dualguard v1 import", 2*wgtypes.KeyLen)
	if err != nil {
		return private, preshared, err
	}
	copy(private[:], b)
	copy(preshared[:], b[wgtypes.KeyLen:])
	private[0] &= 248 // as in every key for X25519
	private[31] = private[31]&127 | 64
	return private, preshared, nil
}

// BiometricMessage is what a computer signs for a login: the challenge of the server
// for exactly this user and these keys of the new session.
func BiometricMessage(challenge []byte, server, user, client wgtypes.Key, encapsulationKey []byte) []byte {
	message := []byte("dualguard v1 biometric login\n")
	for _, part := range [][]byte{challenge, server[:], user[:], client[:], encapsulationKey} {
		sum := sha256.Sum256(part)
		message = append(message, sum[:]...)
	}
	return message
}

// ResetMessage is what a computer or a security key signs to remove the keys of the
// user. The token limits it to one session.
func ResetMessage(challenge []byte, server, user wgtypes.Key, token []byte) []byte {
	message := []byte("dualguard v1 reset of the second factor\n")
	for _, part := range [][]byte{challenge, server[:], user[:], token} {
		sum := sha256.Sum256(part)
		message = append(message, sum[:]...)
	}
	return message
}

// KeyHash tells the server which pre-shared key the client has. The answer to
// its last renewal may have been lost.
func KeyHash(psk wgtypes.Key) []byte {
	sum := sha256.Sum256(append([]byte("dualguard v1 key hash"), psk[:]...))
	return sum[:]
}

// Key converts a key from a message.
func Key(b []byte) (wgtypes.Key, error) {
	k, err := wgtypes.NewKey(b)
	if err == nil && k == (wgtypes.Key{}) {
		err = errors.New("key is zero")
	}
	return k, err
}

// Valid checks what the client is about to configure.
func (s *Session) Valid() bool {
	return len(s.Token) > 0 && s.Service.IsValid() && s.Lifetime > 0 && s.RenewEvery > 0 && s.ValidSettings()
}

// ValidSettings does the same for the answer to TypeSettings.
func (s *Session) ValidSettings() bool {
	return s.Port != 0 && len(s.Addresses) > 0 && len(s.Routes) > 0 &&
		s.MTU >= 576 && s.MTU <= 9000 && s.Metric >= 0 && s.Metric <= MaxMetric
}
