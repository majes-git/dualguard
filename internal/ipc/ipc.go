// Package ipc connects the user interfaces to the privileged client service.
// Every connection carries one JSON request and one JSON response.
package ipc

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net"
	"time"

	"github.com/majes-git/dualguard/internal/lang"
)

const (
	CmdStatus     = "status"
	CmdImport     = "import"
	CmdProfile    = "profile" // returns a profile for editing
	CmdEdit       = "edit"    // replaces and possibly renames a profile
	CmdRemove     = "remove"
	CmdConnect    = "connect"
	CmdPasskey    = "passkey"  // starts a login in the browser, see State
	CmdRegister   = "register" // returns a page that adds a passkey, needs a connection and a new code
	CmdDisconnect = "disconnect"

	// A login that this computer confirms itself, with Touch ID or Windows Hello:
	// CmdBiometric returns a message, and CmdConnect takes its signature
	// instead of a code. CmdRegisterBiometric adds the key for it, with a
	// connection and a new code.
	CmdBiometric         = "biometric"
	CmdRegisterBiometric = "register_biometric"

	// Without a key, CmdBiometric is for a security key. It returns the
	// credentials of the user as well, and the security key signs the challenge
	// that biometric.SecurityKeyChallenge makes from the message.
	// CmdSecurityKeys returns the credentials of the connected profile, so that no
	// security key is added twice.
	CmdSecurityKeys = "security_keys"

	// CmdReset removes all keys of these kinds from the server for the connected
	// profile. It takes a new code or, after CmdStartReset, a signature.
	// CmdStartReset is like CmdBiometric, but for the connected profile.
	CmdStartReset = "start_reset"
	CmdReset      = "reset"

	// CmdLog returns the steps of the last connections that are newer than After.
	CmdLog = "log"

	CmdLocal = "local-network" // allows or blocks the local network beside a full tunnel on Windows
)

// States of the client.
const (
	Disconnected  = "disconnected"
	Connecting    = "connecting"
	Browser       = "browser" // waits for the login on the page LoginURL
	Connected     = "connected"
	LoginRequired = "login_required" // the tunnel exists but carries nothing
	Interrupted   = "interrupted"    // the same with a WireGuard profile, where a login does not help
)

// Levels of a LogEntry. An empty one is for usual steps.
const (
	LogWarning = "warning"
	LogError   = "error"
	LogOutput  = "output" // of a command in commands.conf
)

// Error codes in addition to those of the login protocol.
const (
	ErrUnreachable = "unreachable"
	ErrExpired     = "expired"
	ErrTimeout     = "timeout" // of a login in the browser
	ErrInterrupted = "interrupted"
	ErrOther       = "other"
)

type Request struct {
	Command          string `json:"command"`
	Name             string `json:"name,omitempty"`
	Code             string `json:"code,omitempty"`
	Profile          string `json:"profile,omitempty"`
	File             string `json:"file,omitempty"` // of an import, gives a WireGuard profile its name
	Allow            bool   `json:"allow,omitempty"`
	Key              []byte `json:"key,omitempty"`         // CmdBiometric, CmdRegisterBiometric, CmdStartReset; SubjectPublicKeyInfo
	KeyKind          string `json:"key_kind,omitempty"`    // CmdRegisterBiometric
	Attestation      []byte `json:"attestation,omitempty"` // CmdRegisterBiometric, proof from the TPM
	AttestationChain []byte `json:"attestation_chain,omitempty"`
	Device           string `json:"device,omitempty"`     // CmdRegisterBiometric, name of this computer
	Signature        []byte `json:"signature,omitempty"`  // CmdConnect, CmdReset
	Credential       []byte `json:"credential,omitempty"` // CmdRegisterBiometric, CmdConnect, CmdReset; ID of a security key
	AuthData         []byte `json:"auth_data,omitempty"`  // CmdConnect, CmdReset; signed by a security key
	After            int64  `json:"after,omitempty"`      // CmdLog
	Lang             string `json:"lang,omitempty"`       // for messages, "de" or English

	// Admin is set by Serve for CmdLog: The request is from an administrator, who
	// may read the log of the service anyway.
	Admin bool `json:"-"`
}

type Error struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// LogEntry is one step of a connection.
type LogEntry struct {
	ID      int64  `json:"id"`   // grows with every entry
	Time    int64  `json:"time"` // milliseconds since 1970
	Profile string `json:"profile"`
	Level   string `json:"level,omitempty"`
	Text    string `json:"text"`
}

// Details of a profile, also while it is not connected.
type Details struct {
	Name         string   `json:"name"`
	Endpoint     string   `json:"endpoint,omitempty"`     // as in the profile, several for WireGuard
	PublicKey    string   `json:"public_key"`             // of this computer
	ServerKeys   []string `json:"server_keys"`            // several for WireGuard
	Connected    int64    `json:"connected,omitempty"`    // the last time, seconds since 1970
	Disconnected int64    `json:"disconnected,omitempty"` // the last time
}

type Status struct {
	State         string     `json:"state"`
	Active        string     `json:"active,omitempty"`
	Profiles      []string   `json:"profiles"`
	LocalNetwork  []string   `json:"local_network,omitempty"` // profiles that allow it
	WireGuard     []string   `json:"wireguard,omitempty"`     // profiles that connect without a login
	Details       []*Details `json:"details,omitempty"`       // of all profiles that are valid
	LastLog       int64      `json:"last_log,omitempty"`      // ID of the newest entry of CmdLog
	Notice        *Error     `json:"notice,omitempty"`        // why there is no connection
	LoginURL      string     `json:"login_url,omitempty"`
	Server        string     `json:"server,omitempty"`
	Addresses     []string   `json:"addresses,omitempty"`
	Routes        []string   `json:"routes,omitempty"`
	DNS           []string   `json:"dns,omitempty"`
	KeyExchange   string     `json:"key_exchange,omitempty"`
	Expires       int64      `json:"expires,omitempty"`
	Register      bool       `json:"register,omitempty"`   // CmdRegister works
	Biometrics    []string   `json:"biometrics,omitempty"` // kinds of keys that CmdRegisterBiometric accepts
	Keys          []string   `json:"keys,omitempty"`       // kinds of keys that the user has and that CmdReset removes
	LastHandshake int64      `json:"last_handshake,omitempty"`
	Rx            uint64     `json:"rx"`
	Tx            uint64     `json:"tx"`
}

type Response struct {
	Error       *Error   `json:"error,omitempty"`
	Status      *Status  `json:"status"`
	Profile     string   `json:"profile,omitempty"`
	URL         string   `json:"url,omitempty"`
	Message     []byte   `json:"message,omitempty"`     // to be signed, of CmdBiometric, CmdStartReset
	Credentials [][]byte `json:"credentials,omitempty"` // of CmdBiometric, CmdSecurityKeys, CmdStartReset

	Log []LogEntry `json:"log,omitempty"` // of CmdLog

	// Of an import: the name of the new profile, and the settings that are
	// ignored.
	Name    string   `json:"name,omitempty"`
	Ignored []string `json:"ignored,omitempty"`
}

const maxMessage = 128 << 10

// newDecoder reads a whole message at once. A pipe on Windows has no buffer: the
// other side waits until everything is read, but a json.Decoder leaves the line
// break after the message if the message ends where its own buffer does.
func newDecoder(r io.Reader) *json.Decoder {
	return json.NewDecoder(bufio.NewReaderSize(r, maxMessage))
}

// Serve answers requests until the listener is closed.
func Serve(l net.Listener, handle func(*Request) *Response) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var req Request
			if err := newDecoder(io.LimitReader(c, maxMessage)).Decode(&req); err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(2 * time.Minute))
			req.Admin = req.Command == CmdLog && isAdmin(c)
			if err := json.NewEncoder(c).Encode(handle(&req)); err != nil {
				log.Printf("ipc: %v", err)
			}
		}()
	}
}

// Call sends a request to the service. The status is valid even if the
// service reports an error.
func Call(req *Request) (*Status, error) {
	resp, err := Exchange(req)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return resp.Status, resp.Error
	}
	return resp.Status, nil
}

// Import adds a profile. An empty name leaves the choice to the service.
func Import(file, name, text string) (*Response, error) {
	resp, err := Exchange(&Request{Command: CmdImport, File: file, Name: name, Profile: text})
	if err == nil && resp.Error != nil {
		err = resp.Error
	}
	return resp, err
}

// Profile returns the text of a profile without its secrets.
func Profile(name string) (string, error) {
	resp, err := Exchange(&Request{Command: CmdProfile, Name: name})
	if err != nil {
		return "", err
	}
	if resp.Error != nil {
		return "", resp.Error
	}
	return resp.Profile, nil
}

// Register returns the address of a page that adds a passkey.
func Register(code string) (string, error) {
	resp, err := Exchange(&Request{Command: CmdRegister, Code: code})
	if err != nil {
		return "", err
	}
	if resp.Error != nil {
		return "", resp.Error
	}
	return resp.URL, nil
}

// Exchange sends a request to the service and returns its whole response.
func Exchange(req *Request) (*Response, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	req.Lang = lang.Current()
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := newDecoder(c).Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
