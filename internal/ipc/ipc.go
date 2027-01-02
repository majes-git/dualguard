// Package ipc connects the user interfaces to the privileged client service.
// Every connection carries one JSON request and one JSON response.
package ipc

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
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

	// CmdExport returns all profiles with their keys in a ZIP file, encrypted with
	// Password. Key is a ticket of the caller, whose SHA-256 hash
	// somebody with system privileges has to send with CmdAllowExport before.
	// CmdImportArchive adds the profiles from such a file.
	CmdAllowExport   = "allow_export"
	CmdExport        = "export"
	CmdImportArchive = "import_archive"

	// CmdOnDemand lets a profile connect by itself, or stops that. The Mode tells
	// where. CmdTrust adds the current Network to the trusted ones or, in the
	// mode OnDemandSelected, to the chosen ones, with an optional Name, or removes
	// one. See Status.OnDemand.
	CmdOnDemand = "on_demand"
	CmdTrust    = "trust"

	// CmdHardware returns the hardware keys of this computer, see package hwkey and
	// Response.Hardware. CmdSetHardware keeps the profile Name connected with one of
	// them, or no profile if there is no name. CmdGenerateHardware makes a new key,
	// for which Key may be the management key of a YubiKey. Allow replaces a key that
	// is already there. CmdRegisterHardware adds the key to the connected profile
	// and needs a new code. CmdConnect with the mode WithHardware logs in once.
	CmdHardware         = "hardware"
	CmdSetHardware      = "set_hardware"
	CmdGenerateHardware = "generate_hardware"
	CmdRegisterHardware = "register_hardware"

	CmdLocal = "local-network" // allows or blocks the local network beside a full tunnel on Windows
)

// WithHardware is a Mode for CmdConnect.
const WithHardware = "hardware"

// Where a profile connects by itself.
const (
	OnDemandForeign  = "" // everywhere but in trusted networks
	OnDemandSelected = "selected"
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
	ErrNotAllowed  = "not_allowed" // see CmdExport
	ErrPassword    = "password"    // of a ZIP file, missing or wrong
	ErrOther       = "other"
)

// MinPassword is the least number of characters for an export. The encryption
// of ZIP files does little to slow down guessing.
const MinPassword = 12

type Request struct {
	Command          string `json:"command"`
	Name             string `json:"name,omitempty"`
	Code             string `json:"code,omitempty"`
	Profile          string `json:"profile,omitempty"`
	File             string `json:"file,omitempty"` // of an import, gives a WireGuard profile its name
	Allow            bool   `json:"allow,omitempty"`
	Key              []byte `json:"key,omitempty"`         // CmdBiometric, CmdRegisterBiometric, CmdStartReset; SubjectPublicKeyInfo
	Network          string `json:"network,omitempty"`     // CmdTrust, ID
	Mode             string `json:"mode,omitempty"`        // CmdOnDemand, CmdTrust
	KeyKind          string `json:"key_kind,omitempty"`    // CmdRegisterBiometric
	Attestation      []byte `json:"attestation,omitempty"` // CmdRegisterBiometric, proof from the TPM
	AttestationChain []byte `json:"attestation_chain,omitempty"`
	Device           string `json:"device,omitempty"`     // CmdRegisterBiometric, name of this computer
	Signature        []byte `json:"signature,omitempty"`  // CmdConnect, CmdReset
	Credential       []byte `json:"credential,omitempty"` // CmdRegisterBiometric, CmdConnect, CmdReset; ID of a security key
	AuthData         []byte `json:"auth_data,omitempty"`  // CmdConnect, CmdReset; signed by a security key
	After            int64  `json:"after,omitempty"`      // CmdLog
	Lang             string `json:"lang,omitempty"`       // for messages, "de" or English

	Hardware string `json:"hardware,omitempty"` // ID of a hardware key, empty for the first one

	Password string `json:"password,omitempty"` // CmdExport, CmdImportArchive
	Archive  []byte `json:"archive,omitempty"`  // CmdImportArchive

	// Serve sets these for CmdLog and CmdAllowExport: The request is from an
	// administrator, and from a program that runs with these rights.
	Admin    bool `json:"-"`
	Elevated bool `json:"-"`
}

type Error struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after,omitempty"`
	Forbidden  bool   `json:"forbidden,omitempty"` // the administrator does not allow this second factor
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

// OnDemand is about the profile that connects by itself.
type OnDemand struct {
	Profile  string    `json:"profile,omitempty"` // empty while it is off
	Network  *Network  `json:"network,omitempty"` // the current one
	Known    bool      `json:"known,omitempty"`   // the network can be trusted
	Mode     string    `json:"mode,omitempty"`
	Trusted  bool      `json:"trusted,omitempty"`  // the current network
	Selected bool      `json:"selected,omitempty"` // the current network
	Networks []Network `json:"networks,omitempty"` // all that are trusted
	Chosen   []Network `json:"chosen,omitempty"`   // all for OnDemandSelected
	// Due is not 0 if the profile needs a login now. The user interface asks for
	// it once for every number.
	Due int64 `json:"due,omitempty"`
}

type Network struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Status struct {
	OnDemand      *OnDemand  `json:"on_demand,omitempty"`
	State         string     `json:"state"`
	Active        string     `json:"active,omitempty"`
	Profiles      []string   `json:"profiles"`
	LocalNetwork  []string   `json:"local_network,omitempty"` // profiles that allow it
	WireGuard     []string   `json:"wireguard,omitempty"`     // profiles that connect without a login, also those with the mode Basic
	Details       []*Details `json:"details,omitempty"`       // of all profiles that are valid
	LastLog       int64      `json:"last_log,omitempty"`      // ID of the newest entry of CmdLog
	Notice        *Error     `json:"notice,omitempty"`        // why there is no connection
	LoginURL      string     `json:"login_url,omitempty"`
	Server        string     `json:"server,omitempty"`
	Addresses     []string   `json:"addresses,omitempty"`
	Routes        []string   `json:"routes,omitempty"`
	DNS           []string   `json:"dns,omitempty"`
	DNSDomains    []string   `json:"dns_domains,omitempty"` // only names in these go there, empty for all
	KeyExchange   string     `json:"key_exchange,omitempty"`
	Expires       int64      `json:"expires,omitempty"`
	Register      bool       `json:"register,omitempty"`   // CmdRegister works
	Biometrics    []string   `json:"biometrics,omitempty"` // kinds of keys that CmdRegisterBiometric accepts
	Keys          []string   `json:"keys,omitempty"`       // kinds of keys that the user has and that CmdReset removes
	LastHandshake int64      `json:"last_handshake,omitempty"`
	Rx            uint64     `json:"rx"`
	Tx            uint64     `json:"tx"`
}

// Hardware is about keys that log in without a person.
type Hardware struct {
	Devices []HardwareDevice `json:"devices"`           // empty while a job runs
	Profile string           `json:"profile,omitempty"` // stays connected
	Key     string           `json:"key,omitempty"`     // for this profile, empty for the first one
	Paused  bool             `json:"paused,omitempty"`  // the user has disconnected
	// Keys are the IDs of the keys that the server knows for a profile, by its name.
	Keys map[string][]string `json:"keys,omitempty"`
	Job  *HardwareJob        `json:"job,omitempty"` // the last one
}

type HardwareDevice struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Serial  string `json:"serial,omitempty"`
	Ready   bool   `json:"ready"`             // has a key
	Error   string `json:"error,omitempty"`   // why it does not work
	Warning string `json:"warning,omitempty"` // to confirm before CmdGenerateHardware
}

// HardwareJob makes a new key.
type HardwareJob struct {
	Hardware string `json:"hardware,omitempty"` // ID
	Running  bool   `json:"running"`
	Started  int64  `json:"started"` // seconds since 1970
	Error    *Error `json:"error,omitempty"`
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
	Names   []string `json:"names,omitempty"`   // of CmdImportArchive
	Skipped int      `json:"skipped,omitempty"` // of CmdImportArchive, they exist already
	Archive []byte   `json:"archive,omitempty"` // of CmdExport

	Hardware *Hardware `json:"hardware,omitempty"` // of CmdHardware
}

const (
	maxMessage = 128 << 10
	maxArchive = 90 << 10 // before base64
)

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
			if req.Command == CmdLog || req.Command == CmdAllowExport {
				req.Admin, req.Elevated = peerRights(c)
			}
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

// Export returns all profiles in an encrypted ZIP file. The function has to
// pass the hash to AllowExport with system privileges.
func Export(password string, allow func(hash []byte) error) ([]byte, error) {
	ticket := make([]byte, 32)
	rand.Read(ticket)
	hash := sha256.Sum256(ticket)
	if err := allow(hash[:]); err != nil {
		return nil, err
	}
	// On Windows, the program with the hash may still be at work.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		resp, err := Exchange(&Request{Command: CmdExport, Key: ticket, Password: password})
		if err != nil {
			return nil, err
		}
		if resp.Error == nil {
			return resp.Archive, nil
		}
		if resp.Error.Code != ErrNotAllowed || time.Now().After(deadline) {
			return nil, resp.Error
		}
	}
}

func AllowExport(hash []byte) error {
	_, err := Call(&Request{Command: CmdAllowExport, Key: hash})
	return err
}

// ImportArchive adds the profiles from a ZIP file. The error has the code
// ErrPassword if it needs another password.
func ImportArchive(archive []byte, password string) (*Response, error) {
	if len(archive) > maxArchive {
		return nil, &Error{Code: ErrOther, Message: lang.Tr("the ZIP file is too large", "die ZIP-Datei ist zu groß")}
	}
	resp, err := Exchange(&Request{Command: CmdImportArchive, Archive: archive, Password: password})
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
