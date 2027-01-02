package conf

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Import is the content of a file or a QR code with a one-time code. The client makes
// its own keys and exchanges the code for a Profile, so no private key is ever in a
// message or on a screen.
type Import struct {
	Name      string
	Code      []byte // see proto.ImportKeys
	ServerKey wgtypes.Key
	Endpoint  string // host:port of the login tunnel
	Fallback  string // see Profile, may be empty
	Expires   time.Time
}

// ParseImport returns nil if the data is something else, such as a profile.
func ParseImport(data []byte) (*Import, error) {
	sections, err := parseSections(data)
	if err != nil || len(sections) != 1 || sections[0].name != "import" {
		return nil, nil
	}
	i := &Import{}
	err = sections[0].decode([]string{"name", "code", "serverkey", "endpoint"}, map[string]func(string) error{
		"name": profileName(&i.Name),
		"code": func(s string) (err error) {
			if i.Code, err = base64.RawURLEncoding.DecodeString(s); err != nil {
				return errors.New("is incomplete or has a typing error")
			}
			return nil
		},
		"serverkey": key(&i.ServerKey),
		"endpoint":  endpoint(&i.Endpoint),
		"fallback": func(s string) error {
			i.Fallback = strings.TrimSuffix(s, "/")
			return CheckFallback(i.Fallback)
		},
		"expires": func(s string) (err error) { i.Expires, err = time.Parse(time.RFC3339, s); return },
	})
	if err != nil {
		return nil, err
	}
	return i, nil
}

// Format has no comments, because it has to fit into a QR code.
func (i *Import) Format() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "[Import]\nName = %s\nCode = %s\nServerKey = %s\nEndpoint = %s\n",
		i.Name, base64.RawURLEncoding.EncodeToString(i.Code), i.ServerKey, i.Endpoint)
	if i.Fallback != "" {
		fmt.Fprintf(&b, "Fallback = %s\n", i.Fallback)
	}
	if !i.Expires.IsZero() {
		fmt.Fprintf(&b, "Expires = %s\n", i.Expires.UTC().Format(time.RFC3339))
	}
	return []byte(b.String())
}
