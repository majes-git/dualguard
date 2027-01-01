package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/totp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The commands and the REST API both change the configuration file with the
// functions in this file.

var (
	errExists           = errors.New("already exists")
	errLockedOut        = errors.New("without passkeys, these users cannot log in, because they have no TOTP")
	errCodeForWireGuard = errors.New("the WireGuard app knows no one-time codes")
	errLocalFactors     = errors.New("Forbid2FA is set in local.conf, which replaces this setting")
)

// inputError is a mistake of the caller.
type inputError struct{ error }

// localPath is the file with the settings that only apply to this computer.
func localPath() string { return filepath.Join(filepath.Dir(configPath), "local.conf") }

// sessionsPath is the file with the sessions of the running server.
func sessionsPath() string { return filepath.Join(runtimeDir, "sessions.json") }

func passkeysPath() string   { return filepath.Join(stateDir, "passkeys.json") }
func biometricsPath() string { return filepath.Join(stateDir, "biometrics.json") }

// changeConfig replaces the configuration if the result is valid. No other
// process changes it at the same time.
func changeConfig(change func([]byte) ([]byte, error)) error {
	unlock, err := lockConfig()
	if err != nil {
		return err
	}
	defer unlock()
	data, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	if data, err = change(data); err != nil {
		return err
	}
	if _, err := parse(data); err != nil {
		return err
	}
	return conf.WriteFile(configPath, data)
}

// newUser is what a new user needs, or one with new credentials.
type newUser struct {
	addresses []string
	profile   []byte    // for the WireGuard app if the user is a WireGuard device
	code      []byte    // instead of the profile, see conf.Import
	until     time.Time // for the code
	totpURL   string    // empty without TOTP
	mode      string    // see conf.User.Mode
	disabled  bool
}

// file returns what the user imports.
func (n *newUser) file() []byte {
	if n.code != nil {
		return n.code
	}
	return n.profile
}

// Second factors of a new user.
type factor int

const (
	withTOTP    factor = iota
	withPasskey        // the only one
	withNone           // a WireGuard device
	withBasic          // a device with DualGuard, also without a second factor
)

// importTime is how long a one-time code is valid.
const importTime = 24 * time.Hour

// access says what the user gets to set up a client.
type access struct {
	german bool // language of the comments in a profile
	code   bool // a one-time code instead of a profile with the private key
}

// factorRules are the second factors that a user may not use, and those that the
// user may use although they are forbidden for all.
type factorRules struct{ forbid, allow []string }

func createUser(name string, addresses []string, second factor, rules factorRules, how access) (*newUser, error) {
	if err := conf.CheckName(name); err != nil {
		return nil, inputError{err}
	}
	if second == withNone && how.code {
		return nil, inputError{errCodeForWireGuard}
	}
	created := &newUser{}
	err := changeConfig(func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		if c.Endpoint == "" {
			return nil, errors.New("Endpoint is missing in the configuration")
		}
		if slices.ContainsFunc(c.Users, func(u *conf.User) bool { return u.Name == name }) {
			return nil, fmt.Errorf("user %q: %w", name, errExists)
		}
		u := &conf.User{Name: name, WireGuard: second == withNone, Basic: second == withBasic, Forbid: rules.forbid, Allow: rules.allow}
		if u.Addresses, err = c.Assign(u, addresses); err != nil {
			return nil, inputError{err}
		}
		if err := c.CheckService(u); err != nil {
			return nil, inputError{err}
		}
		for _, a := range u.Addresses {
			created.addresses = append(created.addresses, a.Addr().String())
		}
		secret := ""
		if second == withTOTP {
			secret = totp.NewSecret()
			created.totpURL = totp.URL(c.Issuer, name, secret)
		}
		if u.Device() && c.TunnelKey == (wgtypes.Key{}) {
			// The key that is in use, so that the sessions continue.
			if c.TunnelKey = server.SavedKey(sessionsPath()); c.TunnelKey == (wgtypes.Key{}) {
				if c.TunnelKey, err = wgtypes.GeneratePrivateKey(); err != nil {
					return nil, err
				}
			}
			if data, err = conf.SetServerKey(data, "TunnelKey", c.TunnelKey.String()); err != nil {
				return nil, err
			}
		}
		if err := created.grant(c, u, how); err != nil {
			return nil, err
		}
		data = append(data, conf.FormatUser(u, secret)...)
		return data, checkFactors(data, c)
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// grant gives the user new keys, or a one-time code that the client exchanges for its
// own. It changes only u.
func (n *newUser) grant(c *conf.Server, u *conf.User, how access) error {
	n.mode, u.ImportUntil, u.PrivateKey = u.Mode(), time.Time{}, wgtypes.Key{}
	if how.code {
		code := make([]byte, proto.ImportCodeSize)
		rand.Read(code)
		private, preshared, err := proto.ImportKeys(code)
		if err != nil {
			return err
		}
		n.until = time.Now().Add(importTime).Truncate(time.Second)
		u.PublicKey, u.PresharedKey, u.ImportUntil = private.PublicKey(), preshared, n.until
		n.code = (&conf.Import{
			Name: u.Name, Code: code, ServerKey: c.PrivateKey.PublicKey(), Endpoint: loginEndpoint(c),
			Fallback: c.FallbackURL(), Expires: n.until,
		}).Format()
		_, err = conf.ParseImport(n.code)
		return err
	}
	private, preshared, err := newKeys()
	if err != nil {
		return err
	}
	u.PublicKey, u.PresharedKey = private.PublicKey(), preshared
	if c.UIListen != "" { // otherwise the server does not keep the key
		u.PrivateKey = private
	}
	n.profile, err = formatProfile(c, u, private, how.german)
	return err
}

func loginEndpoint(c *conf.Server) string {
	return net.JoinHostPort(c.Endpoint, fmt.Sprint(c.LoginPort))
}

// storeKeys replaces the keys of a user in the configuration with those in u.
func storeKeys(data []byte, u *conf.User) ([]byte, error) {
	private, until := "", ""
	if u.PrivateKey != (wgtypes.Key{}) {
		private = u.PrivateKey.String()
	}
	if !u.ImportUntil.IsZero() {
		until = u.ImportUntil.UTC().Format(time.RFC3339)
	}
	var err error
	for _, line := range [][2]string{
		{"PublicKey", u.PublicKey.String()}, {"PresharedKey", u.PresharedKey.String()}, {"PrivateKey", private}, {"ImportUntil", until},
	} {
		if data, err = conf.SetUserKey(data, u.Name, line[0], line[1]); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// importKeys stores the keys of a client that has used a one-time code. The code is
// then useless.
func importKeys(code, client, preshared wgtypes.Key) error {
	return changeConfig(func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		for _, u := range c.Users {
			if u.PublicKey == code && !u.Disabled && time.Now().Before(u.ImportUntil) {
				u.PublicKey, u.PresharedKey, u.ImportUntil = client, preshared, time.Time{}
				return storeKeys(data, u)
			}
		}
		return nil, errors.New("the one-time code is not valid anymore")
	})
}

// formatProfile writes the comments in German or in English.
func formatProfile(c *conf.Server, u *conf.User, private wgtypes.Key, german bool) ([]byte, error) {
	if u.WireGuard {
		return c.DeviceProfile(u, private)
	}
	profile := conf.Profile{
		Name: u.Name, PrivateKey: private, PresharedKey: u.PresharedKey, ServerKey: c.PrivateKey.PublicKey(),
		Endpoint: loginEndpoint(c), Fallback: c.FallbackURL(),
		Basic: u.Basic, German: german,
	}
	data := profile.Format()
	_, err := conf.ParseProfile(data)
	return data, err
}

// resetKeys gives a user new keys, and everything else stays. The old profile and the
// passkeys stop working.
func resetKeys(name string, how access) (*newUser, error) {
	return replaceKeys(name, how, false)
}

func newKeys() (private, preshared wgtypes.Key, err error) {
	if private, err = wgtypes.GeneratePrivateKey(); err == nil {
		preshared, err = wgtypes.GenerateKey()
	}
	return private, preshared, err
}

// resetUser replaces everything that lets a user in, for example after the loss
// of a device. Name, addresses, the kind of user and Disabled stay.
//
// Passkeys, biometric keys and sessions belong to the public key of the user.
// So the next reload drops them, here and on the other server of a pair, and a
// new kind of second factor only has to be stored in the same way.
func resetUser(name string, how access) (*newUser, error) {
	return replaceKeys(name, how, true)
}

func replaceKeys(name string, how access, totpToo bool) (*newUser, error) {
	reset := &newUser{}
	err := changeConfig(func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		if c.Endpoint == "" {
			return nil, errors.New("Endpoint is missing in the configuration")
		}
		i := slices.IndexFunc(c.Users, func(u *conf.User) bool { return u.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
		}
		u := c.Users[i]
		if u.WireGuard && how.code {
			return nil, inputError{errCodeForWireGuard}
		}
		if err := reset.grant(c, u, how); err != nil {
			return nil, err
		}
		if data, err = storeKeys(data, u); err != nil {
			return nil, err
		}
		if u.TOTP != nil && totpToo {
			secret := totp.NewSecret()
			reset.totpURL = totp.URL(c.Issuer, name, secret)
			if data, err = conf.SetUserKey(data, name, "TOTP", secret); err != nil {
				return nil, err
			}
		}
		for _, a := range u.Addresses {
			reset.addresses = append(reset.addresses, a.Addr().String())
		}
		reset.disabled = u.Disabled
		return data, nil
	})
	if err != nil {
		return nil, err
	}
	return reset, nil
}

func deleteUser(name string) error {
	return changeConfig(func(data []byte) ([]byte, error) { return conf.RemoveUser(data, name) })
}

// setEnabled lets a user in again or keeps the user out. Keys, addresses and
// second factors stay as they are.
func setEnabled(name string, enabled bool) error {
	value := "yes"
	if enabled {
		value = "no"
	}
	return changeConfig(func(data []byte) ([]byte, error) { return conf.SetUserKey(data, name, "Disabled", value) })
}

// parseFactors checks a list from a request.
func parseFactors(names []string) ([]string, error) {
	list := []string{}
	for _, name := range names {
		f, err := conf.ParseFactor(name)
		if err != nil {
			return nil, inputError{err}
		}
		if !slices.Contains(list, f) {
			list = append(list, f)
		}
	}
	return list, nil
}

// checkFactors refuses a change of a valid configuration that leaves a user
// without any way to log in.
func checkFactors(data []byte, old *conf.Server) error {
	c, err := parse(data)
	if err != nil {
		return inputError{err}
	}
	before := old.LockedOut()
	names := slices.DeleteFunc(c.LockedOut(), func(name string) bool { return slices.Contains(before, name) })
	if len(names) > 0 {
		return fmt.Errorf("%w: %s", errLockedOut, strings.Join(names, ", "))
	}
	return nil
}

// setUserFactors changes the rules of a user. A nil list stays as it is.
func setUserFactors(name string, forbid, allow []string) error {
	return changeConfig(factorChange(name, forbid, allow))
}

// addressChange returns the change that gives a user other addresses, see
// conf.Server.Assign. It ends the session of the user.
func addressChange(name string, addresses []string) func([]byte) ([]byte, error) {
	return func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(c.Users, func(u *conf.User) bool { return u.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
		}
		u := c.Users[i]
		if u.Addresses, err = c.Assign(u, addresses); err != nil {
			return nil, inputError{err}
		}
		if err := c.CheckService(u); err != nil {
			return nil, inputError{err}
		}
		var list []string
		for _, a := range u.Addresses {
			list = append(list, a.String())
		}
		return conf.SetUserKey(data, name, "Address", strings.Join(list, ", "))
	}
}

func factorChange(name string, forbid, allow []string) func([]byte) ([]byte, error) {
	return func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(c.Users, func(u *conf.User) bool { return u.Name == name && u.Device() }) {
			return nil, fmt.Errorf("user %q: %w", name, server.ErrDevice)
		}
		for _, line := range []struct {
			key  string
			list []string
		}{{"Forbid2FA", forbid}, {"Allow2FA", allow}} {
			if line.list == nil {
				continue
			}
			if data, err = conf.SetUserKey(data, name, line.key, strings.Join(line.list, ", ")); err != nil {
				return nil, err
			}
		}
		return data, checkFactors(data, c)
	}
}

// setForbidden changes what is forbidden for all users without an exception.
func setForbidden(forbid []string) error {
	return changeConfig(func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		if data, err = conf.SetServerKey(data, "Forbid2FA", strings.Join(forbid, ", ")); err != nil {
			return nil, err
		}
		if next, err := parse(data); err == nil && !slices.Equal(next.Forbid, forbid) {
			return nil, errLocalFactors
		}
		return data, checkFactors(data, c)
	})
}

// resetTOTP gives a user a new secret and returns its URL.
func resetTOTP(name string) (url string, err error) {
	err = changeConfig(func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(c.Users, func(u *conf.User) bool { return u.Name == name && u.Device() }) {
			return nil, fmt.Errorf("user %q: %w", name, server.ErrDevice)
		}
		secret := totp.NewSecret()
		url = totp.URL(c.Issuer, name, secret)
		return conf.SetUserKey(data, name, "TOTP", secret)
	})
	return url, err
}
