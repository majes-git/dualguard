package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/totp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The commands and the REST API both change the configuration file with the
// functions in this file.

var (
	errExists       = errors.New("already exists")
	errLockedOut    = errors.New("without passkeys, these users cannot log in, because they have no TOTP")
	errLocalFactors = errors.New("Forbid2FA is set in local.conf, which replaces this setting")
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
	profile   []byte // for the WireGuard app if the user is a WireGuard device
	totpURL   string // empty without TOTP
	device    bool   // the rest is only from resetUser
	disabled  bool
}

// Second factors of a new user.
type factor int

const (
	withTOTP    factor = iota
	withPasskey        // the only one
	withNone           // a WireGuard device
)

// factorRules are the second factors that a user may not use, and those that the
// user may use although they are forbidden for all.
type factorRules struct{ forbid, allow []string }

func createUser(name string, addresses []string, second factor, rules factorRules, german bool) (*newUser, error) {
	if err := conf.CheckName(name); err != nil {
		return nil, inputError{err}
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
		u := &conf.User{Name: name, WireGuard: second == withNone, Forbid: rules.forbid, Allow: rules.allow}
		if u.Addresses, err = c.Assign(u, addresses); err != nil {
			return nil, inputError{err}
		}
		if err := c.CheckService(u); err != nil {
			return nil, inputError{err}
		}
		for _, a := range u.Addresses {
			created.addresses = append(created.addresses, a.Addr().String())
		}
		private, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		u.PublicKey = private.PublicKey()
		if c.UIListen != "" { // otherwise the server does not keep the key
			u.PrivateKey = private
		}
		if u.PresharedKey, err = wgtypes.GenerateKey(); err != nil {
			return nil, err
		}
		secret := ""
		if second == withTOTP {
			secret = totp.NewSecret()
			created.totpURL = totp.URL(c.Issuer, name, secret)
		}
		if u.WireGuard && c.TunnelKey == (wgtypes.Key{}) {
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
		if created.profile, err = formatProfile(c, u, private, german); err != nil {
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

// formatProfile writes the comments in German or in English.
func formatProfile(c *conf.Server, u *conf.User, private wgtypes.Key, german bool) ([]byte, error) {
	if u.WireGuard {
		return c.DeviceProfile(u, private)
	}
	profile := conf.Profile{
		Name: u.Name, PrivateKey: private, PresharedKey: u.PresharedKey, ServerKey: c.PrivateKey.PublicKey(),
		Endpoint: net.JoinHostPort(c.Endpoint, fmt.Sprint(c.LoginPort)), Fallback: c.FallbackURL(),
		German: german,
	}
	data := profile.Format()
	_, err := conf.ParseProfile(data)
	return data, err
}

// resetKeys gives a user new keys and stores them all, so that the management
// UI can show the profile. The old profile and the passkeys stop working.
func resetKeys(name string) error {
	return changeConfig(func(data []byte) ([]byte, error) {
		private, preshared, err := newKeys()
		if err != nil {
			return nil, err
		}
		return setKeys(data, name, private, preshared, true)
	})
}

func newKeys() (private, preshared wgtypes.Key, err error) {
	if private, err = wgtypes.GeneratePrivateKey(); err == nil {
		preshared, err = wgtypes.GenerateKey()
	}
	return private, preshared, err
}

// setKeys replaces the keys of a user. Without store, the server does not keep
// the private key.
func setKeys(data []byte, name string, private, preshared wgtypes.Key, store bool) ([]byte, error) {
	stored := ""
	if store {
		stored = private.String()
	}
	var err error
	for _, line := range [][2]string{
		{"PublicKey", private.PublicKey().String()}, {"PresharedKey", preshared.String()}, {"PrivateKey", stored},
	} {
		if data, err = conf.SetUserKey(data, name, line[0], line[1]); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// resetUser replaces everything that lets a user in, for example after the loss
// of a device. Name, addresses, the kind of user and Disabled stay.
//
// Passkeys, biometric keys and sessions belong to the public key of the user.
// So the next reload drops them, here and on the other server of a pair, and a
// new kind of second factor only has to be stored in the same way.
func resetUser(name string, german bool) (*newUser, error) {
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
		private, preshared, err := newKeys()
		if err != nil {
			return nil, err
		}
		u.PublicKey, u.PresharedKey = private.PublicKey(), preshared
		if data, err = setKeys(data, name, private, preshared, c.UIListen != ""); err != nil {
			return nil, err
		}
		if u.TOTP != nil {
			secret := totp.NewSecret()
			reset.totpURL = totp.URL(c.Issuer, name, secret)
			if data, err = conf.SetUserKey(data, name, "TOTP", secret); err != nil {
				return nil, err
			}
		}
		for _, a := range u.Addresses {
			reset.addresses = append(reset.addresses, a.Addr().String())
		}
		reset.device, reset.disabled = u.WireGuard, u.Disabled
		reset.profile, err = formatProfile(c, u, private, german)
		return data, err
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
		if slices.ContainsFunc(c.Users, func(u *conf.User) bool { return u.Name == name && u.WireGuard }) {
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
		if slices.ContainsFunc(c.Users, func(u *conf.User) bool { return u.Name == name && u.WireGuard }) {
			return nil, fmt.Errorf("user %q: %w", name, server.ErrDevice)
		}
		secret := totp.NewSecret()
		url = totp.URL(c.Issuer, name, secret)
		return conf.SetUserKey(data, name, "TOTP", secret)
	})
	return url, err
}
