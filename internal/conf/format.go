package conf

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/totp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Format returns the configuration with all default values. ParseServer reads
// it again, unless the secrets are hidden.
func (c *Server) Format(secrets bool) []byte {
	var b strings.Builder
	line := func(key, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%s = %s\n", key, value)
		}
	}
	secret := func(key, value string) {
		if value != "" && !secrets {
			value = Hidden
		}
		line(key, value)
	}
	privateKey := func(name string, k wgtypes.Key) {
		if k != (wgtypes.Key{}) {
			secret(name, k.String())
		}
	}

	b.WriteString("[Server]\n")
	privateKey("PrivateKey", c.PrivateKey)
	privateKey("TunnelKey", c.TunnelKey)
	line("Interface", c.Interface)
	line("Endpoint", c.Endpoint)
	line("Issuer", c.Issuer)
	line("Port", strconv.Itoa(int(c.Port)))
	line("LoginPort", strconv.Itoa(int(c.LoginPort)))
	line("Address", join(c.Addresses))
	line("Routes", join(c.Routes))
	line("DNS", join(c.DNS))
	line("DNSDomains", strings.Join(c.DNSDomains, ", "))
	line("BasicAddress", join(c.Basic.Addresses))
	line("BasicAllow", join(c.Basic.Allow))
	line("BasicRoutes", join(c.Basic.Routes))
	line("BasicDNS", join(c.Basic.DNS))
	if c.Basic.NoDNS {
		line("BasicDNS", "none")
	}
	line("BasicDNSDomains", strings.Join(c.Basic.DNSDomains, ", "))
	if c.Basic.AllDomains {
		line("BasicDNSDomains", "all")
	}
	line("MTU", strconv.Itoa(c.MTU))
	line("SessionLifetime", formatDuration(c.Lifetime))
	line("KeyRenewal", formatDuration(c.KeyRenewal))
	line("WebURL", c.WebURL)
	line("WebListen", c.WebListen)
	line("WebTLS", c.WebTLS)
	if c.WebPort != 0 {
		line("WebPort", strconv.Itoa(int(c.WebPort)))
	}
	line("Fallback", formatYesNo(c.Fallback))
	line("RequireTPM", formatYesNo(c.RequireTPM))
	if c.RequireYubiKey {
		line("RequireYubiKey", formatYesNo(true))
	}
	line("Forbid2FA", strings.Join(c.Forbid, ", "))
	line("APIListen", c.APIListen)
	line("APITLS", c.APITLS)
	line("UIListen", c.UIListen)
	line("UITLS", c.UITLS)
	line("ClientCommands", formatYesNo(c.ClientCommands))
	if c.ClientMetric != 0 {
		line("ClientMetric", strconv.Itoa(c.ClientMetric))
	}
	line("PostUp", c.PostUp)
	line("PostDown", c.PostDown)

	if c.Admin != nil {
		b.WriteString("\n[Admin]\n")
		secret("Password", c.Admin.Password)
		secret("TOTP", totp.FormatSecret(c.Admin.TOTP))
	}
	for _, t := range c.Tokens {
		b.WriteString("\n[Token]\n")
		line("Name", t.Name)
		secret("Hash", fmt.Sprintf("%x", t.Hash))
		line("Role", t.Role)
	}
	for _, u := range c.Users {
		b.WriteString("\n[User]\n")
		line("Name", u.Name)
		line("PublicKey", u.PublicKey.String())
		secret("PresharedKey", u.PresharedKey.String())
		line("Address", join(u.Addresses))
		secret("TOTP", totp.FormatSecret(u.TOTP))
		if u.WireGuard {
			line("WireGuard", "yes")
		}
		if u.Basic {
			line("Basic", "yes")
		}
		if !u.ImportUntil.IsZero() {
			line("ImportUntil", u.ImportUntil.UTC().Format(time.RFC3339))
		}
		if u.Disabled {
			line("Disabled", "yes")
		}
		line("Forbid2FA", strings.Join(u.Forbid, ", "))
		line("Allow2FA", strings.Join(u.Allow, ", "))
		privateKey("PrivateKey", u.PrivateKey)
	}
	return []byte(b.String())
}

func formatYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// formatDuration writes 12h instead of 12h0m0s.
func formatDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
