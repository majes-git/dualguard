package conf

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/totp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestFormatServer(t *testing.T) {
	key := func() string {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		return k.String()
	}
	device, _ := wgtypes.GeneratePrivateKey()
	password := HashPassword("secret")
	secrets := []string{key(), key(), key(), key(), device.String(), password, totp.NewSecret(), totp.NewSecret(), key()}
	text := `[Server]
PrivateKey = ` + secrets[0] + `
TunnelKey = ` + secrets[1] + `
Interface = vpn1
Endpoint = vpn.example.com
Issuer = Example
Port = 1000
LoginPort = 1001
Address = 10.9.0.1/24, fd00::1/64
Routes = 10.0.0.0/8, fd00::/8
DNS = 10.9.0.1, fd00::1
DNSDomains = corp.example, lan
BasicAddress = 10.9.1.0/24
BasicAllow = 10.20.0.15/32, 10.20.1.0/24
BasicRoutes = 10.20.0.0/16
BasicDNS = none
BasicDNSDomains = all
MTU = 1300
SessionLifetime = 90m
KeyRenewal = 30s
WebURL = https://vpn.example.com
WebListen = :8443
WebTLS = /etc/web.pem /etc/web.key
WebPort = 4443
Fallback = yes
RequireTPM = no
RequireYubiKey = yes
Forbid2FA = passkey, touch_id
APIListen = :8444
APITLS = /etc/api.pem /etc/api.key
UIListen = :8445
UITLS = /etc/ui.pem /etc/ui.key
ClientCommands = yes
ClientMetric = 100
PostUp = echo %i; true
PostDown = echo down

[Admin]
Password = ` + password + `
TOTP = ` + secrets[6] + `
` + FormatToken("tool", "abc", RoleUsers) + `
[User]
Name = max
PublicKey = ` + key() + `
PresharedKey = ` + secrets[2] + `
Address = 10.9.0.2/32, fd00::2/128
TOTP = ` + secrets[7] + `
Disabled = yes
Forbid2FA = security_key, windows_hello
Allow2FA = passkey, hardware_key

[User]
Name = phone
PublicKey = ` + device.PublicKey().String() + `
PresharedKey = ` + secrets[3] + `
Address = 10.9.0.3/32
WireGuard = yes
PrivateKey = ` + secrets[4] + `

[User]
Name = tablet
PublicKey = ` + key() + `
PresharedKey = ` + secrets[8] + `
Address = 10.9.1.1/32
Basic = yes
ImportUntil = 2027-01-02T03:04:05Z
`
	c, err := ParseServer([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	// A new setting must also be in the text above, or Format could forget it.
	unset := func(name string, values ...any) {
		for i := range reflect.TypeOf(values[0]).NumField() {
			set := false
			for _, v := range values {
				set = set || !reflect.ValueOf(v).Field(i).IsZero()
			}
			if field := reflect.TypeOf(values[0]).Field(i).Name; !set && field != "RequireTPM" { // its default is yes
				t.Errorf("the test does not set %s.%s", name, field)
			}
		}
	}
	unset("Server", *c)
	unset("Admin", *c.Admin)
	unset("Token", *c.Tokens[0])
	unset("User", *c.Users[0], *c.Users[1], *c.Users[2])

	again, err := ParseServer(c.Format(true))
	if err != nil {
		t.Fatalf("%v in\n%s", err, c.Format(true))
	}
	if !reflect.DeepEqual(c, again) {
		t.Errorf("the configuration has changed:\n%s", c.Format(true))
	}

	hidden := string(c.Format(false))
	for _, s := range append(secrets, strings.TrimSpace(strings.Split(FormatToken("tool", "abc", RoleUsers), "Hash = ")[1][:64])) {
		if !strings.Contains(string(c.Format(true)), s) {
			t.Errorf("%s is missing", s)
		}
		if strings.Contains(hidden, s) {
			t.Errorf("%s is not hidden in\n%s", s, hidden)
		}
	}
}

func TestFormatDefaults(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	c, err := ParseServer([]byte("[Server]\nPrivateKey = " + k.String() + "\nAddress = 10.9.0.1/24\nRoutes = 0.0.0.0/0\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := `[Server]
PrivateKey = (hidden)
Interface = dg0
Issuer = VPN
Port = 51820
LoginPort = 51821
Address = 10.9.0.1/24
Routes = 0.0.0.0/0
MTU = 1420
SessionLifetime = 12h
KeyRenewal = 10m
WebListen = :443
WebTLS = auto
Fallback = no
RequireTPM = yes
ClientCommands = no
`
	if got := string(c.Format(false)); got != want {
		t.Errorf("got\n%s", got)
	}
	for d, want := range map[time.Duration]string{90 * time.Minute: "1h30m", 10 * time.Second: "10s", time.Hour + time.Second: "1h0m1s", 20 * time.Minute: "20m"} {
		if got := formatDuration(d); got != want {
			t.Errorf("%v: %s", d, got)
		}
	}
}
