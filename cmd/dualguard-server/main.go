// Command dualguard-server is the VPN server for Linux and its administration.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/majes-git/dualguard/internal/about"
	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/skip2/go-qrcode"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const usage = `Usage: dualguard-server COMMAND

  init --endpoint HOST [--address LIST] [--routes LIST] [--dns LIST]
                         create the configuration
  run                    run the server
  user add NAME --address LIST [--out FILE]
                         add a user, write the profile and show the QR code.
                         LIST has addresses, networks for the next free address
                         in each, or auto for the next free ones in Address of
                         the server
  user add NAME --address LIST --show
                         the same, but show the profile instead of writing it
  user add NAME --address LIST --wireguard [--out FILE]
                         add a device with the common WireGuard app. It has no
                         second factor and stays admitted until you disable or
                         remove it
  user add NAME --address LIST --basic [--out FILE]
                         add a device with DualGuard in the mode Basic: also
                         without a second factor and always admitted, but it gets
                         its settings from the server
  user add NAME --address LIST [--basic] --code [--out FILE]
                         show a one-time code to import instead of a profile. The
                         device then makes its keys itself. It works once, for
                         24 hours
  user address NAME LIST change the addresses and end the session. The profile of
                         a WireGuard device needs the new address, too
  user passkey NAME [--remove]
                         show a link that adds a passkey, or delete all
  user biometrics NAME [--remove ID|all]
                         list the keys for Touch ID, Windows Hello, security
                         keys and hardware keys, or delete one or all of them
  user 2fa NAME [--forbid LIST] [--allow LIST]
                         show or change the second factors that the user may not
                         use, or may use although Forbid2FA in [Server] forbids
                         them: passkey, touch_id, windows_hello,
                         android_biometrics, security_key.
                         "none" removes the rule. hardware_key always needs
                         --allow: it logs in a router without a person
  user disable NAME      end the session and refuse new ones. The profile and
                         the second factors stay
  user enable NAME       let the user in again
  user reset NAME [--code] [--out FILE]
                         after the loss of a device: end the session and replace
                         the keys and all second factors. Writes a new profile
                         and shows a new QR code. With --code, it shows a one-time
                         code to import instead of the profile
  user remove NAME       remove a user and end the session
  user list              list the users
  user log NAME [--lines NUMBER]
                         show the last logins, refused attempts and ends of
                         sessions that this server has seen
  status [--json]        show who is connected
  check                  show the state of this server and problems, such as an
                         expired certificate or a necessary restart. The exit
                         code is 1 if there are any
  config [--secrets]     show the configuration that the running server uses,
                         with the settings from local.conf and all default
                         values. Keys and other secrets are hidden without
                         --secrets
  kick NAME              end the session of a user
  ui setup               set the password of the management UI and show the QR
                         code for its second factor
  ui totp                show this QR code again
  ui remove              remove the access and all stored private keys
  reload                 apply changed [User], [Token] and [Admin] sections
  token add NAME [--sync]
                         create a token for the REST API, to manage users or
                         to copy this server
  token remove NAME      remove a token
  token list             list the tokens
  sync                   copy users and configuration from the server in the
                         [Sync] section of local.conf, for a standby server
  api METHOD PATH [JSON] send a request to the running server like to the REST
                         API, but without a token, for programs on this computer
  version                show the version

Environment: DUALGUARD_CONFIG  configuration file (/etc/dualguard/server.conf)
             DUALGUARD_STATE   directory for passkeys, biometric keys and certificates
             DUALGUARD_RUNTIME directory for the sessions, which survive a
                               restart but not a reboot
             DUALGUARD_SOCKET  administration socket (/run/dualguard-server.sock)
`

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// The package for OpenWrt sets others when it is built.
var (
	defaultState = "/var/lib/dualguard-server"
	defaultRun   = "/run"
)

var (
	configPath = env("DUALGUARD_CONFIG", "/etc/dualguard/server.conf")
	stateDir   = env("DUALGUARD_STATE", defaultState)
	runtimeDir = env("DUALGUARD_RUNTIME", defaultRun+"/dualguard-server")
	socketPath = env("DUALGUARD_SOCKET", defaultRun+"/dualguard-server.sock")
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "dualguard-server:", err)
		os.Exit(1)
	}
}

func command(name string, args []string) error {
	switch name {
	case "version", "--version":
		fmt.Printf("dualguard-server %s\nWireGuard: %s\n%s\n\n%s\nMIT License\n",
			about.Version, about.WireGuard(), about.Repository, about.Copyright)
		return nil
	case "init":
		return initialize(args)
	case "run":
		return run()
	case "user":
		if len(args) == 1 && args[0] == "list" {
			c, err := load()
			if err != nil {
				return err
			}
			for _, u := range c.Users {
				kind := ""
				switch {
				case u.WireGuard:
					kind = "\tWireGuard device"
				case u.Basic:
					kind = "\tBasic"
				}
				if !u.ImportUntil.IsZero() {
					kind += "\tnot imported yet"
				}
				if u.Disabled {
					kind += "\tdisabled"
				}
				fmt.Printf("%s\t%s%s\n", u.Name, addressTexts(u), kind)
			}
			return nil
		}
		if len(args) == 2 && args[0] == "remove" {
			return removeUser(args[1])
		}
		if len(args) == 2 && (args[0] == "disable" || args[0] == "enable") {
			return enableUser(args[1], args[0] == "enable")
		}
		if len(args) == 3 && args[0] == "address" {
			return moveUser(args[1], args[2])
		}
		if len(args) >= 2 && args[0] == "passkey" && (len(args) == 2 || len(args) == 3 && args[2] == "--remove") {
			return passkeys(args[1], len(args) == 3)
		}
		if len(args) >= 2 && args[0] == "biometrics" && (len(args) == 2 || len(args) == 4 && args[2] == "--remove") {
			remove := ""
			if len(args) == 4 {
				remove = args[3]
			}
			return biometrics(args[1], remove)
		}
		if len(args) >= 2 && args[0] == "2fa" {
			return userFactors(args[1], args[2:])
		}
		if len(args) >= 2 && args[0] == "log" {
			return userLog(args[1], args[2:])
		}
		if len(args) >= 2 && args[0] == "add" {
			return addUser(args[1], args[2:])
		}
		if len(args) >= 2 && args[0] == "reset" {
			return resetCredentials(args[1], args[2:])
		}
	case "token":
		return tokens(args)
	case "ui":
		return manageUI(args)
	case "sync":
		return synchronize()
	case "status":
		if len(args) == 0 {
			return status()
		}
		if len(args) == 1 && args[0] == "--json" {
			return statusJSON()
		}
	case "check":
		if len(args) == 0 {
			return check()
		}
	case "config":
		if len(args) == 0 || len(args) == 1 && args[0] == "--secrets" {
			return showConfig(len(args) == 1)
		}
	case "reload":
		_, err := admin(adminRequest{Command: "reload"})
		return err
	case "api":
		if len(args) == 2 || len(args) == 3 {
			return callAPI(args[0], args[1], strings.Join(args[2:], ""))
		}
	case "kick":
		if len(args) == 1 {
			if _, err := admin(adminRequest{Command: "kick", Name: args[0]}); err != nil {
				return err
			}
			fmt.Printf("Ended the session of %s.\n", args[0])
			return nil
		}
	}
	fmt.Fprint(os.Stderr, usage)
	return errors.New("unknown command")
}

func load() (*conf.Server, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	return parse(data)
}

// parse adds the settings of this computer to a configuration.
func parse(data []byte) (*conf.Server, error) {
	local, err := os.ReadFile(localPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	c, err := conf.ParseServerWithLocal(data, local)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}
	return c, nil
}

func initialize(args []string) error {
	flags := flag.NewFlagSet("init", flag.ExitOnError)
	endpoint := flags.String("endpoint", "", "public host name or address of this server")
	address := flags.String("address", "", "addresses of the server in the VPN and their networks, by default 10.99.0.1/24 and a random IPv6 network")
	routes := flags.String("routes", "0.0.0.0/0, ::/0", "networks that clients reach through the VPN")
	dns := flags.String("dns", "", "DNS servers for the clients")
	issuer := flags.String("issuer", "VPN", "name in the authenticator app")
	flags.Parse(args)
	if *endpoint == "" {
		return errors.New("--endpoint is required")
	}
	if _, err := os.Stat(configPath); err == nil {
		return fmt.Errorf("%s already exists", configPath)
	}
	if *address == "" {
		*address = "10.99.0.1/24"
		if hasIPv6() {
			*address += ", " + randomNetwork()
		}
	}
	up, down, err := firewallCommands(*address)
	if err != nil {
		return err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	text := fmt.Sprintf(`# dualguard server. "dualguard-server user add NAME" adds users.
[Server]
PrivateKey = %s
Endpoint = %s
Issuer = %s
# UDP ports for the VPN and for the login. Both must be reachable.
Port = %d
LoginPort = %d
# The server and its networks, from which "auto" takes the addresses of the users.
# With a single address like 10.99.0.1/32, users can have any address.
Address = %s
Routes = %s
%sMTU = %d
# After this time users must enter a new code.
SessionLifetime = 12h
# Passkeys need a web server with a domain. The certificate comes from Let's
# Encrypt if TCP port 443 of the domain leads here. See the README for others.
#WebURL = https://%s
# The VPN over TLS on TCP port 443, for clients in networks that block UDP.
#Fallback = yes
# Windows Hello needs a key in the TPM, and the TPM has to prove that. With "no",
# computers without such a proof can also use it.
#RequireTPM = yes
# Routers can log in with a key in hardware, without a person. Only users with
# "Allow2FA = hardware_key" may do that. "yes" accepts only keys with a proof that they
# are in a YubiKey.
#RequireYubiKey = no
# Second factors that nobody may use, except for users with Allow2FA. TOTP always
# stays, because setting up the others takes a code.
#Forbid2FA = passkey, touch_id, windows_hello, android_biometrics, security_key
# REST API for the users and for a standby server. It needs a certificate.
#APIListen = :8444
#APITLS = /etc/ssl/vpn.pem /etc/ssl/vpn.key
# Management UI for the browser, also with a certificate. The server then stores
# the private keys of new users. "dualguard-server ui setup" sets the password.
#UIListen = :8445
#UITLS = /etc/ssl/vpn.pem /etc/ssl/vpn.key
# Lets the clients run the commands that their own administrators have entered in
# commands.conf on their computers.
#ClientCommands = yes
# Priority of the VPN on Windows. With 100, other networks usually come first,
# for example for DNS.
#ClientMetric = 100
# The clients ask the servers in DNS only for names in these domains, and their own
# ones for the others. With a full tunnel it has no effect.
#DNSDomains = corp.example.com, lan
# For devices without a second factor (modes Basic and WireGuard): a network for their
# addresses, the only addresses and networks that they reach through the VPN, and what
# they get instead of Routes, DNS and DNSDomains. Without BasicAllow, only a firewall
# can restrict them.
#BasicAddress = 10.99.1.0/24
#BasicAllow = 10.20.0.15, 10.20.0.16
#BasicRoutes = 10.20.0.0/24
#BasicDNS = 10.20.0.53
#BasicDNSDomains = mail.example.com
# Shell commands, here for access to other networks through eth0. The rules in
# the table nat are NAT. The others let the traffic pass where the firewall drops
# forwarded packets, as Docker sets it up. %%i is the interface of the VPN.
#PostUp = %s
#PostDown = %s
`, key, *endpoint, *issuer, conf.DefaultPort, conf.DefaultLoginPort, *address, *routes, dnsLine(*dns), conf.DefaultMTU, *endpoint, up, down)
	if _, err := conf.ParseServer([]byte(text)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		return err
	}
	if err := conf.WriteFile(configPath, []byte(text)); err != nil {
		return err
	}
	fmt.Printf("Created %s.\n", configPath)
	return nil
}

func hasIPv6() bool {
	data, err := os.ReadFile("/proc/net/if_inet6")
	return err == nil && len(data) > 0
}

// randomNetwork returns the address of the server in a private IPv6 network. The
// 40 random bits keep it apart from other networks, see RFC 4193.
func randomNetwork() string {
	b := [16]byte{0: 0xfd, 15: 1}
	rand.Read(b[1:6])
	return netip.PrefixFrom(netip.AddrFrom16(b), 64).String()
}

// firewallCommands returns PostUp and PostDown for the networks in addresses.
func firewallCommands(addresses string) (up, down string, err error) {
	var nat, programs []string
	for _, s := range strings.Split(addresses, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if a, err2 := netip.ParseAddr(s); err2 == nil {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			return "", "", err
		}
		program := "iptables"
		if p.Addr().Is6() {
			program = "ip6tables"
		}
		if !p.IsSingleIP() { // otherwise the users have addresses from networks of their own
			nat = append(nat, fmt.Sprintf("%s -t nat -A POSTROUTING -s %s -o eth0 -j MASQUERADE; ", program, p.Masked()))
		}
		if !slices.Contains(programs, program) {
			programs = append(programs, program)
		}
	}
	up = strings.Join(nat, "") + "for t in " + strings.Join(programs, " ") + "; do " +
		"$t -I FORWARD -i %i -o eth0 -j ACCEPT; $t -I FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; done"
	return up, strings.NewReplacer(" -A ", " -D ", " -I ", " -D ").Replace(up), nil
}

func dnsLine(dns string) string {
	if dns == "" {
		return "#DNS = 10.99.0.1\n"
	}
	return "DNS = " + dns + "\n"
}

func addUser(name string, args []string) error {
	flags := flag.NewFlagSet("user add", flag.ExitOnError)
	address := flags.String("address", "", "addresses in the VPN, networks for the next free one in each, or auto")
	out := flags.String("out", "", "file for the profile, by default named after the user")
	device := flags.Bool("wireguard", false, "for the common WireGuard app, without a second factor")
	basic := flags.Bool("basic", false, "for DualGuard in the mode Basic, without a second factor")
	code := flags.Bool("code", false, "show a one-time code to import instead of a profile")
	show := flags.Bool("show", false, "show the profile instead of writing a file")
	flags.Parse(args)
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *show && (*device || *out != "") {
		return errors.New("--show does not go together with --wireguard or --out")
	}
	if *device && *basic {
		return errors.New("--wireguard and --basic exclude each other")
	}
	if *out == "" && !*code {
		*out = profileFile(name, *device)
	}
	second := withTOTP
	switch {
	case *device:
		second = withNone
	case *basic:
		second = withBasic
	}

	if *address == "" {
		return errors.New("--address is required: an address, a network for the next free one in it, or auto")
	}
	if _, err := os.Stat(*out); err == nil && !*show && *out != "" {
		return fmt.Errorf("%s already exists", *out)
	}
	u, err := createUser(name, strings.Split(*address, ","), second, factorRules{}, access{code: *code})
	if err != nil {
		return err
	}
	if *show {
		fmt.Printf("Added %s with address %s.\n\n", name, strings.Join(u.addresses, ", "))
		return errors.Join(showAccess(*out, u), reloadIfRunning())
	}
	if *out != "" {
		if err := conf.WriteFile(*out, u.file()); err != nil {
			return errors.Join(err, deleteUser(name))
		}
	}
	kind := ""
	switch u.mode {
	case conf.ModeWireGuard:
		kind = "the WireGuard device "
	case conf.ModeBasic:
		kind = "the Basic device "
	}
	fmt.Printf("Added %s%s with address %s.\n\n", kind, name, strings.Join(u.addresses, ", "))
	if err := printAccess(name, *out, u); err != nil {
		return err
	}
	return reloadIfRunning()
}

// showAccess is for the commands of the SSR, which can only show text. Nobody can
// get the profile later, because the server does not keep the private key.
func showAccess(file string, u *newUser) error {
	number := ""
	if u.totpURL == "" {
		fmt.Print("This is shown only once.\n\n")
	} else {
		fmt.Print("This is shown only once. Send the two parts to the user over separate channels.\n\n")
		number = "1. "
	}
	if u.code != nil {
		fmt.Printf("%sOne-time code for the import, valid until %s:\n\n%s\n", number, u.until.Local().Format(time.DateTime), bytes.TrimSpace(u.code))
		qr, err := qrcode.New(string(u.code), qrcode.Low)
		if err != nil {
			return err
		}
		fmt.Printf("\n%s\n", wideQR(qr.Bitmap()))
	} else {
		fmt.Printf("%sProfile, to save as %s:\n\n%s\n", number, file, bytes.TrimSpace(u.profile))
	}
	if u.totpURL == "" {
		return nil
	}
	_, query, _ := strings.Cut(u.totpURL, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return err
	}
	fmt.Printf("\n2. TOTP for the authenticator app\n\nSecret: %s\nURL:    %s\n", values.Get("secret"), u.totpURL)
	qr, err := qrcode.New(u.totpURL, qrcode.Low)
	if err != nil {
		return err
	}
	fmt.Printf("\nIf the QR code does not fit on the screen, zoom out.\n\n%s", wideQR(qr.Bitmap()))
	return nil
}

// wideQR draws a QR code with two characters for each module. Unlike the half
// blocks of ToSmallString, a camera can also read it with the large line spacing
// of the GUI of the SSR.
func wideQR(bitmap [][]bool) string {
	const border = 2 // of the 4 modules around the code, to save space
	var b strings.Builder
	for _, row := range bitmap[border : len(bitmap)-border] {
		line := ""
		for _, dark := range row[border:] {
			if dark {
				line += "██"
			} else {
				line += "  "
			}
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	return b.String()
}

// printAccess tells the administrator what to do with a new profile.
func printAccess(name, out string, u *newUser) error {
	if u.mode == conf.ModeWireGuard {
		qr, err := qrcode.New(string(u.profile), qrcode.Low)
		if err != nil {
			return err
		}
		fmt.Printf("Scan this with the WireGuard app, or import %s there.\n\n%s\n", out, qr.ToSmallString(false))
		fmt.Printf("There is no second factor: whoever has this code or the file gets into the VPN,\nuntil \"dualguard-server user disable %s\".\n", name)
		return nil
	}
	number := "1. "
	if u.mode == conf.ModeBasic {
		number = ""
	}
	if u.code != nil {
		qr, err := qrcode.New(string(u.code), qrcode.Low)
		if err != nil {
			return err
		}
		fmt.Printf("%sImport this one-time code with DualGuard until %s, as a QR code or as a file with\nthis text. Send it over a secure channel.\n\n%s\n%s\n",
			number, u.until.Local().Format(time.DateTime), qr.ToSmallString(false), u.code)
		if out != "" {
			fmt.Printf("The text is also in %s.\n", out)
		}
	} else {
		fmt.Printf("%sSend the profile %s to the user over a secure channel.\n", number, out)
	}
	if u.mode == conf.ModeBasic {
		fmt.Printf("There is no second factor: whoever has the profile gets into the VPN,\nuntil \"dualguard-server user disable %s\".\n", name)
		return nil
	}
	if u.totpURL == "" && u.code != nil {
		fmt.Printf("2. This user has no TOTP and needs a new passkey after the import: \"dualguard-server user passkey %s\".\n", name)
		return nil
	}
	if u.totpURL == "" {
		fmt.Printf("2. This user has no TOTP and needs a new passkey: \"dualguard-server user passkey %s\".\n", name)
		return nil
	}
	qr, err := qrcode.New(u.totpURL, qrcode.Medium)
	if err != nil {
		return err
	}
	fmt.Printf("2. Scan this with the authenticator app. Do not send it together with the profile.\n\n%s\n%s\n\n", qr.ToSmallString(false), u.totpURL)
	return nil
}

// resetCredentials locks out whoever has the old ones, even if something goes
// wrong afterwards.
func resetCredentials(name string, args []string) error {
	flags := flag.NewFlagSet("user reset", flag.ExitOnError)
	out := flags.String("out", "", "file for the new profile, by default named after the user")
	code := flags.Bool("code", false, "show a one-time code to import instead of a profile")
	flags.Parse(args)
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	c, err := load()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(c.Users, func(u *conf.User) bool { return u.Name == name })
	if i < 0 {
		return fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
	}
	if *out == "" && !*code {
		*out = profileFile(name, c.Users[i].WireGuard)
	}
	if _, err := os.Stat(*out); err == nil && *out != "" {
		return fmt.Errorf("nothing changed, because %s already exists. Move the old profile away or choose another file with --out", *out)
	}
	u, err := resetUser(name, access{code: *code})
	if err != nil {
		return err
	}
	reloadErr := reloadIfRunning()
	if *out == "" {
	} else if err := conf.WriteFile(*out, u.file()); err != nil {
		return errors.Join(fmt.Errorf("the old credentials of %s are replaced, but there is no new profile. Repeat the command: %w", name, err), reloadErr)
	}
	fmt.Printf("Reset %s. The old profile and all second factors are invalid.\n\n", name)
	if err := printAccess(name, *out, u); err != nil {
		return errors.Join(err, reloadErr)
	}
	if u.disabled {
		fmt.Printf("%s is still disabled. \"dualguard-server user enable %[1]s\" lets the user in.\n", name)
	}
	return reloadErr
}

// userFactors shows or changes which second factors a user may use.
func userFactors(name string, args []string) error {
	flags := flag.NewFlagSet("user 2fa", flag.ExitOnError)
	texts := [2]*string{flags.String("forbid", "", "list of second factors, or none"), flags.String("allow", "", "list of second factors, or none")}
	flags.Parse(args)
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	var lists [2][]string
	for i, text := range texts {
		if *text == "" {
			continue
		}
		var names []string
		if *text != "none" {
			names = strings.FieldsFunc(*text, func(r rune) bool { return r == ',' || r == ' ' })
		}
		var err error
		if lists[i], err = parseFactors(names); err != nil {
			return err
		}
	}
	changed := lists[0] != nil || lists[1] != nil
	if changed {
		if err := setUserFactors(name, lists[0], lists[1]); err != nil {
			return err
		}
	}
	c, err := load()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(c.Users, func(u *conf.User) bool { return u.Name == name })
	if i < 0 {
		return fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
	}
	u := c.Users[i]
	if u.Device() {
		return fmt.Errorf("user %q: %w", name, server.ErrDevice)
	}
	for _, f := range conf.Factors {
		state, reason := "allowed", ""
		if u.Forbids(f, c.Forbid) {
			state = "forbidden"
		}
		if slices.Contains(u.Forbid, f) || slices.Contains(u.Allow, f) {
			reason = " (rule of this user)"
		}
		fmt.Printf("%-14s %s%s\n", f, state, reason)
	}
	if changed {
		return reloadIfRunning()
	}
	return nil
}

// profileFile returns the usual name of the file with a profile.
func profileFile(name string, device bool) string {
	if device {
		return conf.DeviceFile(name)
	}
	return name + ".dgconf"
}

func passkeys(name string, remove bool) error {
	command := "passkey"
	if remove {
		command = "passkey-remove"
	}
	resp, err := admin(adminRequest{Command: command, Name: name})
	if err != nil {
		return err
	}
	if remove {
		fmt.Printf("Removed the passkeys of %s.\n", name)
		return nil
	}
	fmt.Printf("%s can add one passkey on this page:\n\n  %s\n\n", name, resp.URL)
	fmt.Println("The link works once, for 24 hours or until the server restarts. Send it over a\nsecure channel, and not together with the profile.")
	return nil
}

// biometrics lists the computers with a biometric key of a user, or
// removes one or all of them.
func biometrics(name string, remove string) error {
	if remove != "" {
		id := remove
		if id == "all" {
			id = ""
		}
		if _, err := admin(adminRequest{Command: "biometric-remove", Name: name, ID: id}); err != nil {
			return err
		}
		fmt.Printf("Removed the biometric key of %s: %s.\n", name, remove)
		return nil
	}
	resp, err := admin(adminRequest{Command: "status"})
	if err != nil {
		return err
	}
	for _, u := range resp.Users {
		if u.Name != name {
			continue
		}
		if len(u.Biometrics) == 0 {
			fmt.Printf("%s has no keys for Touch ID, Windows Hello, security keys or hardware keys.\n", name)
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
		fmt.Fprintln(w, "ID\tKIND\tCOMPUTER\tADDED")
		for _, key := range u.Biometrics {
			kind := key.Kind
			if kind == biometric.WindowsHello && !key.TPM {
				kind += " (no TPM)"
			}
			if key.YubiKey {
				kind += " (YubiKey)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", key.ID, kind, key.Name, key.Added.Local().Format(time.DateTime))
		}
		return w.Flush()
	}
	return fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
}

func removeUser(name string) error {
	if err := deleteUser(name); err != nil {
		return err
	}
	fmt.Printf("Removed %s.\n", name)
	return reloadIfRunning()
}

func moveUser(name, addresses string) error {
	if err := changeConfig(addressChange(name, strings.Split(addresses, ","))); err != nil {
		return err
	}
	c, err := load()
	if err != nil {
		return err
	}
	for _, u := range c.Users {
		if u.Name == name {
			fmt.Printf("%s has the address %s.\n", name, addressTexts(u))
		}
	}
	return reloadIfRunning()
}

func addressTexts(u *conf.User) string {
	var list []string
	for _, a := range u.Addresses {
		list = append(list, a.Addr().String())
	}
	return strings.Join(list, ", ")
}

func enableUser(name string, enabled bool) error {
	if err := setEnabled(name, enabled); err != nil {
		return err
	}
	if enabled {
		fmt.Printf("Enabled %s.\n", name)
	} else {
		fmt.Printf("Disabled %s.\n", name)
	}
	return reloadIfRunning()
}

func tokens(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "list":
		c, err := load()
		if err != nil {
			return err
		}
		for _, t := range c.Tokens {
			fmt.Printf("%s\t%s\n", t.Name, t.Role)
		}
		return nil
	case len(args) == 2 && args[0] == "remove":
		if err := changeConfig(func(data []byte) ([]byte, error) { return conf.RemoveToken(data, args[1]) }); err != nil {
			return err
		}
		return reloadIfRunning()
	case len(args) == 2 && args[0] == "add", len(args) == 3 && args[0] == "add" && args[2] == "--sync":
		role := conf.RoleUsers
		if len(args) == 3 {
			role = conf.RoleSync
		}
		token := rand.Text() + rand.Text()
		if err := changeConfig(func(data []byte) ([]byte, error) {
			return append(data, conf.FormatToken(args[1], token, role)...), nil
		}); err != nil {
			return err
		}
		fmt.Println(token)
		fmt.Fprintln(os.Stderr, "This is the only time that the token is shown.")
		return reloadIfRunning()
	}
	return errors.New("usage: dualguard-server token add NAME [--sync] | remove NAME | list")
}

func reloadIfRunning() error {
	_, err := admin(adminRequest{Command: "reload"})
	if errors.Is(err, errNotRunning) {
		fmt.Fprintln(os.Stderr, "The server is not running. The change applies when it starts.")
		return nil
	}
	return err
}

func status() error {
	resp, err := admin(adminRequest{Command: "status"})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "USER\tADDRESS\tENDPOINT\tHANDSHAKE\tRECEIVED\tSENT\tSESSION ENDS")
	for _, u := range resp.Users {
		ends := u.Expires.Local().Format(time.DateTime)
		if u.Disabled {
			fmt.Fprintf(w, "%s\t%s\t-\t-\t-\t-\tdisabled\n", u.Name, u.Address)
			continue
		}
		if !u.ImportUntil.IsZero() {
			ends = "not imported, code valid until " + u.ImportUntil.Local().Format(time.DateTime)
			if !time.Now().Before(u.ImportUntil) {
				ends = "not imported, code expired"
			}
			fmt.Fprintf(w, "%s\t%s\t-\t-\t-\t-\t%s\n", u.Name, u.Address, ends)
			continue
		}
		if u.WireGuard || u.Basic {
			ends = "never (Basic)"
			if u.WireGuard {
				ends = "never (WireGuard device)"
			}
			if u.Endpoint == "" {
				u.Endpoint = "-"
			}
		} else if !u.LoggedIn {
			fmt.Fprintf(w, "%s\t%s\t-\t-\t-\t-\t-\n", u.Name, u.Address)
			continue
		}
		if u.Endpoint == "" {
			u.Endpoint = "-"
		}
		handshake := "never"
		if !u.LastHandshake.IsZero() {
			handshake = time.Since(u.LastHandshake).Round(time.Second).String() + " ago"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", u.Name, u.Address, u.Endpoint, handshake, u.Rx, u.Tx, ends)
	}
	return w.Flush()
}

func statusJSON() error {
	resp, err := admin(adminRequest{Command: "status"})
	if err != nil {
		return err
	}
	users := resp.Users
	if users == nil {
		users = []server.UserStatus{}
	}
	return json.NewEncoder(os.Stdout).Encode(users)
}

// showConfig prints what the server works with, which may differ from the files.
func showConfig(secrets bool) error {
	resp, err := admin(adminRequest{Command: "config", Secrets: secrets})
	if err != nil {
		return err
	}
	fmt.Print(resp.Config)
	return nil
}

// The administration socket carries one JSON request and response per
// connection. Only root can open it.

type adminRequest struct {
	Command, Name, ID  string
	Secrets            bool   // for the command config
	Method, Path, Body string // for the command api
}

type adminResponse struct {
	Error  string
	URL    string
	Config string
	Users  []server.UserStatus
	Check  *checkState
	Status int    // of the command api
	Answer []byte // the same
}

var errNotRunning = errors.New("the server is not running")

func admin(req adminRequest) (*adminResponse, error) {
	c, err := net.Dial("unix", socketPath)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, err
		}
		return nil, errNotRunning
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp adminResponse
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return &resp, nil
}

func serveAdmin(l net.Listener, d *daemon) {
	api := d.localAPI()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		var req adminRequest
		var resp adminResponse
		if json.NewDecoder(bufio.NewReader(c)).Decode(&req) == nil {
			var err error
			switch req.Command {
			case "status":
				resp.Users, err = d.server.Status()
			case "kick":
				err = d.server.Kick(req.Name)
			case "passkey", "passkey-remove":
				resp.URL, err = d.server.Passkey(req.Name, req.Command == "passkey-remove")
			case "biometric-remove":
				err = d.server.RemoveBiometric(req.Name, req.ID)
			case "check":
				resp.Check = d.check()
			case "config":
				resp.Config = string(d.config.Load().Format(req.Secrets))
			case "reload":
				err = d.reload()
			case "api":
				resp.Status, resp.Answer, err = request(api, req.Method, req.Path, req.Body)
			default:
				err = errors.New("unknown command")
			}
			if err != nil {
				resp.Error = err.Error()
			}
			json.NewEncoder(c).Encode(resp)
		}
		c.Close()
	}
}
