package conf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WireGuard is the content of a common WireGuard configuration, as wg-quick
// and the official apps use it. Its server knows no second factor.
type WireGuard struct {
	Addresses     []netip.Prefix
	DNS           []netip.Addr
	SearchDomains []string
	MTU           int // 0 leaves the choice to the client
	ListenPort    uint16
	Peers         []*WireGuardPeer
}

type WireGuardPeer struct {
	PublicKey    wgtypes.Key
	PresharedKey wgtypes.Key // zero if there is none
	Endpoint     string      // empty if only the peer can connect
	AllowedIPs   []netip.Prefix
	Keepalive    time.Duration
}

// These settings of wg-quick are left out. The service runs as root, so it must
// not run commands from a file that somebody sent.
var ignoredSettings = map[string]string{
	"preup": "PreUp", "postup": "PostUp", "predown": "PreDown", "postdown": "PostDown",
	"saveconfig": "SaveConfig", "fwmark": "FwMark",
}

// These may be repeated, which adds to the list.
var listSettings = []string{"address", "dns", "allowedips", "preup", "postup", "predown", "postdown"}

var domainPattern = regexp.MustCompile(`^[a-zA-Z0-9_]([a-zA-Z0-9_.-]*[a-zA-Z0-9_])?\.?$`)

// refuseCommands tells where commands belong instead of in a profile.
func refuseCommands(s *section) error {
	for _, key := range []string{"preup", "postup", "predown", "postdown"} {
		if _, ok := s.keys[key]; ok {
			return fmt.Errorf("%s is not possible in a profile, an administrator can add it to commands.conf", ignoredSettings[key])
		}
	}
	return nil
}

func metric(dst *int) func(string) error {
	return func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 9999 {
			return errors.New("must be between 1 and 9999")
		}
		*dst = n
		return nil
	}
}

func isWireGuard(sections []*section) bool {
	return slices.ContainsFunc(sections, func(s *section) bool { return s.name == "interface" })
}

// parseWireGuard returns the names of ignored settings, too. Edited profiles
// must not have any, because the user would miss that they do nothing.
func parseWireGuard(sections []*section, old *Profile) (*Profile, []string, error) {
	w := &WireGuard{}
	p := &Profile{WireGuard: w}
	var ignored []string
	interfaces := 0
	for _, s := range sections {
		for key := range s.keys {
			name, ok := ignoredSettings[key]
			if !ok || s.name != "interface" {
				continue
			}
			if old != nil {
				if err := refuseCommands(s); err != nil {
					return nil, nil, err
				}
				return nil, nil, fmt.Errorf("%s is not supported", name)
			}
			ignored = append(ignored, name)
			delete(s.keys, key)
		}
		var err error
		switch s.name {
		case "interface":
			interfaces++
			err = s.decode([]string{"privatekey", "address"}, map[string]func(string) error{
				"name": profileName(&p.Name),
				"privatekey": func(s string) error {
					if s == Hidden && old != nil {
						p.PrivateKey = old.PrivateKey
						return nil
					}
					return key(&p.PrivateKey)(s)
				},
				"address": list(&w.Addresses, address),
				"dns": func(s string) error {
					// Everything that is not an address is a search domain.
					var items []string
					list(&items, func(s string) (string, error) { return s, nil })(s)
					for _, item := range items {
						if a, err := netip.ParseAddr(item); err == nil {
							w.DNS = append(w.DNS, a)
						} else if domainPattern.MatchString(item) {
							w.SearchDomains = append(w.SearchDomains, item)
						} else {
							return fmt.Errorf("%q is neither an address nor a domain", item)
						}
					}
					return nil
				},
				"listenport": func(s string) error {
					if s == "0" {
						return nil
					}
					return port(&w.ListenPort)(s)
				},
				"mtu": func(s string) error {
					n, err := strconv.Atoi(s)
					if err != nil || n != 0 && (n < 576 || n > 65535) {
						return errors.New("must be between 576 and 65535")
					}
					w.MTU = n
					return nil
				},
				"table": func(s string) error {
					if !strings.EqualFold(s, "auto") {
						return errors.New("only auto is supported, AllowedIPs decides what goes through the tunnel")
					}
					return nil
				},
				"dnsdomains":   list(&p.DNSDomains, parseDomain),
				"localnetwork": yesNo(&p.LocalNetwork),
				"metric":       metric(&p.Metric),
			})
		case "peer":
			peer := &WireGuardPeer{}
			hidden := false
			err = s.decode([]string{"publickey"}, map[string]func(string) error{
				"publickey": key(&peer.PublicKey),
				"presharedkey": func(s string) error {
					if hidden = s == Hidden && old != nil; hidden {
						return nil
					}
					return key(&peer.PresharedKey)(s)
				},
				"allowedips": list(&peer.AllowedIPs, route),
				"endpoint":   endpoint(&peer.Endpoint),
				"persistentkeepalive": func(s string) error {
					n, err := strconv.ParseUint(s, 10, 16)
					if err != nil && !strings.EqualFold(s, "off") {
						return errors.New("must be off, or up to 65535 seconds")
					}
					peer.Keepalive = time.Duration(n) * time.Second
					return nil
				},
			})
			if err == nil && hidden {
				if peer.PresharedKey, hidden = old.presharedKeyOf(peer.PublicKey); !hidden {
					err = fmt.Errorf("[peer] line %d: enter the PresharedKey for the new PublicKey", s.first+1)
				}
			}
			for _, other := range w.Peers {
				if err == nil && other.PublicKey == peer.PublicKey {
					err = fmt.Errorf("[peer] line %d: this PublicKey is used twice", s.first+1)
				}
			}
			w.Peers = append(w.Peers, peer)
		default:
			err = fmt.Errorf("line %d: unknown section [%s]", s.first+1, s.name)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	if interfaces != 1 {
		return nil, nil, errors.New("there must be exactly one [Interface] section")
	}
	if len(w.Peers) == 0 {
		return nil, nil, errors.New("the [Peer] section is missing")
	}
	slices.Sort(ignored)
	return p, ignored, nil
}

func (p *Profile) presharedKeyOf(peer wgtypes.Key) (wgtypes.Key, bool) {
	if p.WireGuard != nil {
		for _, other := range p.WireGuard.Peers {
			if other.PublicKey == peer {
				return other.PresharedKey, true
			}
		}
	}
	return wgtypes.Key{}, false
}

// format writes a configuration that wg-quick understands except for Name,
// DNSDomains, LocalNetwork and Metric.
func (w *WireGuard) format(p *Profile, secret func(wgtypes.Key) string) []byte {
	var b strings.Builder
	line := func(present bool, name string, value any) {
		if present {
			fmt.Fprintf(&b, "%s = %v\n", name, value)
		}
	}
	b.WriteString("[Interface]\n")
	line(p.Name != "", "Name", p.Name)
	line(true, "PrivateKey", secret(p.PrivateKey))
	line(true, "Address", join(w.Addresses))
	dns := append(texts(w.DNS), w.SearchDomains...)
	line(len(dns) > 0, "DNS", strings.Join(dns, ", "))
	if len(p.DNSDomains) > 0 {
		b.WriteString("# Only names in these domains go to the DNS servers above.\n")
		line(true, "DNSDomains", strings.Join(p.DNSDomains, ", "))
	}
	line(w.MTU != 0, "MTU", w.MTU)
	line(w.ListenPort != 0, "ListenPort", w.ListenPort)
	if p.LocalNetwork {
		b.WriteString("# Windows: Devices with private addresses stay reachable beside the tunnel.\nLocalNetwork = yes\n")
	}
	if p.Metric != 0 {
		fmt.Fprintf(&b, "%s\nMetric = %d\n", profileComments[false].metric, p.Metric)
	}
	for _, peer := range w.Peers {
		b.WriteString("\n[Peer]\n")
		line(true, "PublicKey", peer.PublicKey)
		if peer.PresharedKey != (wgtypes.Key{}) {
			line(true, "PresharedKey", secret(peer.PresharedKey))
		}
		line(len(peer.AllowedIPs) > 0, "AllowedIPs", join(peer.AllowedIPs))
		line(peer.Endpoint != "", "Endpoint", peer.Endpoint)
		line(peer.Keepalive != 0, "PersistentKeepalive", int(peer.Keepalive.Seconds()))
	}
	return []byte(b.String())
}

// NameFromFile makes a valid profile name from the name of a file, because
// WireGuard configurations have no name inside.
func NameFromFile(file string) string {
	name := ProfileName(filepath.Base(strings.ReplaceAll(file, `\`, "/")))
	name = strings.TrimSuffix(name, filepath.Ext(name))
	name = strings.Map(func(r rune) rune {
		if r == ' ' || profilePattern.MatchString("x"+string(r)) {
			return r
		}
		return '-'
	}, name)
	name = strings.Trim(strings.Join(strings.Fields(name), " "), "-._@ ")
	if r := []rune(name); len(r) > 40 { // leaves space for a number
		name = strings.TrimRight(string(r[:40]), " ")
	}
	if CheckProfileName(name) != nil {
		return "wireguard"
	}
	return name
}

// DeviceProfile returns the configuration for the common WireGuard app of a
// user with WireGuard set.
func (c *Server) DeviceProfile(u *User, private wgtypes.Key) ([]byte, error) {
	service := c.Addresses[0].Addr()
	routes, dns, _ := c.ForDevices() // the app knows no DNS for single domains
	// The server does not answer with BasicAllow, and BasicRoutes is meant as it is.
	if len(c.Basic.Allow) == 0 && len(c.Basic.Routes) == 0 && !slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Contains(service) }) {
		routes = append(routes, netip.PrefixFrom(service, service.BitLen()))
	}
	// No name, because the official apps refuse settings that they do not know.
	p := &Profile{PrivateKey: private, WireGuard: &WireGuard{
		Addresses: u.Addresses, DNS: dns, MTU: c.MTU,
		Peers: []*WireGuardPeer{{
			PublicKey: c.TunnelKey.PublicKey(), PresharedKey: u.PresharedKey,
			Endpoint: net.JoinHostPort(c.Endpoint, fmt.Sprint(c.Port)), AllowedIPs: routes,
		}},
	}}
	data := p.format(wgtypes.Key.String) // short enough for a QR code
	_, err := ParseProfile(data)
	return data, err
}

// DeviceFile returns the name of the file for DeviceProfile. The official apps
// name the tunnel after it, and most of them allow only 15 characters.
func DeviceFile(name string) string {
	name = strings.ReplaceAll(name, "@", "-")
	return name[:min(len(name), 15)] + ".conf"
}
