package main

import (
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"unicode"

	"github.com/majes-git/dualguard/internal/conf"
)

// basicFirewall enforces BasicAllow with nftables, in a table of its own. It only
// drops packets, so that other rules on this computer still apply to the rest.
type basicFirewall struct {
	device string
	rules  string // in use, or empty
	clean  bool   // there are no rules of a killed server
}

// apply replaces the rules. If that fails, the old ones stay.
func (f *basicFirewall) apply(c *conf.Server) error {
	rules := basicRules(f.device, c)
	if rules == "" && !f.clean { // without nftables, there are none
		exec.Command("nft", "delete", "table", "inet", tableName(f.device)).Run()
	}
	f.clean = true
	if rules == f.rules {
		return nil
	}
	script := rules
	if script == "" {
		script = dropTable(f.device)
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("BasicAllow needs nftables: %w: %s", err, strings.TrimSpace(string(out)))
	}
	f.rules = rules
	return nil
}

func (f *basicFirewall) remove() {
	if f.rules != "" {
		exec.Command("nft", "delete", "table", "inet", tableName(f.device)).Run()
	}
}

// tableName has only characters that nft accepts without quotes, which it does not know
// for names.
func tableName(device string) string {
	return "dualguard-" + strings.Map(func(r rune) rune {
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
			return r
		}
		return '_'
	}, device)
}

// dropTable also works if there is no such table.
func dropTable(device string) string {
	return fmt.Sprintf("table inet %[1]s\ndelete table inet %[1]s\n", tableName(device))
}

// basicRules returns the input for nft, or nothing without BasicAllow. WireGuard makes
// sure that a device only uses its own addresses.
func basicRules(device string, c *conf.Server) string {
	if len(c.Basic.Allow) == 0 {
		return ""
	}
	_, servers, _ := c.ForDevices()
	var dns, sources []netip.Prefix
	for _, a := range servers {
		dns = append(dns, netip.PrefixFrom(a, a.BitLen()))
	}
	for _, u := range c.Users {
		if u.Device() {
			sources = append(sources, u.Addresses...)
		}
	}
	var sets, check, jump strings.Builder
	for _, v := range []struct {
		family, kind string
		v4           bool
	}{{"ip", "ipv4_addr", true}, {"ip6", "ipv6_addr", false}} {
		set := func(name string, all []netip.Prefix) bool {
			var list []string
			for _, p := range all {
				if p.Addr().Is4() == v.v4 && !slices.Contains(list, p.String()) {
					list = append(list, p.String())
				}
			}
			if len(list) > 0 {
				fmt.Fprintf(&sets, "\tset %s_%s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { %s }\n\t}\n",
					name, v.family, v.kind, strings.Join(list, ", "))
			}
			return len(list) > 0
		}
		if set("basic", sources) {
			fmt.Fprintf(&jump, "\t\tiifname %q %s saddr @basic_%[2]s jump check\n", device, v.family)
		}
		if set("allow", c.Basic.Allow) {
			fmt.Fprintf(&check, "\t\t%s daddr @allow_%[1]s accept\n", v.family)
		}
		if set("dns", dns) {
			fmt.Fprintf(&check, "\t\t%s daddr @dns_%[1]s meta l4proto { tcp, udp } th dport 53 accept\n", v.family)
		}
	}
	return dropTable(device) + fmt.Sprintf(`table inet %s {
%s	chain check {
		ct state established,related accept
%s		drop
	}
	chain forward {
		type filter hook forward priority filter - 1
%[4]s	}
	chain input {
		type filter hook input priority filter - 1
%[4]s	}
}
`, tableName(device), sets.String(), check.String(), jump.String())
}
