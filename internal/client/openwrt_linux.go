package client

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// openWrt has the "ip" of BusyBox, which knows no "not" and only small numbers for
// tables, and dnsmasq for the names.
var openWrt = func() bool {
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil
}()

const openWrtTable = "1000"

// dnsmasqFile is in the directory for further settings of each dnsmasq. It is in RAM.
const dnsmasqFile = "dualguard-client.conf"

// openWrtRules do the same as the ones of wg-quick: Encrypted packets have the mark and
// may only use the main table, the others use its default route only without the tunnel.
func openWrtRules() [][]string {
	mark := fmt.Sprint(fwmark)
	var rules [][]string
	for i, rule := range [][]string{
		{"fwmark", mark, "table", "main"},
		{"fwmark", mark, "type", "unreachable"},
		{"table", "main", "suppress_prefixlength", "0"},
		{"table", openWrtTable},
	} {
		rules = append(rules, append([]string{"pref", fmt.Sprint(32100 + i)}, rule...))
	}
	return rules
}

// setOpenWrtDNS lets dnsmasq ask the servers of the VPN: for everything if all traffic
// goes through the tunnel, and otherwise only for the domains from the server, the
// profile and DUALGUARD_DOMAINS.
func (t *linuxTunnel) setOpenWrtDNS(c *tunnelConfig) error {
	domains := append(strings.Fields(os.Getenv("DUALGUARD_DOMAINS")), slices.Concat(c.DNSDomains, c.SearchDomains)...)
	slices.Sort(domains)
	domains = slices.Compact(domains)
	text := dnsmasqSettings(texts(c.DNS), domains, c.fullTunnel())
	if text == "" {
		return errors.New("the tunnel is not for all traffic, and there are no domains for them in the settings")
	}
	directories, _ := filepath.Glob("/tmp/dnsmasq*.d")
	if len(directories) == 0 {
		return errors.New("dnsmasq is not running")
	}
	t.undo = append(t.undo, removeOpenWrtDNS)
	for _, d := range directories {
		if err := os.WriteFile(filepath.Join(d, dnsmasqFile), []byte(text), 0o644); err != nil {
			return err
		}
	}
	return run("", "/etc/init.d/dnsmasq", "restart")
}

func dnsmasqSettings(servers, domains []string, everything bool) string {
	var text strings.Builder
	if everything {
		text.WriteString("no-resolv\n")
		for _, s := range servers {
			fmt.Fprintf(&text, "server=%s\n", s)
		}
	}
	for _, d := range domains {
		if d = strings.Trim(d, "."); d == "" || strings.ContainsAny(d, "/#,\n") {
			continue
		}
		for _, s := range servers {
			fmt.Fprintf(&text, "server=/%s/%s\n", d, s)
		}
		// OpenWrt refuses private addresses in answers otherwise.
		fmt.Fprintf(&text, "rebind-domain-ok=/%s/\n", d)
	}
	return text.String()
}

func removeOpenWrtDNS() {
	files, _ := filepath.Glob("/tmp/dnsmasq*.d/" + dnsmasqFile)
	for _, f := range files {
		os.Remove(f)
	}
	if len(files) > 0 {
		run("", "/etc/init.d/dnsmasq", "restart")
	}
}
