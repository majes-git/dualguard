package client

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The Name Resolution Policy Table (NRPT) tells Windows which DNS servers to ask for
// the names in a domain. Its rules are in the registry and survive a reboot, so
// they need IDs by which a later service can recognize and remove them.
const (
	dnsRules       = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	dnsPolicyRules = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	dnsRuleID      = "{D6A1D6C7-5B1E-4C39-9F0E-" // and the number of the rule
	dnsRuleDomains = 50                          // Windows ignores more in one rule
	dnsRuleServers = 8                           // for ConfigOptions: the rule has GenericDNSServers
)

var flushDNS = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// policyHasDNSRules reports whether Windows only uses the rules of a group policy.
// The key is enough for that, even without any rules.
func policyHasDNSRules() bool {
	_, err := subKeys(dnsPolicyRules)
	return err == nil
}

func subKeys(path string) ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(0)
}

func addDNSRules(domains, servers []string) error {
	number := 0
	for part := range slices.Chunk(domains, dnsRuleDomains) {
		names := make([]string, len(part))
		for i, d := range part {
			names[i] = "." + d // also the domain itself
		}
		if err := addDNSRule(fmt.Sprintf("%s%012X}", dnsRuleID, number), names, servers); err != nil {
			return errors.Join(err, RemoveDNSRules())
		}
		number++
	}
	flushDNS.Call()
	return nil
}

func addDNSRule(id string, names, servers []string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, dnsRules+`\`+id, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return errors.Join(
		k.SetDWordValue("Version", 1),
		k.SetStringsValue("Name", names),
		k.SetStringValue("GenericDNSServers", strings.Join(servers, "; ")),
		k.SetDWordValue("ConfigOptions", dnsRuleServers),
	)
}

// RemoveDNSRules removes all rules of this client.
func RemoveDNSRules() error {
	rules, err := subKeys(dnsRules)
	if err == registry.ErrNotExist {
		return nil
	} else if err != nil {
		return err
	}
	var errs []error
	removed := false
	for _, id := range rules {
		if strings.HasPrefix(strings.ToUpper(id), dnsRuleID) {
			errs = append(errs, registry.DeleteKey(registry.LOCAL_MACHINE, dnsRules+`\`+id))
			removed = true
		}
	}
	if removed {
		flushDNS.Call()
	}
	return errors.Join(errs...)
}
