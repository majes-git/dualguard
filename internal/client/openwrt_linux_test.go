package client

import "testing"

func TestDnsmasqSettings(t *testing.T) {
	for _, test := range []struct {
		domains    []string
		everything bool
		want       string
	}{
		{nil, false, ""},
		{nil, true, "no-resolv\nserver=10.0.0.1\nserver=fd00::1\n"},
		{[]string{"corp.example.", "a/b"}, false, "server=/corp.example/10.0.0.1\nserver=/corp.example/fd00::1\nrebind-domain-ok=/corp.example/\n"},
	} {
		if got := dnsmasqSettings([]string{"10.0.0.1", "fd00::1"}, test.domains, test.everything); got != test.want {
			t.Errorf("%+v: %q", test, got)
		}
	}
}
