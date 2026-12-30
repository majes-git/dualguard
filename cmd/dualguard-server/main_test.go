package main

import (
	"net/netip"
	"testing"
)

func TestFirewallCommands(t *testing.T) {
	up, down, err := firewallCommands("10.9.0.1/24, fd00:1::1/64")
	if err != nil {
		t.Fatal(err)
	}
	const forward = "-i %i -o eth0 -j ACCEPT; "
	const back = "-i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; done"
	if want := "iptables -t nat -A POSTROUTING -s 10.9.0.0/24 -o eth0 -j MASQUERADE; " +
		"ip6tables -t nat -A POSTROUTING -s fd00:1::/64 -o eth0 -j MASQUERADE; " +
		"for t in iptables ip6tables; do $t -I FORWARD " + forward + "$t -I FORWARD " + back; up != want {
		t.Errorf("got  %s\nwant %s", up, want)
	}
	if want := "iptables -t nat -D POSTROUTING -s 10.9.0.0/24 -o eth0 -j MASQUERADE; " +
		"ip6tables -t nat -D POSTROUTING -s fd00:1::/64 -o eth0 -j MASQUERADE; " +
		"for t in iptables ip6tables; do $t -D FORWARD " + forward + "$t -D FORWARD " + back; down != want {
		t.Errorf("got  %s\nwant %s", down, want)
	}
	if _, _, err := firewallCommands("10.9.0.1"); err != nil {
		t.Error(err)
	}
	if _, _, err := firewallCommands("x"); err == nil {
		t.Error("an invalid address was accepted")
	}
}

func TestRandomNetwork(t *testing.T) {
	p := netip.MustParsePrefix(randomNetwork())
	if !p.Addr().IsPrivate() || p.Bits() != 64 || p.Addr() != p.Masked().Addr().Next() || randomNetwork() == p.String() {
		t.Errorf("unexpected network %s", p)
	}
}

func TestWideQR(t *testing.T) {
	const border = 4
	bitmap := make([][]bool, 2+2*border) // a code of two by two modules
	for i := range bitmap {
		bitmap[i] = make([]bool, len(bitmap))
	}
	bitmap[border][border] = true
	bitmap[border+1][border+1] = true
	if got, want := wideQR(bitmap), "\n\n    ██\n      ██\n\n\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
