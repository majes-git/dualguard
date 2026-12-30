package client

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/ipc"
)

func TestOnDemand(t *testing.T) {
	path := filepath.Join(t.TempDir(), onDemandFile)
	o := loadOnDemand(path)
	m := &Manager{onDemand: o, journal: newJournal()}
	now := time.Now()
	home, hotel := network{"192.168.1.1", "02:00:00:00:00:01", ""}, network{"192.168.1.1", "02:00:00:00:00:02", "Hotel"}
	check := func(step, want string) {
		t.Helper()
		if got := o.wanted(now); got != want {
			t.Errorf("%s: got %q", step, got)
		}
	}
	o.observe(home)
	check("off", "")
	o.settings.Profile = "work"
	check("on", "work")
	if err := m.trust(home.id(), "", ipc.OnDemandForeign, true); err != nil {
		t.Fatal(err)
	}
	check("trusted", "")
	if err := m.trust(hotel.id(), "", ipc.OnDemandForeign, true); err == nil {
		t.Error("trusts a network from elsewhere")
	}
	if !o.observe(hotel) || o.observe(hotel) {
		t.Error("the change was not noticed once")
	}
	check("same address, other router", "work")
	o.failed(now)
	check("not reachable", "")
	now = now.Add(onDemandRetry)
	check("later", "work")
	if o.askUser(home) || !o.askUser(hotel) || o.status().Due == 0 {
		t.Error("login is not due")
	}
	check("asked", "")
	o.stayQuiet()
	o.observe(network{})
	check("offline", "")
	o.observe(hotel)
	if check("back after the user has disconnected", ""); o.status().Due != 0 {
		t.Error("asks again")
	}
	o.observe(home)
	check("home", "")
	o.observe(hotel)
	check("hotel again", "work")

	unknown := network{Gateway: "192.168.1.1"}
	for range unknownLooks - 1 {
		if o.observe(unknown) {
			t.Error("too early")
		}
	}
	if !o.observe(unknown) || o.status().Known || m.trust(unknown.id(), "", ipc.OnDemandForeign, true) == nil {
		t.Error("a router without a hardware address must stay unknown")
	}
	check("unknown router", "work")

	o = loadOnDemand(path)
	if st := o.status(); st.Profile != "work" || len(st.Networks) != 1 || st.Networks[0] != (ipc.Network{ID: home.id(), Name: "192.168.1.1"}) {
		t.Errorf("stored %+v", st)
	}
	o.rename("work", "office")
	o.rename("other", "")
	if o.profile() != "office" {
		t.Error("not renamed")
	}
}

func TestOnDemandSelected(t *testing.T) {
	o := loadOnDemand(filepath.Join(t.TempDir(), onDemandFile))
	m := &Manager{onDemand: o, journal: newJournal()}
	now := time.Now()
	guest, home := network{"192.168.1.1", "02:00:00:00:00:01", ""}, network{"192.168.1.1", "02:00:00:00:00:02", ""}
	o.settings.Profile, o.settings.Mode = "work", ipc.OnDemandSelected
	o.observe(guest)
	if o.wanted(now) != "" || o.askUser(guest) {
		t.Error("connects in a network that was not chosen")
	}
	if err := m.trust(guest.id(), "Guests", ipc.OnDemandSelected, true); err != nil {
		t.Fatal(err)
	}
	if st := o.status(); !st.Selected || st.Trusted || st.Network.Name != "Guests" || len(st.Chosen) != 1 {
		t.Errorf("got %+v", st)
	}
	if o.wanted(now) != "" {
		t.Error("connects right after the choice")
	}
	o.observe(home)
	if o.wanted(now) != "" {
		t.Error("connects at home")
	}
	o.observe(guest)
	if o.wanted(now) != "work" {
		t.Error("does not connect in the chosen network")
	}
	// The other mode has its own list.
	o.settings.Mode = ipc.OnDemandForeign
	if o.wanted(now) != "work" || m.trust(guest.id(), "", ipc.OnDemandForeign, false) == nil {
		t.Error("the lists are mixed up")
	}
	if err := m.trust(guest.id(), "", ipc.OnDemandSelected, false); err != nil || len(o.status().Chosen) != 0 {
		t.Error("not removed", err)
	}
}

func TestOnDemandLeaves(t *testing.T) {
	o := loadOnDemand(filepath.Join(t.TempDir(), onDemandFile))
	m := &Manager{onDemand: o, journal: newJournal()}
	office, hotel := network{"10.0.0.1", "02:00:00:00:00:01", ""}, network{"10.0.1.1", "02:00:00:00:00:02", ""}
	o.settings.Profile = "work"
	o.observe(office)
	if err := m.trust(office.id(), "", ipc.OnDemandForeign, true); err != nil {
		t.Fatal(err)
	}
	check := func(step string, want bool) {
		t.Helper()
		if o.leaves("work") != want {
			t.Error(step)
		}
	}
	o.observe(hotel)
	o.connects("work", true)
	check("in the hotel", false)
	o.observe(network{})
	check("offline", false)
	for range unknownLooks {
		o.observe(network{Gateway: "10.0.0.1"})
	}
	check("unknown router", false)
	o.observe(office)
	check("in the office", true)
	if o.leaves("other") || o.leaves("") {
		t.Error("wrong profile")
	}

	// The user confirms the login that is due.
	o.observe(hotel)
	if !o.askUser(hotel) {
		t.Fatal("login is not due")
	}
	o.connects("work", false)
	o.connected()
	o.observe(office)
	check("after a login", true)

	o.observe(hotel)
	o.connects("work", false)
	o.observe(office)
	check("connected by the user", false)

	// Right after the click, the connection stays.
	o.observe(hotel)
	o.connects("work", true)
	if err := m.trust(hotel.id(), "", ipc.OnDemandForeign, true); err != nil {
		t.Fatal(err)
	}
	check("trusted meanwhile", false)
	o.settings.Mode = ipc.OnDemandSelected
	o.observe(office)
	check("not a chosen network", true)
	o.settings.Profile = ""
	check("off", false)
}

func TestNetworkTables(t *testing.T) {
	routes := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	if got := linuxGateway(routes); got != "10.0.0.1" {
		t.Errorf("got %q", got)
	}
	arp := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"10.0.0.1         0x1         0x2         02:42:ac:11:00:01     *        eth0\n10.0.0.2 0x1 0x0 00:00:00:00:00:00 * eth0\n"
	if linuxNeighbor(arp, "10.0.0.1") != "02:42:ac:11:00:01" || linuxNeighbor(arp, "10.0.0.2") != "" || linuxNeighbor(arp, "10.0.0.3") != "" {
		t.Error("wrong neighbor")
	}
	mac := parseRoutes("Destination Gateway Flags Netif Expire\ndefault link#20 UCSIg utun4\ndefault 10.0.0.1 UGScIg en1\ndefault 192.168.1.1 UGScg en0\n")
	if g, d := defaultGateway(mac); g != "192.168.1.1" || d != "en0" {
		t.Errorf("got %s %s", g, d)
	}
	if got := bsdNeighbor("? (192.168.1.1) at a4:b1:e9:0:1:2 on en0 ifscope [ethernet]"); got != "a4:b1:e9:00:01:02" {
		t.Errorf("got %q", got)
	}
	if bsdNeighbor("? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]") != "" || bsdNeighbor("192.168.1.1 (192.168.1.1) -- no entry") != "" {
		t.Error("wrong neighbor")
	}
}
