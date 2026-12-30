package client

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
)

const (
	onDemandFile     = "ondemand.json"
	onDemandInterval = 5 * time.Second
	// The addresses of this computer show most changes of the network. Two
	// networks can give it the same address, so look at the router as well
	// after this time.
	networkRecheck = time.Minute
	// A router whose hardware address is unknown for so many looks counts as one
	// that is not trusted.
	unknownLooks = 3

	onDemandRetry    = 15 * time.Second
	onDemandMaxRetry = 5 * time.Minute
)

// network is the one that this computer uses for the Internet outside of the
// tunnel. Its router identifies it: Systems only tell the name of a WLAN with
// access to the location, everybody can use the same name, and a cable has none.
type network struct {
	Gateway string // IPv4 address of the router, empty while offline
	MAC     string // empty if unknown
	Name    string // empty if the system knows none
}

func (n network) id() string {
	if n.MAC == "" {
		return n.Gateway
	}
	return n.Gateway + " " + n.MAC
}

func (n network) label() string {
	if n.Name != "" {
		return n.Name
	}
	return n.Gateway
}

// onDemandSettings are the content of onDemandFile. Only one profile can be
// connected at a time, so only one can connect by itself.
type onDemandSettings struct {
	Profile string        `json:"profile,omitempty"`
	Mode    string        `json:"mode,omitempty"`
	Trusted []ipc.Network `json:"trusted,omitempty"`
	Chosen  []ipc.Network `json:"chosen,omitempty"` // for ipc.OnDemandSelected
}

func contains(list []ipc.Network, n network) bool {
	return n.MAC != "" && slices.ContainsFunc(list, func(t ipc.Network) bool { return t.ID == n.id() })
}

// connectsIn reports whether the profile belongs into this network.
func (s *onDemandSettings) connectsIn(n network) bool {
	if n.Gateway == "" {
		return false
	}
	if s.Mode == ipc.OnDemandSelected {
		return contains(s.Chosen, n)
	}
	return !contains(s.Trusted, n)
}

// leavesIn reports whether a connection on demand ends in this network. If the
// router cannot be recognized, it stays, because it may protect the user.
func (s *onDemandSettings) leavesIn(n network) bool {
	return n.Gateway != "" && n.MAC != "" && !s.connectsIn(n)
}

// onDemand decides when a profile connects without a click. For a login it only
// tells the user interfaces that one is due, because they ask the user.
type onDemand struct {
	mu       sync.Mutex
	path     string
	settings onDemandSettings

	current network // the last one that was seen often enough
	next    network // may replace it
	looks   int     // that have shown next
	quiet   string  // ID of the network in which the user wants no connection for now
	due     int64   // number of the login that is due, 0 for none
	retryAt time.Time
	delay   time.Duration

	started string // profile that has connected by itself, not by a click of the user
	arrived bool   // in another network, but nobody has looked yet if the connection has to go
}

func loadOnDemand(path string) *onDemand {
	o := &onDemand{path: path}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &o.settings)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("%s: %v", onDemandFile, err)
	}
	return o
}

// change stores new settings. The caller holds o.mu.
func (o *onDemand) change(s onDemandSettings) error {
	data, err := json.Marshal(s)
	if err == nil {
		err = conf.WriteFile(o.path, data)
	}
	if err == nil {
		o.settings = s
	}
	return err
}

func (o *onDemand) profile() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.settings.Profile
}

func (o *onDemand) rename(old, name string) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.settings.Profile != old {
		return
	}
	s := o.settings
	s.Profile = name
	if o.started == old {
		o.started = name
	}
	if err := o.change(s); err != nil {
		log.Printf("%s: %v", onDemandFile, err)
	}
	if name == "" {
		o.due = 0
	}
}

// observe takes note of the network. It reports whether the computer is in
// another one now.
func (o *onDemand) observe(n network) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if n.id() != o.next.id() {
		o.next, o.looks = n, 0
	}
	o.looks++
	if n.id() == o.current.id() {
		o.current.Name = n.Name
		return false
	}
	if n.Gateway != "" && n.MAC == "" && o.looks < unknownLooks {
		return false
	}
	o.enter(n)
	o.arrived = true
	return true
}

// enter has the caller hold o.mu.
func (o *onDemand) enter(n network) {
	o.current, o.due, o.delay, o.retryAt = n, 0, 0, time.Time{}
	if n.Gateway != "" && n.id() != o.quiet { // the user may only have been offline for a moment
		o.quiet = ""
	}
}

// wanted returns the profile that has to connect now, or nothing.
func (o *onDemand) wanted(now time.Time) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.settings.connectsIn(o.current) || o.current.id() == o.quiet || o.due != 0 || now.Before(o.retryAt) {
		return ""
	}
	return o.settings.Profile
}

// failed postpones the next attempt, for example until the user has accepted
// the terms of a guest network.
func (o *onDemand) failed(now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.delay = min(max(2*o.delay, onDemandRetry), onDemandMaxRetry)
	o.retryAt = now.Add(o.delay)
}

// askUser makes a login due, unless the computer has left the network.
func (o *onDemand) askUser(in network) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.current.id() != in.id() || o.settings.Profile == "" || o.quiet == in.id() || !o.settings.connectsIn(in) {
		return false
	}
	o.due = max(time.Now().UnixMilli(), o.due+1) // also new for interfaces that knew the last run of the service
	return true
}

// connects takes note of who starts the connection: the user, or the profile by
// itself, even if the user has to confirm the login.
func (o *onDemand) connects(name string, itself bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.started, o.arrived = "", false
	if name == o.settings.Profile && (itself || o.due != 0) {
		o.started = name
	}
}

// leaves reports whether the connection of this profile has to end, because it
// has started by itself and the computer came to a network without need for it.
func (o *onDemand) leaves(active string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.arrived && active != "" && active == o.started && active == o.settings.Profile && o.settings.leavesIn(o.current)
}

func (o *onDemand) connected() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.due, o.delay, o.retryAt = 0, 0, time.Time{}
}

// stayQuiet follows the user, who does not want a connection in this network.
func (o *onDemand) stayQuiet() {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.quiet, o.due = o.current.id(), 0
}

func (o *onDemand) network() network {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.current
}

func (o *onDemand) status() *ipc.OnDemand {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	st := &ipc.OnDemand{Profile: o.settings.Profile, Mode: o.settings.Mode, Networks: o.settings.Trusted, Chosen: o.settings.Chosen, Due: o.due}
	if st.Profile != "" && o.current.Gateway != "" {
		st.Network = &ipc.Network{ID: o.current.id(), Name: o.current.label()}
		st.Known, st.Trusted, st.Selected = o.current.MAC != "", contains(o.settings.Trusted, o.current), contains(o.settings.Chosen, o.current)
		list := o.settings.Trusted
		if st.Mode == ipc.OnDemandSelected {
			list = o.settings.Chosen
		}
		for _, n := range list { // the user may have given it another name
			if n.ID == st.Network.ID {
				st.Network.Name = n.Name
			}
		}
	}
	return st
}

func (m *Manager) onDemandPath() string { return filepath.Join(filepath.Dir(m.dir), onDemandFile) }

// setOnDemand turns it on for one profile, and off for the others. It starts
// with the next network, so that the user can say first what to do in this one.
func (m *Manager) setOnDemand(name, mode string, on bool) error {
	if mode != ipc.OnDemandForeign && mode != ipc.OnDemandSelected {
		return errors.New("unknown command")
	}
	p, err := m.load(name)
	if err != nil {
		return err
	}
	if on && runtime.GOOS == "linux" && p.WireGuard == nil {
		return errors.New("on Linux there is no app that could ask for the second factor, so only WireGuard profiles can connect on demand")
	}
	o := m.onDemand
	if !on && o.profile() != name {
		return nil
	}
	var n network
	if on {
		n = currentNetwork()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	s := o.settings
	if s.Profile = ""; on {
		s.Profile, s.Mode = name, mode
	}
	if err := o.change(s); err != nil {
		return err
	}
	if on {
		o.enter(n)
		o.next = n
		o.quiet, o.arrived = n.id(), false
		if mode == ipc.OnDemandSelected {
			m.steps(name).info("on demand: connects by itself in the chosen networks, from the next time on")
		} else {
			m.steps(name).info("on demand: connects by itself in networks that are not trusted, from the next one on")
		}
	} else {
		o.due = 0
		m.steps(name).info("on demand: off")
	}
	return nil
}

// trust adds the current network to the trusted or the chosen ones, or removes
// any of them.
func (m *Manager) trust(id, name, mode string, add bool) error {
	o := m.onDemand
	o.mu.Lock()
	defer o.mu.Unlock()
	s := o.settings
	list := &s.Trusted
	if mode == ipc.OnDemandSelected {
		list = &s.Chosen
	}
	before := len(*list)
	*list = slices.DeleteFunc(slices.Clone(*list), func(n ipc.Network) bool { return n.ID == id })
	if add {
		if o.current.Gateway == "" || o.current.id() != id {
			return errors.New("the computer is not in this network anymore")
		}
		if o.current.MAC == "" {
			return errors.New("the router of this network cannot be recognized again")
		}
		if name = strings.TrimSpace(name); name == "" {
			name = o.current.label()
		}
		if len(name) > 100 {
			return errors.New("the name is too long")
		}
		if len(*list) >= 100 {
			return errors.New("there are too many networks")
		}
		*list = append(*list, ipc.Network{ID: id, Name: name})
	} else if len(*list) == before {
		return errors.New("this network is not in the list")
	}
	if err := o.change(s); err != nil {
		return err
	}
	if o.current.id() == id {
		o.quiet, o.due, o.arrived = id, 0, false // no surprise right after the click
	}
	return nil
}

// runOnDemand looks at the network while a profile connects on demand.
func (m *Manager) runOnDemand(ctx context.Context) {
	tick := time.NewTicker(onDemandInterval)
	defer tick.Stop()
	addresses, looked := "", time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		o := m.onDemand
		if o.profile() == "" {
			looked = time.Time{}
			continue
		}
		now := time.Now()
		if a := localAddresses(); a != addresses || now.Round(0).Sub(looked.Round(0)) > networkRecheck || o.unsettled() {
			addresses, looked = a, now
			if o.observe(currentNetwork()) {
				m.reportNetwork()
			}
		}
		m.leaveOnDemand()
		m.connectOnDemand(ctx, now)
	}
}

// leaveOnDemand ends a connection that has started by itself, when the computer
// comes to a trusted network, or to one that is not a chosen one.
func (m *Manager) leaveOnDemand() {
	leaves := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.state != ipc.Disconnected && m.onDemand.leaves(m.name)
	}
	if !leaves() || !m.op.TryLock() { // the next look tries it again
		return
	}
	defer m.op.Unlock()
	if !leaves() {
		return
	}
	reason := "disconnecting, because this network is trusted"
	if m.onDemand.status().Mode == ipc.OnDemandSelected {
		reason = "disconnecting, because this network is not a chosen one"
	}
	m.disconnect(true, reason)
}

func (o *onDemand) unsettled() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.current.MAC == "" || o.next.id() != o.current.id()
}

func (m *Manager) reportNetwork() {
	o := m.onDemand
	st := o.status()
	switch {
	case st.Profile == "" || st.Network == nil:
	case st.Mode == ipc.OnDemandSelected && st.Selected:
		m.steps(st.Profile).info("on demand: the network %s is a chosen one", st.Network.Name)
	case st.Mode == ipc.OnDemandSelected:
		m.steps(st.Profile).info("on demand: the network %s is not a chosen one", st.Network.Name)
	case st.Trusted:
		m.steps(st.Profile).info("on demand: the network %s is trusted", st.Network.Name)
	case o.network().id() != o.quieted():
		m.steps(st.Profile).info("on demand: the network %s is not trusted", st.Network.Name)
	}
}

func (o *onDemand) quieted() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.quiet
}

func (m *Manager) connectOnDemand(ctx context.Context, now time.Time) {
	o := m.onDemand
	m.mu.Lock()
	state, active := m.state, m.name
	expired := state == ipc.LoginRequired && m.notice != nil && (m.notice.Code == ipc.ErrExpired || m.notice.Code == proto.ErrNoSession)
	m.mu.Unlock()
	if state == ipc.Connected {
		o.connected()
		return
	}
	name := o.wanted(now)
	if name == "" || state != ipc.Disconnected && !(expired && active == name) {
		return
	}
	p, err := m.load(name)
	if err != nil {
		return
	}
	in := o.network()
	if p.WireGuard != nil {
		if err := m.connectIfIdle(ctx, p, name); err != nil {
			m.steps(name).fail(err)
			o.failed(time.Now())
		}
		return
	}
	// Without the server, for example before the login of a guest network, the
	// question would be useless. The tunnel of an expired session blocks DNS.
	if !expired && !reachable(ctx, p) {
		o.failed(time.Now())
		return
	}
	if o.askUser(in) {
		m.steps(name).info("on demand: asking for the login")
	}
}

// connectIfIdle does not replace a connection that the user has started
// meanwhile.
func (m *Manager) connectIfIdle(ctx context.Context, p *conf.Profile, name string) error {
	if !m.op.TryLock() {
		return nil
	}
	defer m.op.Unlock()
	m.mu.Lock()
	idle := m.state == ipc.Disconnected
	m.mu.Unlock()
	if !idle || ctx.Err() != nil || m.onDemand.wanted(time.Now()) != name {
		return nil
	}
	m.steps(name).info("on demand: connecting")
	m.onDemand.connects(name, true)
	return m.establish(p, name, Credential{})
}

// reachable reports whether the login port of the server answers.
func reachable(ctx context.Context, p *conf.Profile) bool {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout+fallbackTimeout)
	defer cancel()
	w := &path{LoginKey: p.PrivateKey, LoginPSK: p.PresharedKey, ServerKey: p.ServerKey, FallbackURL: p.Fallback}
	servers, err := resolve(ctx, p.Endpoint)
	if err != nil {
		return false
	}
	for _, w.LoginEndpoint = range servers {
		if w.probe(ctx) {
			return true
		}
	}
	if w.FallbackURL == "" {
		return false
	}
	r, err := w.dialFallback(ctx, func(ctx context.Context) (*relay.Client, error) {
		return relay.Dial(ctx, w.FallbackURL, w.FallbackAddress, w.ServerKey, relay.Login, outsideTunnel(w.FallbackAddress.Addr()))
	})
	if err != nil {
		return false
	}
	r.Close()
	return true
}

// localAddresses changes in most cases when the network does.
func localAddresses() string {
	interfaces, _ := net.Interfaces()
	var all []string
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := i.Addrs()
		for _, a := range addresses {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil {
				all = append(all, i.Name+" "+a.String())
			}
		}
	}
	return strings.Join(all, "\n")
}

// cleanMAC brings a hardware address into one form. The result is empty if there
// is none.
func cleanMAC(text string) string {
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == '-' })
	for i, p := range parts { // macOS omits zeros
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	mac, err := net.ParseMAC(strings.Join(parts, ":"))
	if err != nil || len(mac) != 6 || slices.Equal(mac, make([]byte, 6)) {
		return ""
	}
	return mac.String()
}

// wakeRouter makes the system look for the hardware address of the router, which
// it forgets after a while without packets.
func wakeRouter(gateway string) {
	if c, err := net.Dial("udp4", net.JoinHostPort(gateway, "9")); err == nil { // discard
		c.Write([]byte{0})
		c.Close()
		time.Sleep(300 * time.Millisecond)
	}
}
