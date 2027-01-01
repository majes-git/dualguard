package mobile

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	onDemandRetry    = 15 * time.Second
	onDemandMaxRetry = 5 * time.Minute
)

// Kinds of networks below the VPN for OnDemand.Network.
const (
	Offline    = ""
	WLAN       = "wlan"
	MobileData = "mobile"
	OtherKind  = "other" // mostly a cable
)

// Values of rule.WLAN.
const (
	WLANNever  = "never"
	WLANAlways = "always"
	WLANExcept = "except" // in all but those in Names
	WLANOnly   = "only"   // in those in Names
)

// rule says in which networks a profile connects by itself.
type rule struct {
	Mobile bool     `json:"mobile"`
	WLAN   string   `json:"wlan"`
	Names  []string `json:"names"`
}

// connectsIn reports whether the profile belongs into this network. A WLAN whose name
// the system keeps secret is none of those in the list. A cable counts like one.
func (r *rule) connectsIn(kind, name string) bool {
	if kind == MobileData {
		return r.Mobile
	}
	switch r.WLAN {
	case WLANAlways:
		return true
	case WLANExcept:
		return name == "" || !slices.Contains(r.Names, name)
	case WLANOnly:
		return name != "" && slices.Contains(r.Names, name)
	}
	return false
}

// OnDemand decides when a profile without a second factor connects or disconnects by
// itself. The app tells it what happens and follows its orders.
type OnDemand struct {
	mu       sync.Mutex
	profiles map[string]*demand
	kind     string
	name     string // of the WLAN, empty if the system does not tell it
	id       string // of the last network, also while offline
}

type demand struct {
	rule    *rule // nil if the profile never connects by itself
	restore bool  // connect once in any network, because it was connected before a restart
	running bool
	itself  bool // started without the user, so it may also end without the user
	quiet   bool // the user wants no connection in this network
	retryAt time.Time
	delay   time.Duration
}

// Order is what the app has to do next.
type Order struct {
	Name    string
	Connect bool // or else disconnect
}

func NewOnDemand() *OnDemand { return &OnDemand{profiles: map[string]*demand{}} }

// get needs the lock.
func (o *OnDemand) get(name string) *demand {
	d := o.profiles[name]
	if d == nil {
		d = &demand{}
		o.profiles[name] = d
	}
	return d
}

// SetRules takes a JSON object with the rule of each profile that connects by itself. A
// rule that is new or different applies at once.
func (o *OnDemand) SetRules(text string) error {
	rules := map[string]*rule{}
	if err := json.Unmarshal([]byte(text), &rules); err != nil {
		return err
	}
	for name, r := range rules {
		if r == nil || !slices.Contains([]string{WLANNever, WLANAlways, WLANExcept, WLANOnly}, r.WLAN) {
			return fmt.Errorf("unknown rule for %s", name)
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for name, d := range o.profiles {
		if rules[name] == nil {
			d.rule = nil
		}
	}
	for name, r := range rules {
		d := o.get(name)
		if d.rule == nil || d.rule.Mobile != r.Mobile || d.rule.WLAN != r.WLAN || !slices.Equal(d.rule.Names, r.Names) {
			d.rule, d.quiet, d.delay, d.retryAt = r, false, 0, time.Time{}
		}
	}
	return nil
}

// Rename keeps what is known about a profile.
func (o *OnDemand) Rename(old, name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d := o.profiles[old]; d != nil {
		delete(o.profiles, old)
		o.profiles[name] = d
	}
}

// Restore makes a profile connect once in the next network, whatever its rule says.
func (o *OnDemand) Restore(name string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d := o.get(name); !d.running {
		d.restore = true
	}
}

// Active reports whether the app has to watch the network.
func (o *OnDemand) Active() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, d := range o.profiles {
		if d.rule != nil || d.restore {
			return true
		}
	}
	return false
}

// Network tells which network the system uses below the VPN. name is that of a WLAN, if
// it is known. id tells networks without a name apart. The result is true if it is
// another one than before.
func (o *OnDemand) Network(kind, name, id string) bool {
	if name != "" {
		id = name
	}
	id = kind + " " + id
	o.mu.Lock()
	defer o.mu.Unlock()
	changed := o.kind != kind || o.name != name
	o.kind, o.name = kind, name
	if kind == Offline || id == o.id { // also the same network after a moment without it
		return changed
	}
	o.id = id
	for _, d := range o.profiles {
		d.quiet, d.delay, d.retryAt = false, 0, time.Time{}
	}
	return true
}

// Started takes note of a new connection. itself means that it follows an order.
func (o *OnDemand) Started(name string, itself bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := o.get(name)
	// What a restart has interrupted had been started by the user.
	d.itself = itself && !d.restore
	d.running, d.restore, d.delay, d.retryAt = true, false, 0, time.Time{}
}

// Stopped takes note of the end of a connection. If the user wants that, the profile does
// not connect by itself again before the next network.
func (o *OnDemand) Stopped(name string, itself bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := o.get(name)
	d.running, d.itself, d.restore, d.quiet = false, false, false, !itself
}

// Failed postpones the next attempt, for example until the user has accepted the terms
// of a guest network.
func (o *OnDemand) Failed(name string) { o.failed(name, time.Now()) }

func (o *OnDemand) failed(name string, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	d := o.get(name)
	d.delay = min(max(2*d.delay, onDemandRetry), onDemandMaxRetry)
	d.retryAt = now.Add(d.delay)
}

func (o *OnDemand) wants(d *demand) bool {
	return o.kind != Offline && !d.running && !d.quiet && (d.restore || d.rule != nil && d.rule.connectsIn(o.kind, o.name))
}

// leaves reports whether a connection has to end. If a name matters that the system does
// not tell, it stays, because it may protect the user.
func (o *OnDemand) leaves(d *demand) bool {
	if o.kind == Offline || !d.running || !d.itself || d.rule == nil || d.rule.connectsIn(o.kind, o.name) {
		return false
	}
	return o.kind != WLAN || o.name != "" || d.rule.WLAN == WLANNever
}

// Next returns nil if there is nothing to do now.
func (o *OnDemand) Next() *Order { return o.next(time.Now()) }

func (o *OnDemand) next(now time.Time) *Order {
	o.mu.Lock()
	defer o.mu.Unlock()
	names := slices.Sorted(maps.Keys(o.profiles))
	for _, name := range names { // first, because it may want the same networks as another one
		if o.leaves(o.profiles[name]) {
			return &Order{Name: name}
		}
	}
	for _, name := range names {
		if d := o.profiles[name]; o.wants(d) && !now.Before(d.retryAt) {
			return &Order{Name: name, Connect: true}
		}
	}
	return nil
}

// Pause returns the milliseconds until the next attempt after a failure, or -1.
func (o *OnDemand) Pause() int64 { return o.pause(time.Now()) }

func (o *OnDemand) pause(now time.Time) int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	first := int64(-1)
	for _, d := range o.profiles {
		if o.wants(d) {
			if ms := max(0, d.retryAt.Sub(now).Milliseconds()+1); first < 0 || ms < first {
				first = ms
			}
		}
	}
	return first
}
