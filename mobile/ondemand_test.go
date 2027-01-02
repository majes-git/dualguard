package mobile

import (
	"testing"
	"time"
)

func TestOnDemand(t *testing.T) {
	now := time.Now()
	o := NewOnDemand()
	rules := func(text string) {
		t.Helper()
		if err := o.SetRules(text); err != nil {
			t.Fatal(err)
		}
	}
	want := func(order string) {
		t.Helper()
		got := ""
		if n := o.next(now); n != nil {
			got = map[bool]string{true: "+", false: "-"}[n.Connect] + n.Name
		}
		if got != order {
			t.Fatalf("order %q instead of %q", got, order)
		}
	}
	home := func() { o.Network(WLAN, "home", "1") }

	home()
	want("")
	if o.Active() {
		t.Fatal("active without a rule")
	}
	rules(`{"mail":{"mobile":true,"wlan":"except","names":["home"]}}`)
	want("")
	o.Network(MobileData, "", "2")
	want("+mail")
	o.Started("mail", true)
	want("")
	o.Network(Offline, "", "")
	want("")
	home()
	want("-mail")
	o.Stopped("mail", true)
	want("")
	o.Network(WLAN, "", "3") // a WLAN without a name counts as a foreign one
	want("+mail")
	o.Started("mail", true)
	o.Network(WLAN, "cafe", "4")
	want("")

	// The user has the last word, until the next network.
	o.Stopped("mail", false)
	want("")
	o.Network(Offline, "", "")
	o.Network(WLAN, "cafe", "5")
	want("")
	o.Network(MobileData, "", "6")
	want("+mail")
	o.Started("mail", false)
	home()
	want("") // started by the user

	// Only in some networks, and a name that becomes unknown.
	o.Stopped("mail", false)
	rules(`{"mail":{"mobile":false,"wlan":"only","names":["home"]}}`)
	want("+mail")
	o.Started("mail", true)
	o.Network(WLAN, "", "7")
	want("")
	o.Network(MobileData, "", "8")
	want("-mail")
	o.Stopped("mail", true)
	o.Network(WLAN, "", "9")
	want("")

	// Failures wait longer and longer, a new network ends that.
	home()
	want("+mail")
	for _, wait := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute} {
		o.failed("mail", now)
		want("")
		if ms := o.pause(now); ms != wait.Milliseconds()+1 {
			t.Fatalf("wait %d ms instead of %s", ms, wait)
		}
		now = now.Add(wait)
		want("+mail")
	}
	o.failed("mail", now)
	o.Network(MobileData, "", "10")
	home()
	want("+mail")

	// Another name keeps the wish of the user, and without the rule, nothing happens.
	o.Started("mail", true)
	o.Stopped("mail", false)
	rules(`{"post":{"mobile":false,"wlan":"only","names":["home"]}}`)
	o.Rename("mail", "post")
	rules(`{"post":{"mobile":true,"wlan":"never","names":[]}}`)
	want("")
	o.Network(MobileData, "", "11")
	want("+post")
	rules(`{}`)
	want("")

	// After a restart, what was connected comes back in any network and stays.
	home()
	o.Restore("office")
	want("+office")
	if !o.Active() {
		t.Fatal("not active")
	}
	o.Started("office", true)
	o.Network(MobileData, "", "12")
	want("")
	if o.Active() || o.SetRules(`{"x":{"wlan":"maybe"}}`) == nil {
		t.Fatal("active, or a wrong rule was accepted")
	}
}
