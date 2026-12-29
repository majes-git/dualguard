package main

import (
	"fmt"
	"strings"

	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/ipc"
)

func (a *app) refreshOnDemand() {
	name := a.selected()
	var o *ipc.OnDemand
	if a.status != nil {
		o = a.status.OnDemand
	}
	on := o != nil && name != "" && o.Profile == name
	a.onDemand.SetChecked(on)
	a.onDemand.SetEnabled(!a.busy && name != "" && o != nil)
	visible := on && o.Network != nil && o.Known
	if visible {
		text := fmt.Sprintf(tr("Trust the current network (%s)", "Dem aktuellen Netz vertrauen (%s)"), strings.ReplaceAll(o.Network.Name, "&", "&&"))
		if a.trust.Text() != text {
			a.trust.SetText(text)
		}
		a.trust.SetChecked(o.Trusted)
		a.trust.SetEnabled(!a.busy)
	}
	if a.trust.Visible() != visible {
		a.trust.SetVisible(visible)
	}
}

func (a *app) toggleOnDemand() {
	if name := a.selected(); name != "" && !a.busy {
		a.do(&ipc.Request{Command: ipc.CmdOnDemand, Name: name, Allow: a.onDemand.Checked()}, a.report)
	}
}

func (a *app) toggleTrust() {
	if a.busy || a.status == nil || a.status.OnDemand == nil || a.status.OnDemand.Network == nil {
		return
	}
	a.do(&ipc.Request{Command: ipc.CmdTrust, Network: a.status.OnDemand.Network.ID, Allow: a.trust.Checked()}, a.report)
}

// logInOnDemand asks for a login that is due, once and not in front of another
// question.
func (a *app) logInOnDemand() {
	if a.status == nil || a.status.OnDemand == nil {
		return
	}
	o, window := a.status.OnDemand, a.window.Handle()
	if o.Due <= a.asked || o.Profile == "" || a.busy || !win.IsWindowEnabled(window) || a.needsNoLogin(o.Profile) {
		return
	}
	a.asked = o.Due
	a.show()
	// Windows does not let a program in the background take the keyboard, but the
	// window can come to the front.
	const flags = win.SWP_NOMOVE | win.SWP_NOSIZE | win.SWP_SHOWWINDOW
	win.SetWindowPos(window, win.HWND_TOPMOST, 0, 0, 0, 0, flags)
	win.SetWindowPos(window, win.HWND_NOTOPMOST, 0, 0, 0, 0, flags)
	a.tray.ShowInfo(title, fmt.Sprintf(tr("You are in another network. Confirm the connection to %s.", "Du bist in einem fremden Netz. Bestätige die Verbindung mit %s."), o.Profile))
	a.logIn(o.Profile)
}
