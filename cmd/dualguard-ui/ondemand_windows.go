package main

import (
	"fmt"
	"strings"

	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/ipc"
)

// Positions in the list of a.onDemand.
const (
	onDemandOff = iota
	onDemandForeign
	onDemandSelected
)

func (a *app) onDemandChoice() int {
	switch o := a.status.OnDemand; {
	case o == nil || a.selected() == "" || o.Profile != a.selected():
		return onDemandOff
	case o.Mode == ipc.OnDemandSelected:
		return onDemandSelected
	}
	return onDemandForeign
}

func (a *app) refreshOnDemand() {
	choice := onDemandOff
	usable := a.status != nil && a.status.OnDemand != nil && a.selected() != ""
	if usable {
		choice = a.onDemandChoice()
	}
	a.onDemand.SetEnabled(!a.busy && usable)
	if a.onDemand.CurrentIndex() != choice && !a.busy && a.onDemand.SendMessage(win.CB_GETDROPPEDSTATE, 0, 0) == 0 {
		a.onDemand.SetCurrentIndex(choice)
	}
	visible := choice != onDemandOff && a.status.OnDemand.Network != nil && a.status.OnDemand.Known
	if visible {
		o := a.status.OnDemand
		text, checked := tr("Trust the current network (%s)", "Dem aktuellen Netz vertrauen (%s)"), o.Trusted
		if choice == onDemandSelected {
			text, checked = tr("Connect in the current network (%s)", "Im aktuellen Netz verbinden (%s)"), o.Selected
		}
		if text = fmt.Sprintf(text, strings.ReplaceAll(o.Network.Name, "&", "&&")); a.trust.Text() != text {
			a.trust.SetText(text)
		}
		a.trust.SetChecked(checked)
		a.trust.SetEnabled(!a.busy)
	}
	if a.trust.Visible() != visible {
		a.trust.SetVisible(visible)
	}
}

// changeOnDemand is also called when refreshOnDemand shows the setting.
func (a *app) changeOnDemand() {
	name, choice := a.selected(), a.onDemand.CurrentIndex()
	if name == "" || a.busy || choice < 0 || a.status.OnDemand == nil || choice == a.onDemandChoice() {
		return
	}
	req := &ipc.Request{Command: ipc.CmdOnDemand, Name: name, Allow: choice != onDemandOff}
	if choice == onDemandSelected {
		req.Mode = ipc.OnDemandSelected
	}
	a.do(req, a.report)
}

func (a *app) toggleTrust() {
	if a.busy || a.status == nil || a.status.OnDemand == nil || a.status.OnDemand.Network == nil {
		return
	}
	a.do(&ipc.Request{Command: ipc.CmdTrust, Network: a.status.OnDemand.Network.ID, Mode: a.status.OnDemand.Mode, Allow: a.trust.Checked()}, a.report)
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
