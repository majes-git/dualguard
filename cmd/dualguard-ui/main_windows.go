// Command dualguard-ui is the user interface for Windows: an icon in the taskbar
// and a window to manage the profiles.
package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/sys/windows"
)

const title = "DualGuard"

type app struct {
	window      *walk.MainWindow
	tray        *walk.NotifyIcon
	list        *walk.TableView
	state       *walk.Label
	lamp        *walk.ImageView
	fields      []detail
	log         *walk.TextEdit
	showLog     *walk.PushButton
	copyLog     *walk.PushButton
	clearLog    *walk.PushButton
	logLines    []string
	notice      *walk.Label
	connect     *walk.PushButton
	edit        *walk.PushButton
	twoFactor   *walk.SplitButton
	passkey     *walk.Action
	hello       *walk.Action
	securityKey *walk.Action
	reset       *walk.PushButton
	remove      *walk.PushButton
	export      *walk.PushButton
	local       *walk.CheckBox
	onDemand    *walk.ComboBox
	trust       *walk.CheckBox
	icons       map[string]*walk.Icon
	leds        map[string]*walk.Icon
	profiles    *profileList
	about       *walk.Dialog // nil unless it is open

	status      *ipc.Status // nil if the service does not respond
	busy        bool
	canAddHello bool   // see canAddHello
	menu        string // what the tray menu shows
	lastSeen    string // last state that the tray reported
	asked       int64  // the last login that was due, see ipc.OnDemand
}

func main() {
	// A second start only shows the window of the first one.
	name, _ := windows.UTF16PtrFromString(`Local\dualguard-ui`)
	event, err := windows.CreateEvent(nil, 0, 0, name)
	if err == windows.ERROR_ALREADY_EXISTS {
		windows.SetEvent(event)
		return
	}
	a := &app{icons: map[string]*walk.Icon{}, leds: map[string]*walk.Icon{}, profiles: &profileList{}}
	if err := a.create(); err != nil {
		walk.MsgBox(nil, title, err.Error(), walk.MsgBoxIconError)
		os.Exit(1)
	}
	defer a.tray.Dispose()
	go func() {
		for {
			if s, err := windows.WaitForSingleObject(event, windows.INFINITE); err != nil || s != windows.WAIT_OBJECT_0 {
				return
			}
			a.window.Synchronize(a.show)
		}
	}()
	go func() {
		var seen int64
		for {
			st, _ := ipc.Call(&ipc.Request{Command: ipc.CmdStatus})
			add := canAddHello(st)
			var entries []ipc.LogEntry
			if st != nil && st.LastLog > seen {
				if resp, err := ipc.Exchange(&ipc.Request{Command: ipc.CmdLog, After: seen}); err == nil && len(resp.Log) > 0 {
					entries = resp.Log
					seen = entries[len(entries)-1].ID
				}
			}
			a.window.Synchronize(func() {
				a.canAddHello = add
				a.addLog(entries)
				a.update(st)
			})
			time.Sleep(time.Second)
		}
	}()
	if !slices.Contains(os.Args[1:], "/background") {
		a.show()
	}
	a.window.Run()
}

func (a *app) create() error {
	for state, id := range map[string]int{"app": 1, ipc.Disconnected: 2, ipc.Connected: 3, ipc.LoginRequired: 4} {
		icon, err := walk.NewIconFromResourceId(id)
		if err != nil {
			return err
		}
		a.icons[state] = icon
	}
	a.icons[ipc.Connecting] = a.icons[ipc.LoginRequired]
	a.icons[ipc.Browser] = a.icons[ipc.LoginRequired]
	a.icons[ipc.Interrupted] = a.icons[ipc.LoginRequired]
	a.icons[""] = a.icons[ipc.Disconnected]

	if err := a.createLEDs(); err != nil {
		return err
	}
	err := MainWindow{
		AssignTo: &a.window, Title: title, Icon: a.icons["app"], Visible: false,
		MinSize: Size{Width: 780, Height: 480}, Size: Size{Width: 800, Height: 540},
		Font:   Font{Family: "Segoe UI", PointSize: 9},
		Layout: VBox{},
		Children: []Widget{
			Composite{Layout: HBox{MarginsZero: true, Spacing: 20}, StretchFactor: 3, Children: []Widget{a.profileWidgets(), a.detailPane()}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &a.showLog, MinSize: Size{Width: 150}, OnClicked: a.toggleLog},
				HSpacer{},
				PushButton{
					AssignTo: &a.clearLog, Visible: false, Text: tr("Clear", "Leeren"), OnClicked: a.emptyLog,
					ToolTipText: tr("Empties this window. The log file stays.", "Leert nur diese Anzeige. Die Logdatei bleibt."),
				},
				PushButton{AssignTo: &a.copyLog, Visible: false, Text: tr("Copy", "Kopieren"), OnClicked: func() { walk.Clipboard().SetText(strings.Join(a.logLines, "")) }},
			}},
			TextEdit{
				AssignTo: &a.log, Visible: false, ReadOnly: true, VScroll: true, MaxLength: 1 << 22, StretchFactor: 1,
				MinSize: Size{Height: 110}, Font: Font{Family: "Consolas", PointSize: 9},
			},
		},
	}.Create()
	if err != nil {
		return err
	}
	a.window.StatusBar().SetVisible(false)
	a.flatten()
	a.setLogVisible(logWanted())
	a.center()
	// Closing hides the window, the icon in the taskbar stays.
	a.window.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		*canceled = true
		a.window.Hide()
	})

	if a.tray, err = walk.NewNotifyIcon(a.window); err != nil {
		return err
	}
	a.tray.MouseDown().Attach(func(_, _ int, button walk.MouseButton) {
		if button == walk.LeftButton {
			a.show()
		}
	})
	a.tray.MessageClicked().Attach(a.show)
	a.menu = "-"
	a.update(nil)
	return a.tray.SetVisible(true)
}

func (a *app) profileWidgets() Widget {
	return Composite{
		MaxSize: Size{Width: 210}, Layout: VBox{MarginsZero: true},
		Children: []Widget{
			TableView{
				AssignTo: &a.list, Model: a.profiles, StyleCell: a.styleProfile,
				HeaderHidden: true, LastColumnStretched: true, Columns: []TableViewColumn{{Title: tr("Profile", "Profil"), Width: 180}},
				OnCurrentIndexChanged: a.refresh, OnItemActivated: a.toggle,
			},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{Text: tr("Import…", "Importieren…"), OnClicked: a.importProfile},
				PushButton{AssignTo: &a.export, Text: tr("Export…", "Exportieren…"), OnClicked: a.exportProfiles},
			}},
			PushButton{AssignTo: &a.remove, Text: tr("Remove", "Entfernen"), OnClicked: a.removeProfile},
		},
	}
}

func (a *app) detailPane() Widget {
	return Composite{
		Layout: VBox{MarginsZero: true},
		Children: []Widget{
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				ImageView{AssignTo: &a.lamp, Mode: ImageViewModeIdeal, Image: a.leds["grey"]},
				Label{AssignTo: &a.state, Font: Font{Family: "Segoe UI", PointSize: 14}},
				HSpacer{},
			}},
			Label{AssignTo: &a.notice, TextColor: walk.RGB(170, 70, 0), EllipsisMode: EllipsisEnd},
			Composite{Layout: Grid{Columns: 2, MarginsZero: true, Spacing: 2}, Children: a.detailWidgets()},
			VSpacer{},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				CheckBox{
					AssignTo: &a.local, Text: tr("Allow the local network", "Lokales Netz erlauben"), OnClicked: a.allowLocalNetwork,
					ToolTipText: tr("Devices with private addresses stay reachable, even if all traffic goes through the tunnel.",
						"Geräte mit privaten Adressen bleiben erreichbar, auch wenn der gesamte Verkehr durch den Tunnel geht."),
				},
				HSpacer{},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				Label{Text: tr("Connect by itself:", "Selbst verbinden (On-Demand):")},
				ComboBox{
					AssignTo: &a.onDemand, MinSize: Size{Width: 200}, OnCurrentIndexChanged: a.changeOnDemand,
					Model: []string{tr("Off", "Aus"), tr("In other networks", "In fremden Netzen"), tr("Only in selected networks", "Nur in ausgewählten Netzen")},
					ToolTipText: tr("Starts with the next network. If the profile needs a second factor, DualGuard asks for it, and until then the traffic does not go through the VPN.",
						"Gilt ab dem nächsten Netz. Braucht das Profil einen zweiten Faktor, fragt DualGuard danach, und bis dahin geht der Verkehr am VPN vorbei."),
				},
				HSpacer{},
			}},
			CheckBox{
				AssignTo: &a.trust, Alignment: AlignHNearVCenter, Visible: false, OnClicked: a.toggleTrust,
			},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &a.edit, Text: tr("Edit…", "Bearbeiten…"), OnClicked: a.editProfile, MinSize: Size{Width: 100, Height: 30}},
				SplitButton{
					AssignTo: &a.twoFactor, Text: tr("Set up two-factor login", "2FA einrichten"), Visible: false,
					MinSize: Size{Width: 150, Height: 30}, OnClicked: func() { openMenu(a.twoFactor) },
					MenuItems: []MenuItem{
						Action{AssignTo: &a.passkey, Text: "Passkey…", OnTriggered: func() { a.addPasskey("") }},
						Action{AssignTo: &a.hello, Text: "Windows Hello…", OnTriggered: a.addHello},
						Action{AssignTo: &a.securityKey, Text: tr("Security key…", "Sicherheitsschlüssel…"), OnTriggered: a.addSecurityKey},
					},
				},
				PushButton{
					AssignTo: &a.reset, Text: tr("Reset 2FA…", "2FA zurücksetzen…"), Visible: false,
					MinSize: Size{Width: 125, Height: 30}, OnClicked: a.resetTwoFactor,
				},
				HSpacer{},
				PushButton{AssignTo: &a.connect, OnClicked: a.toggle, MinSize: Size{Width: 130, Height: 30}},
			}},
		},
	}
}

func (a *app) show() {
	a.window.Show()
	win.ShowWindow(a.window.Handle(), win.SW_RESTORE)
	win.SetForegroundWindow(a.window.Handle())
}

func (a *app) stateName() string {
	if a.status == nil {
		return ""
	}
	return a.status.State
}

func (a *app) activityText(profile string) string {
	switch {
	case a.status == nil:
		return stateText("")
	case !a.up() || a.status.Active != profile:
		return tr("Inactive", "Inaktiv")
	case a.status.State == ipc.Connected:
		return tr("Active", "Aktiv")
	}
	return stateText(a.status.State)
}

// up reports whether there is a tunnel, usable or not.
func (a *app) up() bool { return a.status != nil && a.status.Active != "" }

func (a *app) selected() string {
	if i := a.list.CurrentIndex(); a.status != nil && i >= 0 && i < len(a.status.Profiles) {
		return a.status.Profiles[i]
	}
	return ""
}

func (a *app) update(st *ipc.Status) {
	var old []string
	selected := a.selected()
	if a.status != nil {
		old = a.status.Profiles
	}
	a.status = st
	var profiles []string
	if st != nil {
		profiles = st.Profiles
	}
	if !slices.Equal(old, profiles) {
		a.profiles.names = profiles
		a.profiles.PublishRowsReset()
		i := slices.Index(profiles, selected)
		if i < 0 && len(profiles) > 0 {
			i = 0
		}
		a.list.SetCurrentIndex(i)
	}
	a.refresh()

	state := a.stateName()
	if state != a.lastSeen && len(profiles) > 0 {
		a.profiles.PublishRowsChanged(0, len(profiles)-1) // for their lamps
	}
	a.tray.SetIcon(a.icons[state])
	tip := title + ": " + stateText(state)
	if a.up() {
		tip += " (" + st.Active + ")"
	}
	a.tray.SetToolTip(tip)
	if state == ipc.LoginRequired && a.lastSeen == ipc.Connected && st.Notice != nil {
		a.tray.ShowWarning(title, errorText(st.Notice)+" "+tr("Click here to log in again.", "Klicke hier, um dich neu anzumelden."))
	}
	if state == ipc.Disconnected && (a.lastSeen == ipc.Browser || a.lastSeen == ipc.Connecting) && st.Notice != nil {
		// Only a login in the browser fails without an answer to a request.
		a.tray.ShowWarning(title, errorText(st.Notice))
	}
	a.lastSeen = state
	a.updateMenu(tip)
	a.logInOnDemand()
}

func (a *app) refresh() {
	if a.connect == nil {
		return
	}
	a.state.SetText(a.activityText(a.selected()))
	if lamp := walk.Image(a.led(a.selected())); a.lamp.Image() != lamp {
		a.lamp.SetImage(lamp)
	}
	notice := ""
	if st := a.status; st == nil {
		notice = tr("Reinstall DualGuard or start the service “dualguard”.", "Installiere DualGuard neu oder starte den Dienst „dualguard“.")
	} else if st.Notice != nil {
		notice = errorText(st.Notice)
	} else if len(st.Profiles) == 0 {
		notice = tr("Import a profile (.dualguard, .conf or .zip).", "Importiere ein Profil (.dualguard, .conf oder .zip).")
	}
	a.notice.SetText(notice)
	a.showDetails(a.details(a.selected()))

	text := tr("Connect…", "Verbinden…")
	if a.needsNoLogin(a.selected()) {
		text = tr("Connect", "Verbinden") // no question follows
	}
	if a.up() && a.selected() == a.status.Active {
		text = tr("Disconnect", "Trennen")
		if a.status.State == ipc.LoginRequired {
			text = tr("Log in again…", "Neu anmelden…")
		} else if a.status.State == ipc.Browser {
			text = tr("Cancel", "Abbrechen")
		}
	}
	a.connect.SetText(text)
	a.connect.SetEnabled(!a.busy && a.selected() != "" && a.stateName() != ipc.Connecting)
	a.local.SetChecked(a.status != nil && slices.Contains(a.status.LocalNetwork, a.selected()))
	a.local.SetEnabled(!a.busy && a.selected() != "")
	a.refreshOnDemand()
	a.edit.SetEnabled(!a.busy && a.selected() != "")
	active := a.status != nil && a.up() && a.selected() == a.status.Active
	passkey, hello, securityKey := active && a.status.Register, active && a.canAddHello && len(a.status.Biometrics) > 0, active && a.canAddSecurityKey()
	a.passkey.SetVisible(passkey)
	a.hello.SetVisible(hello)
	a.securityKey.SetVisible(securityKey)
	a.twoFactor.SetVisible(passkey || hello || securityKey)
	a.twoFactor.SetEnabled(!a.busy)
	a.reset.SetVisible(active && len(a.status.Keys) > 0)
	a.reset.SetEnabled(!a.busy)
	a.export.SetEnabled(!a.busy && a.status != nil && len(a.status.Profiles) > 0)
	a.remove.SetEnabled(!a.busy && a.selected() != "")
}

func (a *app) updateMenu(tip string) {
	var profiles []string
	active := ""
	if a.status != nil {
		profiles, active = a.status.Profiles, a.status.Active
	}
	key := strings.Join(append([]string{tip, a.stateName()}, profiles...), "\n")
	if key == a.menu {
		return
	}
	a.menu = key
	actions := a.tray.ContextMenu().Actions()
	actions.Clear()
	add := func(text string, enabled bool, f func()) *walk.Action {
		action := walk.NewAction()
		action.SetText(strings.ReplaceAll(text, "&", "&&"))
		action.SetEnabled(enabled)
		if f != nil {
			action.Triggered().Attach(f)
		}
		actions.Add(action)
		return action
	}
	add(tip, false, nil)
	actions.Add(walk.NewSeparatorAction())
	for _, name := range profiles {
		action := add(name, a.stateName() != ipc.Connecting, func() { a.toggleProfile(name) })
		action.SetCheckable(true)
		action.SetChecked(name == active)
	}
	if a.stateName() == ipc.LoginRequired {
		add(tr("Disconnect", "Trennen"), true, a.disconnect)
	}
	if len(profiles) > 0 {
		actions.Add(walk.NewSeparatorAction())
	}
	add(tr("Manage profiles…", "Profile verwalten…"), true, a.show).SetDefault(true)
	add(tr("Import profile…", "Profil importieren…"), a.status != nil, a.importProfile)
	actions.Add(walk.NewSeparatorAction())
	add(tr("About DualGuard…", "Über DualGuard…"), true, a.showAbout)
	add(tr("Quit", "Beenden"), true, func() { walk.App().Exit(0) })
}

// do sends a request without blocking the window.
func (a *app) do(req *ipc.Request, done func(error)) {
	a.busy = true
	a.refresh()
	go func() {
		st, err := ipc.Call(req)
		a.window.Synchronize(func() {
			a.busy = false
			if st == nil {
				st = a.status
			}
			a.update(st)
			done(err)
		})
	}()
}

func (a *app) report(err error) {
	if err == nil {
		return
	}
	text := err.Error()
	if a.status == nil {
		text = tr("The service is not running", "Der Dienst läuft nicht") + ": " + text
	}
	var reported *ipc.Error
	if errors.As(err, &reported) {
		text = errorText(reported)
	}
	walk.MsgBox(a.window, title, text, walk.MsgBoxIconWarning)
}

func (a *app) inform(text string) { walk.MsgBox(a.window, title, text, walk.MsgBoxIconInformation) }

func (a *app) toggle() {
	if name := a.selected(); name != "" && a.connect.Enabled() {
		a.toggleProfile(name)
	}
}

func (a *app) toggleProfile(name string) {
	if a.busy || a.status == nil {
		return
	}
	if a.status.Active == name && a.status.State != ipc.LoginRequired {
		a.disconnect()
		return
	}
	if a.needsNoLogin(name) {
		a.do(&ipc.Request{Command: ipc.CmdConnect, Name: name}, a.report)
		return
	}
	a.logIn(name)
}

// needsNoLogin reports whether the profile is for a common WireGuard server.
func (a *app) needsNoLogin(name string) bool {
	return a.status != nil && slices.Contains(a.status.WireGuard, name)
}

func (a *app) disconnect() { a.do(&ipc.Request{Command: ipc.CmdDisconnect}, a.report) }

// askAndLogIn asks for the code until it is right or the user gives up.
func (a *app) askAndLogIn(name, problem string) {
	code, other, ok := a.askCode(tr("Code from the authenticator app for ", "Code aus der Authenticator-App für ")+name+":", tr("Connect", "Verbinden"), problem, usePasskey, useSecurityKey)
	if !ok {
		return
	}
	if other == useSecurityKey {
		a.logInWithSecurityKey(name)
		return
	}
	if other == usePasskey {
		a.do(&ipc.Request{Command: ipc.CmdPasskey, Name: name}, func(err error) {
			a.report(err)
			if err == nil && a.status.LoginURL != "" {
				openBrowser(a.status.LoginURL)
			}
		})
		return
	}
	a.do(&ipc.Request{Command: ipc.CmdConnect, Name: name, Code: code}, func(err error) {
		var reported *ipc.Error
		if errors.As(err, &reported) && (reported.Code == "wrong_code" || reported.Code == "code_reused") {
			a.askAndLogIn(name, errorText(reported))
			return
		}
		a.report(err)
	})
}

// addPasskey asks for a new code until it is right or the user gives up.
func (a *app) addPasskey(problem string) {
	code, _, ok := a.askCode(tr("New code from the authenticator app:", "Neuer Code aus der Authenticator-App:"), tr("Continue", "Weiter"), problem)
	if !ok {
		return
	}
	a.busy = true
	a.refresh()
	go func() {
		page, err := ipc.Register(code)
		a.window.Synchronize(func() {
			a.busy = false
			a.refresh()
			var reported *ipc.Error
			if errors.As(err, &reported) && (reported.Code == "wrong_code" || reported.Code == "code_reused") {
				a.addPasskey(errorText(reported))
				return
			}
			a.report(err)
			if err == nil {
				openBrowser(page)
			}
		})
	}()
}

func openBrowser(url string) {
	verb, _ := windows.UTF16PtrFromString("open")
	if file, err := windows.UTF16PtrFromString(url); err == nil {
		windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
	}
}

// Ways to log in that askCode offers instead of the code.
const (
	usePasskey     = "passkey"
	useSecurityKey = "security-key"
)

// askCode returns the code or the other way, if some are offered and the user
// chooses one.
func (a *app) askCode(question, action, problem string, others ...string) (code, other string, ok bool) {
	var dialog *walk.Dialog
	var connect, cancel *walk.PushButton
	input := &codeField{}
	input.onChange = func() {
		code = input.code()
		connect.SetEnabled(len(code) == 6)
	}
	children := []Widget{Label{Text: question}, input.widget()}
	if problem != "" {
		children = append(children, Label{Text: problem, TextColor: walk.RGB(180, 30, 30)})
	}
	choose := func(way string) func() {
		return func() {
			other = way
			dialog.Accept()
		}
	}
	var ways []Widget
	if slices.Contains(others, usePasskey) {
		ways = append(ways, PushButton{Text: tr("Use passkey", "Passkey verwenden"), MinSize: Size{Width: 130}, OnClicked: choose(usePasskey)})
	}
	if slices.Contains(others, useSecurityKey) {
		ways = append(ways, PushButton{Text: tr("Use security key", "Sicherheitsschlüssel verwenden"), MinSize: Size{Width: 190}, OnClicked: choose(useSecurityKey)})
	}
	if len(ways) > 0 {
		children = append(children, Composite{Layout: HBox{MarginsZero: true}, Children: append(ways, HSpacer{})})
	}
	children = append(children, Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
		HSpacer{},
		PushButton{AssignTo: &connect, Text: action, Enabled: false, OnClicked: func() {
			if len(code) == 6 { // Enter also gets here while the button is disabled
				dialog.Accept()
			}
		}},
		PushButton{AssignTo: &cancel, Text: tr("Cancel", "Abbrechen"), OnClicked: func() { dialog.Cancel() }},
	}})
	var owner walk.Form
	if a.window.Visible() {
		owner = a.window
	}
	err := Dialog{
		AssignTo: &dialog, Title: title, Icon: a.icons["app"], FixedSize: true,
		DefaultButton: &connect, CancelButton: &cancel,
		MinSize: Size{Width: 340, Height: 150}, Font: Font{Family: "Segoe UI", PointSize: 9},
		Layout: VBox{}, Children: children,
	}.Create(owner)
	if err != nil {
		a.report(err)
		return "", "", false
	}
	dialog.Starting().Attach(func() {
		win.SetForegroundWindow(dialog.Handle())
		input.focus(0)
	})
	ok = dialog.Run() == walk.DlgCmdOK && (other != "" || len(code) == 6)
	return code, other, ok
}

func (a *app) importProfile() {
	dialog := walk.FileDialog{
		Title:  tr("Import profile", "Profil importieren"),
		Filter: tr("Profiles", "Profile") + " (*.dualguard, *.conf, *.zip)|*.dualguard;*.conf;*.zip",
	}
	if ok, err := dialog.ShowOpen(a.window); err != nil || !ok {
		a.report(err)
		return
	}
	data, err := os.ReadFile(dialog.FilePath)
	if err != nil {
		a.report(err)
		return
	}
	if strings.EqualFold(filepath.Ext(dialog.FilePath), ".zip") {
		a.importArchive(data, "")
		return
	}
	a.busy = true
	a.refresh()
	go func() {
		resp, err := ipc.Import(filepath.Base(dialog.FilePath), "", string(data))
		a.window.Synchronize(func() {
			a.busy = false
			if resp != nil {
				a.update(resp.Status)
			}
			a.refresh()
			a.report(err)
			if err == nil && len(resp.Ignored) > 0 {
				text := tr("These settings from the file are ignored: ", "Diese Einstellungen aus der Datei werden ignoriert: ") + strings.Join(resp.Ignored, ", ") +
					tr(". DualGuard runs no commands from profiles.", ". DualGuard führt keine Befehle aus Profilen aus.")
				walk.MsgBox(a.window, title, text, walk.MsgBoxIconInformation)
			}
		})
	}()
}

func (a *app) editProfile() {
	name := a.selected()
	text, err := ipc.Profile(name)
	if err != nil {
		a.report(err)
		return
	}
	a.editText(name, text, "")
}

// editText shows the editor until the profile is valid or the user gives up.
func (a *app) editText(name, text, problem string) {
	var dialog *walk.Dialog
	var input *walk.TextEdit
	var save, cancel *walk.PushButton
	hint := tr("Changes apply the next time you connect.", "Änderungen gelten ab der nächsten Verbindung.")
	color := walk.RGB(90, 90, 90)
	if problem != "" {
		hint, color = problem, walk.RGB(180, 30, 30)
	}
	err := Dialog{
		AssignTo: &dialog, Title: tr("Edit profile", "Profil bearbeiten"), Icon: a.icons["app"],
		CancelButton: &cancel, // Enter starts a new line
		MinSize:      Size{Width: 560, Height: 360}, Font: Font{Family: "Segoe UI", PointSize: 9},
		Layout: VBox{}, Children: []Widget{
			TextEdit{
				AssignTo: &input, Text: strings.ReplaceAll(text, "\n", "\r\n"),
				Font: Font{Family: "Consolas", PointSize: 10}, HScroll: true, VScroll: true,
			},
			Label{Text: hint, TextColor: color, EllipsisMode: EllipsisEnd},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &save, Text: tr("Save", "Speichern"), OnClicked: func() {
					text = strings.ReplaceAll(input.Text(), "\r\n", "\n")
					dialog.Accept()
				}},
				PushButton{AssignTo: &cancel, Text: tr("Cancel", "Abbrechen"), OnClicked: func() { dialog.Cancel() }},
			}},
		},
	}.Create(a.window)
	if err != nil {
		a.report(err)
		return
	}
	dialog.Starting().Attach(func() {
		input.SetFocus()
		input.SetTextSelection(0, 0)
	})
	if dialog.Run() != walk.DlgCmdOK {
		return
	}
	a.do(&ipc.Request{Command: ipc.CmdEdit, Name: name, Profile: text}, func(err error) {
		var reported *ipc.Error
		if errors.As(err, &reported) {
			a.editText(name, text, errorText(reported))
			return
		}
		a.report(err)
	})
}

func (a *app) allowLocalNetwork() {
	a.do(&ipc.Request{Command: ipc.CmdLocal, Name: a.selected(), Allow: a.local.Checked()}, a.report)
}

func (a *app) removeProfile() {
	name := a.selected()
	question := tr("Remove the profile “", "Profil „") + name + tr("”? You need its file to add it again.", "“ entfernen? Zum erneuten Hinzufügen brauchst du die Datei des Profils.")
	if walk.MsgBox(a.window, title, question, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) == walk.DlgCmdYes {
		a.do(&ipc.Request{Command: ipc.CmdRemove, Name: name}, a.report)
	}
}
