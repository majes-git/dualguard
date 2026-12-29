package main

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/sys/windows/registry"
)

// led draws a round lamp of 16 pixels, in more detail for large screens.
func led(c color.NRGBA) (*walk.Icon, error) {
	const scale, size = 4, 64
	im := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := range size {
		for x := range size {
			distance := math.Hypot(float64(x)+0.5-size/2, float64(y)+0.5-size/2)
			c.A = uint8(255 * min(max(5*scale-distance+0.5, 0), 1))
			im.SetNRGBA(x, y, c)
		}
	}
	return walk.NewIconFromImageForDPI(im, scale*96)
}

func (a *app) createLEDs() error {
	for name, c := range map[string]color.NRGBA{"green": {R: 40, G: 167, B: 69}, "orange": {R: 240, G: 140}, "grey": {R: 170, G: 170, B: 170}} {
		icon, err := led(c)
		if err != nil {
			return err
		}
		a.leds[name] = icon
	}
	return nil
}

func (a *app) led(profile string) *walk.Icon {
	switch {
	case !a.up() || a.status.Active != profile:
		return a.leds["grey"]
	case a.status.State == ipc.Connected:
		return a.leds["green"]
	}
	return a.leds["orange"]
}

// profileList is the model of the list of profiles.
type profileList struct {
	walk.TableModelBase
	names []string
}

func (l *profileList) RowCount() int { return len(l.names) }

func (l *profileList) Value(row, _ int) any {
	if row < 0 || row >= len(l.names) {
		return ""
	}
	return l.names[row]
}

func (a *app) styleProfile(style *walk.CellStyle) {
	if row := style.Row(); row >= 0 && row < len(a.profiles.names) {
		style.Image = a.led(a.profiles.names[row])
	}
}

// detail is one line about the selected profile. The value can be selected and
// copied.
type detail struct {
	name  *walk.Label
	value *walk.LineEdit
	text  string
	shown bool
}

const maxDetails = 13

func (a *app) detailWidgets() []Widget {
	a.fields = make([]detail, maxDetails)
	var widgets []Widget
	for i := range a.fields {
		f := &a.fields[i]
		widgets = append(widgets,
			Label{AssignTo: &f.name, Alignment: AlignHNearVNear, TextColor: walk.RGB(90, 90, 90), MinSize: Size{Width: 125}, Visible: false},
			LineEdit{AssignTo: &f.value, ReadOnly: true, MinSize: Size{Width: 330}, Visible: false})
	}
	return widgets
}

// flatten removes the borders, and the fields as stops for the tab key.
func (a *app) flatten() {
	for _, f := range a.fields {
		h := f.value.Handle()
		win.SetWindowLong(h, win.GWL_EXSTYLE, win.GetWindowLong(h, win.GWL_EXSTYLE)&^win.WS_EX_CLIENTEDGE)
		win.SetWindowLong(h, win.GWL_STYLE, win.GetWindowLong(h, win.GWL_STYLE)&^(win.WS_TABSTOP|win.WS_BORDER))
		win.SetWindowPos(h, 0, 0, 0, 0, 0, win.SWP_NOMOVE|win.SWP_NOSIZE|win.SWP_NOZORDER|win.SWP_NOACTIVATE|win.SWP_FRAMECHANGED)
	}
}

// showDetails only touches what has changed, so that a selection stays.
func (a *app) showDetails(rows [][2]string) {
	for i := range a.fields {
		f, row, shown := &a.fields[i], [2]string{}, i < len(rows)
		if shown {
			row = rows[i]
		}
		if name := row[0]; shown && f.name.Text() != name {
			f.name.SetText(name)
		}
		if f.text != row[1] {
			f.text = row[1]
			f.value.SetText(row[1])
		}
		if f.shown != shown {
			f.shown = shown
			f.name.SetVisible(shown)
			f.value.SetVisible(shown)
		}
	}
}

func dateText(seconds int64) string {
	return time.Unix(seconds, 0).Format(tr("Jan 2, 2006, 15:04:05", "02.01.2006, 15:04:05"))
}

func agoText(seconds int64) string {
	ago := max(0, time.Now().Unix()-seconds)
	text := fmt.Sprintf("%d s", ago)
	if ago >= 3600 {
		text = fmt.Sprintf("%d h %d min", ago/3600, ago/60%60)
	} else if ago >= 60 {
		text = fmt.Sprintf("%d min %d s", ago/60, ago%60)
	}
	return fmt.Sprintf(tr("%s ago", "vor %s"), text)
}

// details describes a profile, and the tunnel if it is the active one.
func (a *app) details(name string) [][2]string {
	var rows [][2]string
	add := func(title, value string) {
		if value != "" {
			rows = append(rows, [2]string{title + ":", value})
		}
	}
	st := a.status
	if st == nil || name == "" {
		return nil
	}
	active := st.Active == name
	d := &ipc.Details{}
	if i := slices.IndexFunc(st.Details, func(d *ipc.Details) bool { return d.Name == name }); i >= 0 {
		d = st.Details[i]
	}
	add("Public Key", d.PublicKey)
	if active && st.Server != "" {
		add("Endpoint", st.Server)
	} else {
		add("Endpoint", d.Endpoint)
	}
	add(tr("Server Key", "Server-Key"), strings.Join(d.ServerKeys, ", "))
	if d.Connected == 0 {
		add(tr("Last connected", "Zuletzt verbunden"), tr("never", "nie"))
	} else {
		add(tr("Last connected", "Zuletzt verbunden"), dateText(d.Connected))
		if d.Disconnected > 0 {
			add(tr("Last disconnected", "Zuletzt getrennt"), dateText(d.Disconnected))
		} else if !active { // the service was not there to see the end
			add(tr("Last disconnected", "Zuletzt getrennt"), tr("unknown", "unbekannt"))
		}
	}
	if !active || st.Server == "" {
		return rows
	}
	handshake := tr("none yet", "noch keiner")
	if st.LastHandshake > 0 {
		handshake = agoText(st.LastHandshake)
	}
	add(tr("Last handshake", "Letzter Handshake"), handshake)
	add(tr("Address", "Adresse"), strings.Join(st.Addresses, ", "))
	dns := tr("those of this computer", "die dieses Computers")
	if len(st.DNS) > 0 {
		dns = strings.Join(st.DNS, ", ")
	}
	add(tr("DNS servers", "DNS-Server"), dns)
	add(tr("Routes", "Netze"), strings.Join(st.Routes, ", "))
	add(tr("Key exchange", "Schlüsseltausch"), st.KeyExchange)
	add(tr("Transfer", "Übertragen"), "↓ "+bytesText(st.Rx)+"   ↑ "+bytesText(st.Tx))
	ends := tr("never", "nie")
	if st.Expires > 0 {
		ends = dateText(st.Expires)
	}
	add(tr("Session ends", "Sitzung endet"), ends)
	return rows
}

// openMenu makes the whole button open its menu and not only the arrow.
func openMenu(b *walk.SplitButton) {
	var n win.NMBCDROPDOWN
	n.Hdr.HwndFrom = b.Handle()
	n.Hdr.Code = win.BCN_DROPDOWN
	win.GetClientRect(b.Handle(), &n.RcButton)
	win.SendMessage(b.Handle(), win.WM_NOTIFY, 0, uintptr(unsafe.Pointer(&n)))
}

// emptyLog empties the window only. The service keeps its log file.
func (a *app) emptyLog() {
	a.logLines = nil
	a.log.SetText("")
}

const maxLog = 500 // lines

// addLog shows new steps of the connections.
func (a *app) addLog(entries []ipc.LogEntry) {
	if len(entries) == 0 {
		return
	}
	for _, e := range entries {
		line := time.UnixMilli(e.Time).Format(time.DateTime) + "  "
		if e.Profile != "" {
			line += "[" + e.Profile + "] "
		}
		switch e.Level {
		case ipc.LogError:
			line += tr("Error: ", "Fehler: ")
		case ipc.LogWarning:
			line += tr("Warning: ", "Warnung: ")
		case ipc.LogOutput:
			line += "  | "
		}
		a.logLines = append(a.logLines, line+e.Text+"\r\n")
	}
	if len(a.logLines) <= maxLog {
		a.log.AppendText(strings.Join(a.logLines[len(a.logLines)-len(entries):], ""))
	} else {
		a.logLines = slices.Clone(a.logLines[len(a.logLines)-maxLog*4/5:])
		a.log.SetText("")
		a.log.AppendText(strings.Join(a.logLines, ""))
	}
	if start, end := a.log.TextSelection(); start == end { // nobody copies something
		a.log.SendMessage(win.WM_VSCROLL, win.SB_BOTTOM, 0)
	}
}

// center puts the window into the middle of the screen, and makes it smaller
// where it does not fit, so that the log is not behind the taskbar.
func (a *app) center() {
	var info win.MONITORINFO
	info.CbSize = uint32(unsafe.Sizeof(info))
	if !win.GetMonitorInfo(win.MonitorFromWindow(a.window.Handle(), win.MONITOR_DEFAULTTOPRIMARY), &info) {
		return
	}
	work, bounds := info.RcWork, a.window.BoundsPixels()
	bounds.Width = min(bounds.Width, int(work.Right-work.Left))
	bounds.Height = min(bounds.Height, int(work.Bottom-work.Top))
	bounds.X = int(work.Left) + (int(work.Right-work.Left)-bounds.Width)/2
	bounds.Y = int(work.Top) + (int(work.Bottom-work.Top)-bounds.Height)/2
	a.window.SetBoundsPixels(bounds)
}

const (
	showLogValue = "ShowLog"
	logHeight    = 180 // what the window grows by, at 96 DPI
)

// logWanted returns what the user has chosen last. The log is hidden at first.
func logWanted() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(showLogValue)
	return err == nil && v != 0
}

func (a *app) toggleLog() {
	visible := !a.log.Visible()
	a.setLogVisible(visible)
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE); err == nil {
		defer k.Close()
		var v uint32
		if visible {
			v = 1
		}
		k.SetDWordValue(showLogValue, v)
	}
}

// setLogVisible also changes the height of the window, so that the details keep
// their space.
func (a *app) setLogVisible(visible bool) {
	text := tr("Show log", "Protokoll einblenden")
	if visible {
		text = tr("Hide log", "Protokoll ausblenden")
	}
	a.showLog.SetText(text)
	if a.log.Visible() == visible {
		return
	}
	resize := !win.IsZoomed(a.window.Handle())
	bounds, height := a.window.BoundsPixels(), a.window.IntFrom96DPI(logHeight)
	if visible {
		if resize {
			bounds.Height += height
			var info win.MONITORINFO
			info.CbSize = uint32(unsafe.Sizeof(info))
			if win.GetMonitorInfo(win.MonitorFromWindow(a.window.Handle(), win.MONITOR_DEFAULTTONEAREST), &info) {
				bounds.Height = min(bounds.Height, int(info.RcWork.Bottom-info.RcWork.Top))
				bounds.Y = max(min(bounds.Y, int(info.RcWork.Bottom)-bounds.Height), int(info.RcWork.Top))
			}
			a.window.SetBoundsPixels(bounds)
		}
		a.log.SetVisible(true)
		a.clearLog.SetVisible(true)
		a.copyLog.SetVisible(true)
		a.log.SendMessage(win.WM_VSCROLL, win.SB_BOTTOM, 0)
		return
	}
	a.log.SetVisible(false)
	a.clearLog.SetVisible(false)
	a.copyLog.SetVisible(false)
	if resize {
		bounds.Height -= height
		a.window.SetBoundsPixels(bounds)
	}
}
