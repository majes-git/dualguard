package main

import (
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/about"
	"golang.org/x/sys/windows"
)

func (a *app) showAbout() {
	if a.about != nil {
		win.SetForegroundWindow(a.about.Handle())
		return
	}
	logo, err := walk.NewIconFromResourceIdWithSize(1, walk.Size{Width: 72, Height: 72})
	if err != nil {
		a.report(err)
		return
	}
	defer logo.Dispose()
	line := func(text string) Widget { return Label{Text: text, TextAlignment: AlignCenter} }
	// A LinkLabel does not know its width and breaks the address after each letter.
	link := Size{Width: 230, Height: 18}
	var ok *walk.PushButton
	err = Dialog{
		AssignTo: &a.about, Title: tr("About DualGuard", "Über DualGuard"), Icon: a.icons["app"], FixedSize: true,
		DefaultButton: &ok, CancelButton: &ok,
		MinSize: Size{Width: 340}, Font: Font{Family: "Segoe UI", PointSize: 9},
		Layout: VBox{Margins: Margins{Left: 20, Top: 16, Right: 20, Bottom: 14}, Spacing: 8},
		Children: []Widget{
			centered(ImageView{Image: logo, Mode: ImageViewModeIdeal, MinSize: Size{Width: 72, Height: 72}, MaxSize: Size{Width: 72, Height: 72}}),
			Label{Text: title, TextAlignment: AlignCenter, Font: Font{Family: "Segoe UI", PointSize: 15, Bold: true}},
			line(tr("App version: ", "App-Version: ") + about.Version),
			line("WireGuard: " + about.WireGuard()),
			centered(LinkLabel{
				MinSize: link, MaxSize: link,
				Text: `<a href="` + about.Repository + `">` + about.Repository + `</a>`,
				OnLinkActivated: func(link *walk.LinkLabelLink) {
					verb, _ := windows.UTF16PtrFromString("open")
					url, _ := windows.UTF16PtrFromString(link.URL())
					windows.ShellExecute(0, verb, url, nil, nil, windows.SW_SHOWNORMAL)
				},
			}),
			line(about.Copyright + "\r\n" + tr("MIT License", "MIT-Lizenz")),
			centered(PushButton{AssignTo: &ok, Text: "OK", OnClicked: func() { a.about.Accept() }}),
		},
	}.Create(nil)
	if err != nil {
		a.about = nil
		a.report(err)
		return
	}
	a.about.Starting().Attach(func() { win.SetForegroundWindow(a.about.Handle()) })
	a.about.Run()
	a.about = nil
}

func centered(w Widget) Widget {
	return Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{}, w, HSpacer{}}}
}
