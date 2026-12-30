package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/sys/windows"
)

var errCanceled = errors.New("canceled")

// allowExport lets Windows ask for an administrator.
func allowExport(owner uintptr) func(hash []byte) error {
	return func(hash []byte) error {
		program, err := os.Executable()
		if err != nil {
			return err
		}
		verb, _ := windows.UTF16PtrFromString("runas")
		args, _ := windows.UTF16PtrFromString("allow-export " + hex.EncodeToString(hash))
		file, err := windows.UTF16PtrFromString(filepath.Join(filepath.Dir(program), "dualguard.exe"))
		if err != nil {
			return err
		}
		err = windows.ShellExecute(windows.Handle(owner), verb, file, args, nil, windows.SW_HIDE)
		if errors.Is(err, windows.ERROR_CANCELLED) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return errCanceled
		}
		return err
	}
}

func (a *app) exportProfiles() {
	password, ok := a.askPassword(tr("Export profiles", "Profile exportieren"),
		tr("The ZIP file will contain all profiles with their secret keys. Choose a password for it.",
			"Die ZIP-Datei enthält alle Profile mit ihren geheimen Schlüsseln. Wähle ein Passwort dafür."), "", true)
	if !ok {
		return
	}
	dialog := walk.FileDialog{
		Title: tr("Export profiles", "Profile exportieren"), Filter: tr("ZIP files", "ZIP-Dateien") + " (*.zip)|*.zip",
		FilePath: "dualguard-" + time.Now().Format(time.DateOnly) + ".zip",
	}
	if ok, err := dialog.ShowSave(a.window); err != nil || !ok {
		a.report(err)
		return
	}
	file := dialog.FilePath
	if !strings.EqualFold(filepath.Ext(file), ".zip") {
		file += ".zip"
	}
	owner := uintptr(a.window.Handle())
	var err error
	a.work(func() {
		var archive []byte
		if archive, err = ipc.Export(password, allowExport(owner)); err == nil {
			err = os.WriteFile(file, archive, 0o600)
		}
	}, func() {
		if errors.Is(err, errCanceled) {
			return
		}
		if err != nil {
			a.report(err)
			return
		}
		a.inform(tr("The profiles are exported. DualGuard and 7-Zip can open the file, Windows itself may not be able to.",
			"Die Profile sind exportiert. DualGuard und 7-Zip können die Datei öffnen, Windows selbst möglicherweise nicht."))
	})
}

// importArchive asks for the password until it is right or the user gives up.
func (a *app) importArchive(data []byte, password string) {
	var resp *ipc.Response
	var err error
	a.work(func() { resp, err = ipc.ImportArchive(data, password) }, func() {
		var reported *ipc.Error
		if errors.As(err, &reported) && reported.Code == ipc.ErrPassword {
			problem := ""
			if password != "" {
				problem = errorText(reported)
			}
			if password, ok := a.askPassword(tr("Import profiles", "Profile importieren"), tr("Password of the ZIP file:", "Passwort der ZIP-Datei:"), problem, false); ok {
				a.importArchive(data, password)
			}
			return
		}
		if err != nil {
			a.report(err)
			return
		}
		a.update(resp.Status)
		a.inform(importedText(resp))
	})
}

func importedText(resp *ipc.Response) string {
	text := fmt.Sprintf(tr("Imported profiles: %d", "Importierte Profile: %d"), len(resp.Names))
	if len(resp.Names) > 0 {
		text += " (" + strings.Join(resp.Names, ", ") + ")"
	}
	if resp.Skipped > 0 {
		text += "\n" + fmt.Sprintf(tr("Already there: %d", "Schon vorhanden: %d"), resp.Skipped)
	}
	if len(resp.Ignored) > 0 {
		text += "\n" + tr("These settings are ignored: ", "Diese Einstellungen werden ignoriert: ") + strings.Join(resp.Ignored, ", ")
	}
	return text
}

// askPassword asks twice for a new password.
func (a *app) askPassword(title, question, problem string, isNew bool) (string, bool) {
	var dialog *walk.Dialog
	var first, second *walk.LineEdit
	var hint *walk.Label
	var accept, cancel *walk.PushButton
	check := func() {
		if accept == nil || second == nil {
			return
		}
		text, valid := "", first.Text() != ""
		if isNew {
			if utf8.RuneCountInString(first.Text()) < ipc.MinPassword {
				text, valid = fmt.Sprintf(tr("At least %d characters.", "Mindestens %d Zeichen."), ipc.MinPassword), false
			} else if first.Text() != second.Text() {
				text, valid = tr("The passwords are not the same yet.", "Die Passwörter stimmen noch nicht überein."), false
			}
			hint.SetText(text)
		}
		accept.SetEnabled(valid)
	}
	if isNew {
		problem = fmt.Sprintf(tr("At least %d characters.", "Mindestens %d Zeichen."), ipc.MinPassword)
	}
	password := ""
	err := Dialog{
		AssignTo: &dialog, Title: title, Icon: a.icons["app"], FixedSize: true,
		DefaultButton: &accept, CancelButton: &cancel,
		MinSize: Size{Width: 420, Height: 150}, Font: Font{Family: "Segoe UI", PointSize: 9},
		Layout: VBox{}, Children: []Widget{
			TextLabel{Text: question, MaxSize: Size{Width: 400}},
			LineEdit{AssignTo: &first, PasswordMode: true, OnTextChanged: check},
			Label{Text: tr("Repeat the password:", "Passwort wiederholen:"), Visible: isNew},
			LineEdit{AssignTo: &second, PasswordMode: true, OnTextChanged: check, Visible: isNew},
			Label{AssignTo: &hint, Text: problem, TextColor: walk.RGB(170, 70, 0)},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &accept, Text: tr("Continue", "Weiter"), Enabled: false, OnClicked: func() {
					if accept.Enabled() {
						password = first.Text()
						dialog.Accept()
					}
				}},
				PushButton{AssignTo: &cancel, Text: tr("Cancel", "Abbrechen"), OnClicked: func() { dialog.Cancel() }},
			}},
		},
	}.Create(a.window)
	if err != nil {
		a.report(err)
		return "", false
	}
	return password, dialog.Run() == walk.DlgCmdOK && password != ""
}
