package main

import (
	"context"
	"errors"
	"slices"

	"github.com/lxn/walk"
	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/hello"
	"github.com/majes-git/dualguard/internal/ipc"
)

// resetTwoFactor removes Touch ID, Windows Hello and the security keys of the
// connected profile from the server. Like a login, it asks for Windows Hello or
// the security key first if this computer uses them, and otherwise for the code.
func (a *app) resetTwoFactor() {
	name, keys := a.status.Active, a.status.Keys
	question := tr("Reset the two-factor login of “", "2FA von „") + name + tr("”?", "“ zurücksetzen?") + "\n\n" +
		tr("This removes from the server: ", "Das entfernt vom Server: ") + ipc.KeyNames(keys) + ".\n" +
		tr("It also applies to your other computers. After that, you connect with the code from your authenticator app. Passkeys stay.",
			"Das gilt auch für deine anderen Computer. Danach verbindest du dich mit dem Code aus deiner Authenticator-App. Passkeys bleiben erhalten.")
	if walk.MsgBox(a.window, title, question, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	switch {
	case slices.Contains(keys, biometric.WindowsHello) && slices.Contains(profilesWithHello(), name):
		a.resetWithHello(name)
	case slices.Contains(keys, biometric.SecurityKey) && slices.Contains(rememberedProfiles(securityKeyProfiles), name):
		a.resetWithSecurityKey(name)
	default:
		a.askAndReset(name, "")
	}
}

func (a *app) resetWithHello(name string) {
	owner := a.owner()
	win.SetForegroundWindow(a.window.Handle())
	var resp *ipc.Response
	var signature []byte
	var err error
	a.work(func() {
		var key []byte
		if key, err = hello.PublicKey(helloKey); err != nil {
			return
		}
		if resp, err = ipc.Exchange(&ipc.Request{Command: ipc.CmdStartReset, Key: key}); err != nil || resp.Error != nil {
			return
		}
		signature, err = hello.Sign(owner, helloKey, resp.Message)
	}, func() {
		switch {
		case resp != nil && resp.Error != nil && resp.Error.Code != "no_biometric":
			a.report(resp.Error)
		case err != nil || resp.Error != nil: // cancelled, for example
			a.askAndReset(name, "")
		default:
			a.sendReset(name, &ipc.Request{Signature: signature})
		}
	})
}

func (a *app) resetWithSecurityKey(name string) {
	var resp *ipc.Response
	var signed *fido.Assertion
	var err error
	owner := a.dialogOwner()
	a.work(func() {
		if resp, err = ipc.Exchange(&ipc.Request{Command: ipc.CmdStartReset}); err != nil || resp.Error != nil {
			return
		}
		signed, err = fido.Login(context.Background(), owner, &fido.Request{
			RPID: fido.RPID, Challenge: biometric.SecurityKeyChallenge(resp.Message), Allow: resp.Credentials,
		})
	}, func() {
		switch {
		case resp == nil:
			a.report(err)
		case resp.Error != nil && resp.Error.Code == "no_security_key":
			a.askAndReset(name, errorText(resp.Error))
		case resp.Error != nil:
			a.report(resp.Error)
		case errors.Is(err, fido.ErrCancelled):
			a.askAndReset(name, "")
		case err != nil:
			a.askAndReset(name, keyErrorText(err))
		default:
			a.sendReset(name, &ipc.Request{Credential: signed.Credential, AuthData: signed.AuthData, Signature: signed.Signature})
		}
	})
}

// askAndReset asks for a new code until it is right or the user gives up.
func (a *app) askAndReset(name, problem string) {
	var others []string
	if a.status != nil && slices.Contains(a.status.Keys, biometric.SecurityKey) && fido.Version() > 0 {
		others = []string{useSecurityKey}
	}
	code, other, ok := a.askCode(tr("New code from the authenticator app:", "Neuer Code aus der Authenticator-App:"), tr("Reset", "Zurücksetzen"), problem, others...)
	switch {
	case !ok:
	case other == useSecurityKey:
		a.resetWithSecurityKey(name)
	default:
		a.sendReset(name, &ipc.Request{Code: code})
	}
}

func (a *app) sendReset(name string, req *ipc.Request) {
	req.Command = ipc.CmdReset
	a.do(req, func(err error) {
		var reported *ipc.Error
		if errors.As(err, &reported) && slices.Contains([]string{"wrong_code", "code_reused", "no_biometric", "no_security_key"}, reported.Code) {
			a.askAndReset(name, errorText(reported))
			return
		}
		if err != nil {
			a.report(err)
			return
		}
		setHello(name, false)
		rememberProfile(securityKeyProfiles, name, false)
		a.inform(tr("The two-factor login is reset. The next time, connect with the code from your authenticator app.",
			"2FA ist zurückgesetzt. Verbinde dich beim nächsten Mal mit dem Code aus deiner Authenticator-App."))
	})
}
