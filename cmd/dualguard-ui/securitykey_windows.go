package main

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/lang"
)

// securityKeyProfiles are those whose last login without a code was one with a
// security key. For them the app asks for it without a click.
const securityKeyProfiles = "SecurityKeyProfiles"

func (a *app) logInWithoutHello(name string) {
	if slices.Contains(rememberedProfiles(securityKeyProfiles), name) {
		a.logInWithSecurityKey(name)
		return
	}
	a.askAndLogIn(name, "")
}

// canAddSecurityKey is also true for a second one.
func (a *app) canAddSecurityKey() bool {
	return a.status != nil && slices.Contains(a.status.Biometrics, biometric.SecurityKey) && fido.Version() > 0
}

// dialogOwner is the window in front of which Windows shows its dialog. It needs
// one, so this shows the main window if it is hidden.
func (a *app) dialogOwner() uintptr {
	if !a.window.Visible() {
		a.show()
	}
	win.SetForegroundWindow(a.window.Handle())
	return uintptr(a.window.Handle())
}

func keyErrorText(err error) string { return sentence(lang.Translate(lang.Current(), err.Error())) }

func (a *app) logInWithSecurityKey(name string) {
	var resp *ipc.Response
	var signed *fido.Assertion
	var err error
	owner := a.dialogOwner()
	a.work(func() {
		if resp, err = ipc.Exchange(&ipc.Request{Command: ipc.CmdBiometric, Name: name}); err != nil || resp.Error != nil {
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
			rememberProfile(securityKeyProfiles, name, false)
			a.askAndLogIn(name, errorText(resp.Error))
		case resp.Error != nil:
			a.report(resp.Error)
		case errors.Is(err, fido.ErrCancelled):
			a.askAndLogIn(name, "")
		case err != nil:
			a.askAndLogIn(name, keyErrorText(err))
		default:
			req := &ipc.Request{Command: ipc.CmdConnect, Name: name, Credential: signed.Credential, AuthData: signed.AuthData, Signature: signed.Signature}
			a.do(req, func(err error) {
				var reported *ipc.Error
				if errors.As(err, &reported) && reported.Code == "no_security_key" {
					a.askAndLogIn(name, errorText(reported))
					return
				}
				if err == nil {
					rememberProfile(securityKeyProfiles, name, true)
				}
				a.report(err)
			})
		}
	})
}

// addSecurityKey lets a security key log in to the connected profile, at any
// computer.
func (a *app) addSecurityKey() {
	name := a.status.Active
	req := &ipc.Request{Command: ipc.CmdRegisterBiometric, KeyKind: biometric.SecurityKey}
	req.Device, _ = os.Hostname()
	var resp *ipc.Response
	var err error
	owner := a.dialogOwner()
	a.work(func() {
		if resp, err = ipc.Exchange(&ipc.Request{Command: ipc.CmdSecurityKeys}); err != nil || resp.Error != nil {
			return
		}
		var created *fido.Attestation
		if created, err = fido.Create(context.Background(), owner, fido.NewCreation(name, resp.Credentials)); err == nil {
			req.Credential, req.Key, err = created.Credential(fido.RPID)
		}
	}, func() {
		switch {
		case resp == nil:
			a.report(err)
		case resp.Error != nil:
			a.report(resp.Error)
		case errors.Is(err, fido.ErrCancelled):
		case err != nil:
			a.report(errors.New(keyErrorText(err)))
		default:
			a.registerKey(req, "", func() {
				rememberProfile(securityKeyProfiles, name, true)
				a.inform(tr("The security key is set up. It also works for this profile on other computers.",
					"Der Sicherheitsschlüssel ist eingerichtet. Er funktioniert für dieses Profil auch an anderen Computern."))
			})
		}
	})
}
