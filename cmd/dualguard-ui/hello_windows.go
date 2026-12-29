package main

import (
	"errors"
	"os"
	"slices"

	"github.com/lxn/win"
	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/hello"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/sys/windows/registry"
)

const (
	helloKey = "dualguard" // one for all profiles of this Windows account

	settingsKey   = `Software\DualGuard`
	helloProfiles = "HelloProfiles"
)

// profilesWithHello returns those that log in with Windows Hello, as far as this
// computer knows. The server decides, this only hides the button that sets it up.
func profilesWithHello() []string { return rememberedProfiles(helloProfiles) }

func setHello(name string, works bool) { rememberProfile(helloProfiles, name, works) }

func rememberedProfiles(list string) []string {
	k, err := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _, _ := k.GetStringsValue(list)
	return names
}

func rememberProfile(list, name string, works bool) {
	names := slices.DeleteFunc(rememberedProfiles(list), func(s string) bool { return s == name })
	if works {
		names = append(names, name)
	}
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE); err == nil {
		defer k.Close()
		k.SetStringsValue(list, names)
	}
}

// canAddHello reports whether the user can set up Windows Hello for the
// connected profile. It may take a moment.
func canAddHello(st *ipc.Status) bool {
	if st == nil || !slices.Contains(st.Biometrics, biometric.WindowsHello) || slices.Contains(profilesWithHello(), st.Active) {
		return false
	}
	supported, err := hello.Supported()
	return err == nil && supported
}

// owner is the window that a question belongs to, if it is visible.
func (a *app) owner() uintptr {
	if !a.window.Visible() {
		return 0
	}
	return uintptr(a.window.Handle())
}

// work runs f without blocking the window, and then done.
func (a *app) work(f func(), done func()) {
	a.busy = true
	a.refresh()
	go func() {
		f()
		a.window.Synchronize(func() {
			a.busy = false
			a.refresh()
			done()
		})
	}()
}

// logIn uses Windows Hello if the server knows the key of this computer, and
// otherwise or if that fails the security key, the code or the passkey.
func (a *app) logIn(name string) {
	owner := a.owner()
	win.SetForegroundWindow(a.window.Handle()) // lets this program put the question in front
	var resp *ipc.Response
	var signature []byte
	var err error
	a.work(func() {
		var key []byte
		if key, err = hello.PublicKey(helloKey); err != nil {
			return
		}
		if resp, err = ipc.Exchange(&ipc.Request{Command: ipc.CmdBiometric, Name: name, Key: key}); err != nil || resp.Error != nil {
			return
		}
		signature, err = hello.Sign(owner, helloKey, resp.Message)
	}, func() {
		switch {
		case resp == nil: // no key, or no service, which the next request reports
			a.logInWithoutHello(name)
		case resp.Error != nil && resp.Error.Code == "no_biometric":
			setHello(name, false)
			a.logInWithoutHello(name)
		case resp.Error != nil:
			a.report(resp.Error)
		case err != nil: // cancelled, for example
			a.logInWithoutHello(name)
		default:
			setHello(name, true)
			a.do(&ipc.Request{Command: ipc.CmdConnect, Name: name, Signature: signature}, func(err error) {
				var reported *ipc.Error
				if errors.As(err, &reported) && reported.Code == "no_biometric" {
					a.logInWithoutHello(name)
					return
				}
				a.report(err)
			})
		}
	})
}

// addHello lets this computer log in to the connected profile with Windows Hello.
func (a *app) addHello() {
	name, owner := a.status.Active, a.owner()
	req := &ipc.Request{Command: ipc.CmdRegisterBiometric, KeyKind: biometric.WindowsHello}
	req.Device, _ = os.Hostname()
	var err error
	a.work(func() {
		// The key also serves other profiles.
		if req.Key, err = hello.PublicKey(helloKey); err != nil || len(profilesWithHello()) == 0 {
			req.Key, err = hello.Create(owner, helloKey)
		}
		if err != nil {
			return
		}
		// The server decides whether it needs the proof.
		if proof, err := hello.Attest(helloKey); err == nil {
			req.Attestation, req.AttestationChain = proof.Statement, proof.Chain
		}
	}, func() {
		if errors.Is(err, hello.Canceled) {
			return
		}
		if err != nil {
			a.report(errors.New(tr("Windows Hello does not work right now", "Windows Hello funktioniert gerade nicht") + " (" + err.Error() + ")"))
			return
		}
		a.registerKey(req, "", func() {
			setHello(name, true)
			a.canAddHello = false
			a.refresh()
			a.inform(tr("Windows Hello is set up. The next time you connect, your face, your finger or your PIN is enough.",
				"Windows Hello ist eingerichtet. Beim nächsten Verbinden genügt dein Gesicht, dein Finger oder deine PIN."))
		})
	})
}

// registerKey asks for a new code until it is right or the user gives up.
func (a *app) registerKey(req *ipc.Request, problem string, done func()) {
	code, _, ok := a.askCode(tr("New code from the authenticator app:", "Neuer Code aus der Authenticator-App:"), tr("Continue", "Weiter"), problem, false)
	if !ok {
		return
	}
	req.Code = code
	a.do(req, func(err error) {
		var reported *ipc.Error
		if errors.As(err, &reported) && (reported.Code == "wrong_code" || reported.Code == "code_reused") {
			a.registerKey(req, errorText(reported), done)
			return
		}
		if err != nil {
			a.report(err)
			return
		}
		done()
	})
}
