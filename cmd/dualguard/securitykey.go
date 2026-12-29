package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/lang"
)

// exchange returns the whole response of the service.
func exchange(req *ipc.Request) (*ipc.Response, error) {
	resp, err := ipc.Exchange(req)
	if err != nil {
		return nil, explain(err)
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp, nil
}

// translated makes an error of the security key readable.
func translated(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(lang.Translate(lang.Current(), err.Error()))
}

func upWithSecurityKey(name string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	resp, err := exchange(&ipc.Request{Command: ipc.CmdBiometric, Name: name})
	if err != nil {
		return err
	}
	var a *fido.Assertion
	err = withSecurityKey(func(k securityKey) (err error) {
		a, err = k.Login(ctx, &fido.Request{
			RPID: fido.RPID, Challenge: biometric.SecurityKeyChallenge(resp.Message), Allow: resp.Credentials,
		})
		return err
	})
	if err != nil {
		return translated(err)
	}
	resp, err = exchange(&ipc.Request{
		Command: ipc.CmdConnect, Name: name, Credential: a.Credential, AuthData: a.AuthData, Signature: a.Signature,
	})
	if err == nil {
		printStatus(resp.Status)
	}
	return err
}

// addSecurityKey needs a connection, like addPasskey.
func addSecurityKey(args []string) error {
	flags := flag.NewFlagSet("security-key", flag.ContinueOnError)
	code := flags.String("code", "", "")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	known, err := exchange(&ipc.Request{Command: ipc.CmdSecurityKeys})
	if err != nil {
		return err
	}
	req := &ipc.Request{Command: ipc.CmdRegisterBiometric, KeyKind: biometric.SecurityKey}
	req.Device, _ = os.Hostname()
	profile := known.Status.Active
	err = withSecurityKey(func(k securityKey) error {
		a, err := k.Create(ctx, fido.NewCreation(profile, known.Credentials))
		if err == nil {
			req.Credential, req.Key, err = a.Credential(fido.RPID)
		}
		return err
	})
	if err != nil {
		return translated(err)
	}
	stop() // Ctrl+C ends the question for the code
	return withCode(tr("New code for ", "Neuer Code für ")+profile, *code, func(code string) error {
		req.Code = code
		if _, err := exchange(req); err != nil {
			return err
		}
		fmt.Printf(tr("The security key is set up. Connect with: dualguard up %s --security-key\n",
			"Der Sicherheitsschlüssel ist eingerichtet. Verbinde dich mit: dualguard up %s --security-key\n"), profile)
		return nil
	})
}

type securityKey interface {
	Create(context.Context, *fido.Creation) (*fido.Attestation, error)
	Login(context.Context, *fido.Request) (*fido.Assertion, error)
}
