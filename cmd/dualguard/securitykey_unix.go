//go:build !windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/lang"
	"golang.org/x/term"
)

// withPIN is a security key together with its PIN.
type withPIN struct {
	key *fido.Key
	pin string
}

func (w *withPIN) Create(ctx context.Context, c *fido.Creation) (*fido.Attestation, error) {
	return w.key.Create(ctx, w.pin, c)
}

func (w *withPIN) Login(ctx context.Context, r *fido.Request) (*fido.Assertion, error) {
	return w.key.Login(ctx, w.pin, r)
}

// withSecurityKey asks for the PIN until it is right. Without a terminal, it is
// the first line of the input.
func withSecurityKey(use func(securityKey) error) error {
	key, err := fido.Open(func() {
		fmt.Fprintln(os.Stderr, tr("Touch the security key now.", "Berühre jetzt den Sicherheitsschlüssel."))
	})
	if err != nil {
		return err
	}
	defer key.Close()
	w := &withPIN{key: key}
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	for {
		if key.NeedsPIN() {
			if !key.HasPIN() {
				return fido.ErrNoPIN
			}
			if w.pin, err = readPIN(interactive); err != nil {
				return err
			}
		}
		err := use(w)
		if interactive && key.NeedsPIN() && errors.Is(err, fido.ErrPIN) {
			fmt.Fprintln(os.Stderr, translated(err))
			continue
		}
		return err
	}
}

func readPIN(interactive bool) (string, error) {
	if !interactive {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if line != "" {
			err = nil
		}
		return strings.TrimRight(line, "\r\n"), err
	}
	fmt.Fprint(os.Stderr, tr("PIN of the security key: ", "PIN des Sicherheitsschlüssels: "))
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(pin), err
}

// helperRequest comes from the app on macOS, see SecurityKey.swift.
type helperRequest struct {
	Action      string   `json:"action"` // find, create or login
	PIN         string   `json:"pin"`
	Profile     string   `json:"profile"`     // create
	Message     []byte   `json:"message"`     // login, see ipc.CmdBiometric
	Credentials [][]byte `json:"credentials"` // those of the user
	Lang        string   `json:"lang"`
}

type helperResponse struct {
	Touch      bool   `json:"touch,omitempty"` // the key waits, another response follows
	Error      string `json:"error,omitempty"`
	WrongPIN   bool   `json:"wrong_pin,omitempty"`
	NeedsPIN   bool   `json:"needs_pin,omitempty"` // find
	Credential []byte `json:"credential,omitempty"`
	Key        []byte `json:"key,omitempty"` // create
	AuthData   []byte `json:"auth_data,omitempty"`
	Signature  []byte `json:"signature,omitempty"`
}

// helper uses a security key for the app on macOS. The app writes one request,
// so that the PIN is not among the arguments, and gets a line for each response.
// It ends this program to cancel.
func helper(in io.Reader, out io.Writer) error {
	var req helperRequest
	if err := json.NewDecoder(in).Decode(&req); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	answer := json.NewEncoder(out)
	resp, err := help(ctx, &req, func() { answer.Encode(&helperResponse{Touch: true}) })
	if err != nil {
		resp = &helperResponse{Error: lang.Translate(req.Lang, err.Error()), WrongPIN: errors.Is(err, fido.ErrPIN)}
	}
	return answer.Encode(resp)
}

func help(ctx context.Context, req *helperRequest, touch func()) (*helperResponse, error) {
	key, err := fido.Open(touch)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	switch req.Action {
	case "find":
		if key.NeedsPIN() && !key.HasPIN() {
			return nil, fido.ErrNoPIN
		}
		return &helperResponse{NeedsPIN: key.NeedsPIN()}, nil
	case "create":
		a, err := key.Create(ctx, req.PIN, fido.NewCreation(req.Profile, req.Credentials))
		if err != nil {
			return nil, err
		}
		id, public, err := a.Credential(fido.RPID)
		return &helperResponse{Credential: id, Key: public}, err
	case "login":
		a, err := key.Login(ctx, req.PIN, &fido.Request{
			RPID: fido.RPID, Challenge: biometric.SecurityKeyChallenge(req.Message), Allow: req.Credentials,
		})
		if err != nil {
			return nil, err
		}
		return &helperResponse{Credential: a.Credential, AuthData: a.AuthData, Signature: a.Signature}, nil
	}
	return nil, errors.New("unknown action")
}
