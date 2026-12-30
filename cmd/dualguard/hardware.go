package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/term"
)

// passThrough sends a request in JSON to the service, for LuCI and scripts, and prints
// the whole response. See ipc.Request.
func passThrough(args []string) error {
	var req ipc.Request
	if len(args) != 1 {
		return errors.New(tr("usage: dualguard api JSON", "Aufruf: dualguard api JSON"))
	}
	if err := json.Unmarshal([]byte(args[0]), &req); err != nil {
		return err
	}
	resp, err := ipc.Exchange(&req)
	if err != nil {
		return explain(err)
	}
	return json.NewEncoder(os.Stdout).Encode(resp)
}

func hardwareStatus() (*ipc.Hardware, error) {
	resp, err := exchange(&ipc.Request{Command: ipc.CmdHardware})
	if err != nil {
		return nil, err
	}
	return resp.Hardware, nil
}

// hardwareKey manages keys that log in without a person.
func hardwareKey(args []string) error {
	action := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action, args = args[0], args[1:]
	}
	switch action {
	case "":
		return listHardware()
	case "auto":
		if len(args) != 1 {
			return errors.New(tr("usage: dualguard hardware-key auto NAME|off", "Aufruf: dualguard hardware-key auto NAME|off"))
		}
		h, err := hardwareStatus()
		if err != nil {
			return err
		}
		name := args[0]
		if name == "off" {
			name = ""
		}
		_, err = exchange(&ipc.Request{Command: ipc.CmdSetHardware, Name: name, Hardware: h.Key})
		return err
	case "create", "add":
	default:
		return fmt.Errorf(tr("unknown command %q", "unbekannter Befehl %q"), "hardware-key "+action)
	}
	flags := flag.NewFlagSet("hardware-key", flag.ContinueOnError)
	id := flags.String("key", "", "")
	code, replace, management := new(string), new(bool), new(string)
	if action == "add" {
		code = flags.String("code", "", "")
	} else {
		replace = flags.Bool("replace", false, "")
		management = flags.String("management-key", "", "")
	}
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if action == "create" {
		return createHardwareKey(*id, *replace, *management)
	}
	st, err := call(&ipc.Request{Command: ipc.CmdStatus})
	if err != nil {
		return err
	}
	if st.State != ipc.Connected {
		return errors.New(tr("connect with a code first", "verbinde dich zuerst mit einem Code"))
	}
	return withCode(tr("New code for ", "Neuer Code für ")+st.Active, *code, func(code string) error {
		if _, err := exchange(&ipc.Request{Command: ipc.CmdRegisterHardware, Code: code, Hardware: *id}); err != nil {
			return err
		}
		fmt.Printf(tr("The hardware key is set up. %s stays connected from now on.\n", "Der Hardware-Schlüssel ist eingerichtet. %s bleibt ab jetzt verbunden.\n"), st.Active)
		return nil
	})
}

func listHardware() error {
	h, err := hardwareStatus()
	if err != nil {
		return err
	}
	if h.Job != nil && h.Job.Running {
		fmt.Println(tr("A new key is being made.", "Ein neuer Schlüssel wird gerade erzeugt."))
		return nil
	}
	if len(h.Devices) == 0 {
		fmt.Println(tr("No hardware key is plugged in.", "Es steckt kein Hardware-Schlüssel."))
	}
	for _, d := range h.Devices {
		state := tr("no key yet", "noch kein Schlüssel")
		if d.Ready {
			state = tr("ready", "bereit")
		}
		if d.Error != "" {
			state = d.Error
		}
		var profiles []string
		for name, keys := range h.Keys {
			if slices.Contains(keys, d.ID) {
				profiles = append(profiles, name)
			}
		}
		if slices.Sort(profiles); len(profiles) > 0 {
			state += tr(", set up for ", ", eingerichtet für ") + strings.Join(profiles, ", ")
		}
		fmt.Printf("%s   %s   %s\n", d.ID, d.Name, state)
	}
	if h.Profile != "" {
		fmt.Printf(tr("%s stays connected.\n", "%s bleibt verbunden.\n"), h.Profile)
	}
	return nil
}

func createHardwareKey(id string, replace bool, management string) error {
	key, err := hex.DecodeString(management)
	if err != nil {
		return errors.New(tr("the management key must have hexadecimal digits", "der Management-Key muss aus Hexadezimalziffern bestehen"))
	}
	h, err := hardwareStatus()
	if err != nil {
		return err
	}
	for _, d := range h.Devices {
		if d.Warning == "" && !d.Ready || replace || id != "" && d.ID != id {
			continue
		}
		if d.Ready {
			fmt.Fprintf(os.Stderr, tr("%s has a key already. With a new one, it has to be added again.\n", "%s hat schon einen Schlüssel. Ein neuer muss danach neu eingerichtet werden.\n"), d.Name)
		}
		if d.Warning != "" {
			fmt.Fprintf(os.Stderr, "%s: %s\n", d.Name, d.Warning)
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New(tr("confirm that with --replace", "bestätige das mit --replace"))
		}
		fmt.Fprint(os.Stderr, tr("Continue? [y/N] ", "Fortfahren? [j/N] "))
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if answer = strings.ToLower(strings.TrimSpace(answer)); !strings.HasPrefix(answer, "y") && !strings.HasPrefix(answer, "j") {
			return errors.New(tr("canceled", "abgebrochen"))
		}
		replace = true
	}
	if _, err := exchange(&ipc.Request{Command: ipc.CmdGenerateHardware, Hardware: id, Allow: replace, Key: key}); err != nil {
		return err
	}
	for {
		time.Sleep(500 * time.Millisecond)
		if h, err = hardwareStatus(); err != nil {
			return err
		}
		if h.Job != nil && h.Job.Running {
			continue
		}
		if h.Job != nil && h.Job.Error != nil {
			return h.Job.Error
		}
		return listHardware()
	}
}
