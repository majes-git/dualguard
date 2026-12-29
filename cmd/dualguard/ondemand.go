package main

import (
	"errors"
	"fmt"

	"github.com/majes-git/dualguard/internal/ipc"
)

func onDemand(command string, args []string) error {
	mode := ipc.OnDemandForeign
	if command == "select" || command == "on-demand" && len(args) == 2 && args[1] == "--selected" && args[0] != "off" {
		mode = ipc.OnDemandSelected
		if command == "on-demand" {
			args = args[:1]
		}
	}
	if len(args) > 1 || command == "forget" && len(args) != 1 {
		return errors.New(tr("usage: dualguard on-demand [NAME [--selected]|off], trust [NAME], select [NAME], forget NAME",
			"Aufruf: dualguard on-demand [NAME [--selected]|off], trust [NAME], select [NAME], forget NAME"))
	}
	st, err := call(&ipc.Request{Command: ipc.CmdStatus})
	if err != nil {
		return err
	}
	o := st.OnDemand
	if o == nil {
		return errors.New(tr("the service is too old for this", "der Dienst ist dafür zu alt"))
	}
	var req *ipc.Request
	switch {
	case command == "trust" || command == "select":
		if o.Network == nil {
			return errors.New(tr("turn on-demand on first, and connect to a network", "schalte zuerst On-Demand ein und verbinde dich mit einem Netz"))
		}
		req = &ipc.Request{Command: ipc.CmdTrust, Network: o.Network.ID, Mode: mode, Allow: true}
		if len(args) == 1 {
			req.Name = args[0]
		}
	case command == "forget":
		for _, n := range o.Networks {
			if n.Name == args[0] || n.ID == args[0] {
				req = &ipc.Request{Command: ipc.CmdTrust, Network: n.ID}
			}
		}
		for _, n := range o.Chosen {
			if req == nil && (n.Name == args[0] || n.ID == args[0]) {
				req = &ipc.Request{Command: ipc.CmdTrust, Network: n.ID, Mode: ipc.OnDemandSelected}
			}
		}
		if req == nil {
			return errors.New(tr("there is no such network", "dieses Netz gibt es nicht"))
		}
	case len(args) == 0:
		printOnDemand(o)
		return nil
	case args[0] == "off":
		if o.Profile == "" {
			return nil
		}
		req = &ipc.Request{Command: ipc.CmdOnDemand, Name: o.Profile}
	default:
		req = &ipc.Request{Command: ipc.CmdOnDemand, Name: args[0], Mode: mode, Allow: true}
	}
	if st, err = call(req); err != nil {
		return err
	}
	printOnDemand(st.OnDemand)
	return nil
}

func printOnDemand(o *ipc.OnDemand) {
	if o.Profile == "" {
		fmt.Println(tr("On demand: off", "On-Demand: aus"))
	} else {
		where := tr("except in trusted networks", "außer in vertrauten Netzen")
		if o.Mode == ipc.OnDemandSelected {
			where = tr("only in selected networks", "nur in ausgewählten Netzen")
		}
		fmt.Printf(tr("On demand: %s (%s)\n", "On-Demand: %s (%s)\n"), o.Profile, where)
	}
	if o.Network != nil {
		trusted := tr("not trusted", "nicht vertraut")
		if o.Trusted {
			trusted = tr("trusted", "vertraut")
		}
		if o.Mode == ipc.OnDemandSelected {
			if trusted = tr("not selected", "nicht ausgewählt"); o.Selected {
				trusted = tr("selected", "ausgewählt")
			}
		}
		fmt.Printf(tr("Current network: %s (%s)\n", "Aktuelles Netz: %s (%s)\n"), o.Network.Name, trusted)
	}
	for _, n := range o.Networks {
		fmt.Printf(tr("Trusted: %s (router %s)\n", "Vertraut: %s (Router %s)\n"), n.Name, n.ID)
	}
	for _, n := range o.Chosen {
		fmt.Printf(tr("Selected: %s (router %s)\n", "Ausgewählt: %s (Router %s)\n"), n.Name, n.ID)
	}
}
