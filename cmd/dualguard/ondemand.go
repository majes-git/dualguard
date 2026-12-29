package main

import (
	"errors"
	"fmt"

	"github.com/majes-git/dualguard/internal/ipc"
)

func onDemand(command string, args []string) error {
	if len(args) > 1 || command == "forget" && len(args) != 1 {
		return errors.New(tr("usage: dualguard on-demand [NAME|off], trust [NAME], forget NAME", "Aufruf: dualguard on-demand [NAME|off], trust [NAME], forget NAME"))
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
	case command == "trust":
		if o.Network == nil {
			return errors.New(tr("turn on-demand on first, and connect to a network", "schalte zuerst On-Demand ein und verbinde dich mit einem Netz"))
		}
		req = &ipc.Request{Command: ipc.CmdTrust, Network: o.Network.ID, Allow: true}
		if len(args) == 1 {
			req.Name = args[0]
		}
	case command == "forget":
		for _, n := range o.Networks {
			if n.Name == args[0] || n.ID == args[0] {
				req = &ipc.Request{Command: ipc.CmdTrust, Network: n.ID}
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
		req = &ipc.Request{Command: ipc.CmdOnDemand, Name: args[0], Allow: true}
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
		fmt.Printf(tr("On demand: %s\n", "On-Demand: %s\n"), o.Profile)
	}
	if o.Network != nil {
		trusted := tr("not trusted", "nicht vertraut")
		if o.Trusted {
			trusted = tr("trusted", "vertraut")
		}
		fmt.Printf(tr("Current network: %s (%s)\n", "Aktuelles Netz: %s (%s)\n"), o.Network.Name, trusted)
	}
	for _, n := range o.Networks {
		fmt.Printf(tr("Trusted: %s (router %s)\n", "Vertraut: %s (Router %s)\n"), n.Name, n.ID)
	}
}
