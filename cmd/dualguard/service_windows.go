package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "dualguard"

func systemCommand(name string, args []string) (bool, error) {
	switch {
	case name == "service":
		return true, svc.Run(serviceName, handler{})
	case name == "tunnel-service" && len(args) == 1:
		return true, client.RunTunnelService(args[0])
	case name == "install-service":
		return true, install()
	case name == "uninstall-service":
		return true, uninstall()
	}
	return false, nil
}

type handler struct{}

func (handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	dir, err := client.DataDir()
	if err != nil {
		return false, 1
	}
	logPath := filepath.Join(dir, "service.log")
	if info, err := os.Stat(logPath); err == nil && info.Size() > 1<<20 {
		os.Rename(logPath, logPath+".old")
	}
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		defer f.Close()
		log.SetOutput(f)
	}
	m, err := client.NewManager(filepath.Join(dir, "profiles"))
	if err != nil {
		log.Print(err)
		return false, 1
	}
	l, err := ipc.Listen()
	if err != nil {
		log.Print(err)
		return false, 1
	}
	go ipc.Serve(l, m.Handle)
	log.Print("ready")
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for r := range requests {
		switch r.Cmd {
		case svc.Interrogate:
			status <- r.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending, WaitHint: 45000}
			l.Close()
			m.Close()
			return false, 0
		}
	}
	return false, 0
}

func install() error {
	if err := uninstall(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		StartType:   mgr.StartAutomatic,
		DisplayName: "DualGuard",
		Description: "Connects this computer to a WireGuard VPN with two-factor authentication.",
	}, "service")
	if err != nil {
		return err
	}
	defer s.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 2 * time.Second}
	s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart}, 3600)
	return s.Start()
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	} else if err != nil {
		return err
	}
	s.Control(svc.Stop)
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if status, err := s.Query(); err != nil || status.State == svc.Stopped {
			break
		}
	}
	err = s.Delete()
	s.Close()
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		s, err := m.OpenService(serviceName)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		} else if err == nil {
			s.Close()
		}
	}
	return fmt.Errorf("service %s does not stop", serviceName)
}
