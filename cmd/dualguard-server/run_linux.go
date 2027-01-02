package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/passkey"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// errRestart means that the program has to start again with its new keys.
var errRestart = errors.New("the server has new keys")

func run() error {
	err := serve()
	if !errors.Is(err, errRestart) {
		return err
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(path, os.Args, os.Environ())
}

func sh(args ...string) error {
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// hostRoutes are the routes to users outside of the networks in Address. They also
// exist without a session, so that packets for these users never go elsewhere.
type hostRoutes struct {
	device string
	set    map[netip.Prefix]bool
}

// apply sets the routes for c. A route that somebody else has set stays, and the
// next call tries again.
func (h *hostRoutes) apply(c *conf.Server) {
	wanted := c.HostRoutes()
	route := func(action string, p netip.Prefix) error {
		family := "-6"
		if p.Addr().Is4() {
			family = "-4"
		}
		return sh("ip", family, "route", action, p.String(), "dev", h.device)
	}
	for p := range h.set {
		if !slices.Contains(wanted, p) {
			if err := route("del", p); err != nil {
				log.Printf("%v", err)
			}
			delete(h.set, p)
		}
	}
	for _, p := range wanted {
		if h.set[p] {
			continue
		}
		if err := route("add", p); err != nil {
			log.Printf("no route to a user: %v", err)
			continue
		}
		h.set[p] = true
	}
}

func serve() error {
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0)
	}
	if info, err := os.Stat(configPath); err == nil && info.Mode()&0o077 != 0 {
		log.Printf("warning: %s contains keys, but others can read it", configPath)
	}
	pair, err := startLink()
	if err != nil {
		return err
	}
	if pair != nil {
		if err := pair.prepare(); err != nil {
			return err
		}
	}
	c, err := load()
	if err != nil {
		return err
	}
	exec.Command("ip", "link", "del", c.Interface).Run() // of a killed server
	dev, err := wg.New(c.Interface, c.MTU, os.Getenv("DUALGUARD_USERSPACE") != "")
	if err != nil {
		return err
	}
	defer dev.Close()
	for _, a := range c.Addresses {
		if err := sh("ip", "address", "add", a.String(), "dev", c.Interface); err != nil {
			if a.Addr().Is4() || a == c.Addresses[0] {
				return err
			}
			log.Printf("IPv6 is not available: %v", err)
		}
	}
	if err := sh("ip", "link", "set", c.Interface, "up"); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	var passkeys *passkey.Service
	if c.WebURL != "" {
		if passkeys, err = passkey.New(c.WebURL, c.Issuer, passkeysPath()); err != nil {
			return err
		}
		if pair != nil {
			passkeys.Peer, passkeys.Changed = pair, pair.notice
		}
	}
	biometrics, err := biometric.New(biometricsPath(), c.PrivateKey)
	if err != nil {
		return err
	}
	if pair != nil {
		biometrics.Changed = pair.notice
	}
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		return err
	}
	var fallback *relay.Server
	if c.Fallback {
		fallback = relay.NewServer(c.PrivateKey.PublicKey(), c.LoginPort, c.Port, c.WebTLS == "off")
		// Only after the server has closed: its last answers go through the relay.
		defer fallback.Close()
	}
	firewall := &basicFirewall{device: c.Interface}
	defer firewall.remove()
	if err := firewall.apply(c); err != nil { // before the server admits anybody
		return err
	}
	s, err := server.New(c, dev, passkeys, biometrics, sessionsPath())
	if err != nil {
		return err
	}
	defer s.Close()
	s.Relay = fallback
	l, err := net.Listen("tcp", netip.AddrPortFrom(c.Addresses[0].Addr(), proto.Port).String())
	if err != nil {
		return err
	}
	defer l.Close()
	go s.ServeTunnel(l)

	d := newDaemon(s, c)
	d.firewall = firewall.apply
	s.OnImport(func(code, client, preshared wgtypes.Key) error {
		if err := importKeys(code, client, preshared); err != nil {
			return err
		}
		return d.reload()
	})
	routes := &hostRoutes{device: c.Interface, set: map[netip.Prefix]bool{}}
	routes.apply(c)
	d.routes = routes.apply
	failed := func(what string, err error) {
		log.Printf("%s: %v", what, err)
		d.failures = append(d.failures, fmt.Sprintf("%s: %v. Restart the server when this is solved.", what, err))
	}
	if passkeys != nil || fallback != nil {
		handler := http.NotFoundHandler()
		if passkeys != nil {
			handler = passkeys.Handler()
		}
		if fallback != nil {
			handler = fallback.Handler(handler)
		}
		if web, err := startWeb(c.WebListen, c.WebTLS, c.WebURL, handler); err != nil {
			failed("Passkeys and the VPN over TLS do not work", err) // UDP and codes still do
		} else {
			defer web.Close()
			if passkeys != nil {
				log.Printf("passkeys: %s, listening on %s", c.WebURL, c.WebListen)
			}
			if fallback != nil {
				log.Printf("VPN over TLS: %s, listening on %s", c.FallbackURL(), c.WebListen)
			}
		}
	}
	if pair != nil {
		s.OnChange(pair.notice)
		d.changed, d.peer = pair.changed, pair.state
		pair.running.Store(&running{d, s, passkeys, biometrics})
		pair.otherKeys(c) // the other server may have sent them since load
		pair.notice()
		go pair.run()
	}
	if c.APIListen != "" {
		if web, err := startWeb(c.APIListen, c.APITLS, c.WebURL, d.api()); err != nil {
			failed("The API does not work", err)
		} else {
			defer web.Close()
			log.Printf("API: listening on %s, %d tokens", c.APIListen, len(c.Tokens))
		}
	}

	if c.UIListen != "" {
		if web, err := startWeb(c.UIListen, c.UITLS, c.WebURL, d.ui(c)); err != nil {
			failed("The management UI does not work", err)
		} else {
			defer web.Close()
			log.Printf("management UI: listening on %s", c.UIListen)
			if c.Admin == nil {
				log.Print(`management UI: nobody can log in before "dualguard-server ui setup"`)
			}
		}
	}

	os.Remove(socketPath)
	syscall.Umask(0o077)
	a, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer a.Close()
	go serveAdmin(a, d)

	if c.PostUp != "" {
		if err := sh("sh", "-c", strings.ReplaceAll(c.PostUp, "%i", c.Interface)); err != nil {
			return err
		}
	}
	defer func() {
		if c.PostDown != "" {
			if err := sh("sh", "-c", strings.ReplaceAll(c.PostDown, "%i", c.Interface)); err != nil {
				log.Print(err)
			}
		}
	}()

	var restart chan struct{}
	if pair != nil {
		restart = pair.restart
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	tick := time.NewTicker(time.Second)
	log.Printf("ready: %s uses %s, VPN on UDP port %d, login on UDP port %d, %d users", c.Interface, dev.Kind(), c.Port, c.LoginPort, len(c.Users))
	for {
		select {
		case now := <-tick.C:
			s.Expire(now)
		case <-restart:
			log.Print("starting again with the keys of the other server")
			pair.exchanging.Lock()             // until the result is stored
			time.Sleep(200 * time.Millisecond) // until the answer is on its way
			return errRestart
		case sig := <-signals:
			if sig != syscall.SIGHUP {
				log.Print("stopping")
				return nil
			}
			if err := d.reload(); err != nil {
				log.Printf("reload: %v", err)
			}
		}
	}
}
