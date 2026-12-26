// Command lan is a helper for test/lan.sh.
//
//	lan listen PORT...      accepts connections
//	lan dial HOST:PORT      fails if there is no connection
//	lan allow PROFILE       allows the local network like the user interface
//	lan block PROFILE       and blocks it again
//	lan forward ADDRESS SERVER DIR
//	                        passes on the ports of a VPN server. UDP is blocked
//	                        while DIR has the file "block". The file "reset"
//	                        ends all TCP connections.
package main

import (
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/ipc"
)

func main() {
	log.SetFlags(0)
	switch command, args := os.Args[1], os.Args[2:]; command {
	case "listen":
		for _, port := range args {
			l, err := net.Listen("tcp", ":"+port)
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				for {
					if c, err := l.Accept(); err == nil {
						c.Close()
					}
				}
			}()
		}
		select {}
	case "dial":
		if _, err := net.DialTimeout("tcp", args[0], 3*time.Second); err != nil {
			log.Fatal(err)
		}
	case "allow", "block":
		if _, err := ipc.Call(&ipc.Request{Command: ipc.CmdLocal, Name: args[0], Allow: command == "allow"}); err != nil {
			log.Fatal(err)
		}
	case "forward":
		forward(args[0], args[1], args[2])
	default:
		log.Fatalf("unknown command %q", command)
	}
}

func forward(address, host, dir string) {
	blocked := func() bool { _, err := os.Stat(filepath.Join(dir, "block")); return err == nil }
	for _, port := range []string{"51820", "51821"} {
		l, err := net.ListenPacket("udp4", net.JoinHostPort(address, port))
		if err != nil {
			log.Fatal(err)
		}
		go forwardUDP(l.(*net.UDPConn), net.JoinHostPort(host, port), blocked)
	}
	l, err := net.Listen("tcp4", net.JoinHostPort(address, "8443"))
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	var open []net.Conn
	go func() {
		for ; ; time.Sleep(200 * time.Millisecond) {
			if os.Remove(filepath.Join(dir, "reset")) != nil {
				continue
			}
			mu.Lock()
			for _, c := range open {
				c.Close()
			}
			open = nil
			mu.Unlock()
		}
	}()
	for {
		in, err := l.Accept()
		if err != nil {
			continue
		}
		out, err := net.Dial("tcp4", net.JoinHostPort(host, "8443"))
		if err != nil {
			in.Close()
			continue
		}
		mu.Lock()
		open = append(open, in, out)
		mu.Unlock()
		go func() { io.Copy(in, out); in.Close() }()
		go func() { io.Copy(out, in); out.Close() }()
	}
}

func forwardUDP(l *net.UDPConn, server string, blocked func() bool) {
	clients := map[netip.AddrPort]net.Conn{}
	packet := make([]byte, 1<<16)
	for {
		n, from, err := l.ReadFromUDPAddrPort(packet)
		if err != nil || blocked() {
			continue
		}
		c := clients[from]
		if c == nil {
			if c, err = net.Dial("udp4", server); err != nil {
				continue
			}
			clients[from] = c
			go func() {
				answer := make([]byte, 1<<16)
				for {
					if n, err := c.Read(answer); err == nil && !blocked() {
						l.WriteToUDPAddrPort(answer[:n], from)
					}
				}
			}()
		}
		c.Write(packet[:n])
	}
}
