package client

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// linuxGateway returns the router of the best default route in /proc/net/route.
func linuxGateway(table string) string {
	gateway, metric := "", 0
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || f[2] == "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		m, err2 := strconv.Atoi(f[6])
		if err != nil || err2 != nil || len(b) != 4 || gateway != "" && m >= metric {
			continue
		}
		var address [4]byte // the number is in the byte order of the computer
		binary.NativeEndian.PutUint32(address[:], binary.BigEndian.Uint32(b))
		gateway, metric = netip.AddrFrom4(address).String(), m
	}
	return gateway
}

// linuxNeighbor returns a hardware address from /proc/net/arp.
func linuxNeighbor(table, address string) string {
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Fields(line); len(f) >= 6 && f[0] == address && f[2] != "0x0" {
			return cleanMAC(f[3])
		}
	}
	return ""
}

// defaultGateway returns the router outside of tunnels and its device on macOS,
// see defaultRoute.
func defaultGateway(table []tableRoute) (gateway, device string) {
	for _, r := range table {
		if _, err := netip.ParseAddr(r.gateway); err != nil || r.destination != "default" || strings.HasPrefix(r.device, "utun") {
			continue
		}
		if !strings.Contains(r.flags, "I") {
			return r.gateway, r.device
		}
		if gateway == "" {
			gateway, device = r.gateway, r.device
		}
	}
	return gateway, device
}

// bsdNeighbor returns the hardware address from the output of arp -n on macOS.
func bsdNeighbor(line string) string {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "at" {
			return cleanMAC(f[i+1])
		}
	}
	return ""
}
