package client

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var sendARP = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")

func currentNetwork() network {
	gateway := windowsGateway()
	if !gateway.IsValid() {
		return network{}
	}
	n := network{Gateway: gateway.String()}
	address := gateway.As4()
	var mac [8]byte
	size := uint32(len(mac))
	// Asks the router, unless the system knows the answer.
	if r, _, _ := sendARP.Call(uintptr(binary.NativeEndian.Uint32(address[:])), 0, uintptr(unsafe.Pointer(&mac)), uintptr(unsafe.Pointer(&size))); r == 0 && size == 6 {
		n.MAC = cleanMAC(net.HardwareAddr(mac[:6]).String())
		n.Name = networkName(mac[:6])
	}
	return n
}

// windowsGateway returns the router of the best default route outside of tunnels.
func windowsGateway() netip.Addr {
	var tunnel winipcfg.LUID
	if adapter, err := driver.OpenAdapter(tunnelName); err == nil {
		tunnel = adapter.LUID()
		adapter.Close()
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return netip.Addr{}
	}
	var best netip.Addr
	var metric uint64
	for i := range routes {
		r := &routes[i]
		gateway := r.NextHop.Addr()
		if r.InterfaceLUID == tunnel || r.DestinationPrefix.Prefix().Bits() != 0 || !gateway.Is4() || gateway.IsUnspecified() {
			continue
		}
		if row, err := r.InterfaceLUID.Interface(); err != nil || row.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		ip, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		if m := uint64(r.Metric) + uint64(ip.Metric); !best.IsValid() || m < metric {
			best, metric = gateway, m
		}
	}
	return best
}

// networkName looks for the name that Windows shows, mostly that of the WLAN.
// Windows recognizes networks by their router, too. Unlike the functions for
// WLANs, this list needs no access to the location.
func networkName(mac []byte) string {
	const list = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\`
	for _, kind := range []string{"Unmanaged", "Managed"} {
		signatures, err := registry.OpenKey(registry.LOCAL_MACHINE, list+`Signatures\`+kind, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ := signatures.ReadSubKeyNames(-1)
		signatures.Close()
		for _, name := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, list+`Signatures\`+kind+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			router, _, _ := k.GetBinaryValue("DefaultGatewayMac")
			profile, _, _ := k.GetStringValue("ProfileGuid")
			k.Close()
			if string(router) != string(mac) {
				continue
			}
			if k, err := registry.OpenKey(registry.LOCAL_MACHINE, list+`Profiles\`+profile, registry.QUERY_VALUE); err == nil {
				text, _, _ := k.GetStringValue("ProfileName")
				k.Close()
				if text != "" {
					return text
				}
			}
		}
	}
	return ""
}
