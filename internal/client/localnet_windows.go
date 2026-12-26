package client

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	_ "golang.zx2c4.com/wireguard/windows/tunnel/firewall"
)

// The code of the official client blocks everything outside of a full tunnel
// and has no setting for exceptions. The functions here add filters for the
// local network to its own set of filters. If that fails, the local network
// stays blocked and nothing leaks.

// localNetworks are the private addresses. Addresses of the local network from
// the Internet stay blocked: anyone who runs a network can call any address
// local. Multicast stays blocked, because Windows also asks for names there.
var localNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// localWeight is above the rule that blocks everything (0) and below the one
// that blocks other DNS servers (14).
const localWeight = 10

// wfpSession is set once the filters of the official client are in place.
// Only its session can add to them.
//
//go:linkname wfpSession golang.zx2c4.com/wireguard/windows/tunnel/firewall.wfpSession
var wfpSession uintptr

// watchLocalNetwork allows the local network while the file exists.
func watchLocalNetwork(file string) {
	for wfpSession == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	var filters []uint64
	for ; ; time.Sleep(500 * time.Millisecond) {
		_, err := os.Stat(file)
		if allow := err == nil; allow == (filters != nil) {
			continue
		} else if allow {
			filters, err = permitLocalNetwork(wfpSession)
			if err != nil {
				log.Printf("Allowing the local network: %v", err)
				time.Sleep(5 * time.Second)
				continue
			}
			log.Print("The local network is allowed")
		} else {
			removeFilters(wfpSession, filters)
			filters = nil
			log.Print("The local network is blocked")
		}
	}
}

// These types are from fwpmtypes.h and fwptypes.h.
type (
	fwpByteBlob struct {
		size uint32
		data *byte
	}
	fwpValue struct { // also FWP_CONDITION_VALUE0
		kind  uint32
		value uintptr
	}
	fwpV4AddrAndMask struct{ addr, mask uint32 }
	fwpV6AddrAndMask struct {
		addr   [16]byte
		length uint8
	}
	fwpmDisplayData struct{ name, description *uint16 }
	fwpmSubLayer    struct {
		key          windows.GUID
		display      fwpmDisplayData
		flags        uint32
		provider     *windows.GUID
		providerData fwpByteBlob
		weight       uint16
	}
	fwpmCondition struct {
		field     windows.GUID
		matchType uint32
		value     fwpValue
	}
	fwpmFilter struct {
		key            windows.GUID
		display        fwpmDisplayData
		flags          uint32
		provider       *windows.GUID
		providerData   fwpByteBlob
		layer          windows.GUID
		subLayer       windows.GUID
		weight         fwpValue
		conditionCount uint32
		conditions     *fwpmCondition
		action         struct {
			kind   uint32
			filter windows.GUID
		}
		providerContext [2]uint64
		reserved        *windows.GUID
		id              uint64
		effectiveWeight fwpValue
	}
)

const (
	fwpUint8        = 1
	fwpV4AddrMask   = 0x100
	fwpV6AddrMask   = 0x101
	fwpActionPermit = 0x1002
)

var (
	remoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	connectV4     = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	acceptV4      = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	connectV6     = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	acceptV6      = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	fwpuclnt               = windows.NewLazySystemDLL("fwpuclnt.dll")
	subLayerCreateEnum     = fwpuclnt.NewProc("FwpmSubLayerCreateEnumHandle0")
	subLayerEnum           = fwpuclnt.NewProc("FwpmSubLayerEnum0")
	subLayerDestroyEnum    = fwpuclnt.NewProc("FwpmSubLayerDestroyEnumHandle0")
	fwpmFreeMemory         = fwpuclnt.NewProc("FwpmFreeMemory0")
	filterAdd              = fwpuclnt.NewProc("FwpmFilterAdd0")
	filterDelete           = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	errNoWireGuardSubLayer = errors.New("the filters of WireGuard are missing")
)

// call calls a function that returns an error code.
func call(proc *windows.LazyProc, args ...uintptr) error {
	if code, _, _ := proc.Call(args...); code != 0 {
		return fmt.Errorf("%s: %w", proc.Name, windows.Errno(code))
	}
	return nil
}

func permitLocalNetwork(session uintptr) ([]uint64, error) {
	subLayers, err := wireGuardSubLayers(session)
	if err != nil {
		return nil, err
	}
	err = errNoWireGuardSubLayer
	for _, subLayer := range subLayers {
		// The official client may be running as well. Its filters belong to
		// another session, so adding to them fails.
		var filters []uint64
		if filters, err = addLocalFilters(session, subLayer); err == nil {
			return filters, nil
		}
	}
	return nil, err
}

func wireGuardSubLayers(session uintptr) (keys []windows.GUID, err error) {
	var enum uintptr
	if err := call(subLayerCreateEnum, session, 0, uintptr(unsafe.Pointer(&enum))); err != nil {
		return nil, err
	}
	defer call(subLayerDestroyEnum, session, enum)
	var entries **fwpmSubLayer
	var count uint32
	if err := call(subLayerEnum, session, enum, 1000, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count))); err != nil {
		return nil, err
	}
	defer fwpmFreeMemory.Call(uintptr(unsafe.Pointer(&entries)))
	for _, s := range unsafe.Slice(entries, count) {
		if windows.UTF16PtrToString(s.display.name) == "WireGuard filters" {
			keys = append(keys, s.key)
		}
	}
	return keys, nil
}

func addLocalFilters(session uintptr, subLayer windows.GUID) (filters []uint64, err error) {
	defer func() {
		if err != nil {
			removeFilters(session, filters)
			filters = nil
		}
	}()
	name, err := windows.UTF16PtrFromString("DualGuard: permit the local network")
	if err != nil {
		return nil, err
	}
	// Several conditions on the same field are alternatives.
	var v4, v6 []fwpmCondition
	var pins runtime.Pinner
	defer pins.Unpin()
	for _, network := range localNetworks {
		if network.Addr().Is4() {
			a := network.Addr().As4()
			value := &fwpV4AddrAndMask{
				addr: uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]),
				mask: ^uint32(0) << (32 - network.Bits()),
			}
			pins.Pin(value)
			v4 = append(v4, fwpmCondition{field: remoteAddress, value: fwpValue{fwpV4AddrMask, uintptr(unsafe.Pointer(value))}})
		} else {
			value := &fwpV6AddrAndMask{addr: network.Addr().As16(), length: uint8(network.Bits())}
			pins.Pin(value)
			v6 = append(v6, fwpmCondition{field: remoteAddress, value: fwpValue{fwpV6AddrMask, uintptr(unsafe.Pointer(value))}})
		}
	}
	for _, rule := range []struct {
		layer      windows.GUID
		conditions []fwpmCondition
	}{{connectV4, v4}, {acceptV4, v4}, {connectV6, v6}, {acceptV6, v6}} {
		filter := fwpmFilter{
			display: fwpmDisplayData{name: name}, layer: rule.layer, subLayer: subLayer,
			weight:         fwpValue{fwpUint8, localWeight},
			conditionCount: uint32(len(rule.conditions)), conditions: &rule.conditions[0],
		}
		filter.action.kind = fwpActionPermit
		var id uint64
		if err := call(filterAdd, session, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id))); err != nil {
			return filters, err
		}
		filters = append(filters, id)
	}
	return filters, nil
}

func removeFilters(session uintptr, filters []uint64) {
	for _, id := range filters {
		if err := call(filterDelete, session, uintptr(id)); err != nil {
			log.Printf("Removing a filter: %v", err)
		}
	}
}
