package mux

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	app4, app6       = netip.MustParseAddr("198.18.53.1"), netip.MustParseAddr("fd6b:91c4:2e07::1")
	tunnel4, tunnel6 = netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("fd00:99::2")
	far4, far6       = netip.MustParseAddr("10.1.0.53"), netip.MustParseAddr("fd00:1::53")
)

// build returns a packet with correct checksums.
func build(src, dst netip.Addr, proto byte, body []byte) []byte {
	var b []byte
	pseudo := uint32(0)
	if src.Is4() {
		b = make([]byte, 20, 20+len(body))
		b[0], b[8], b[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(b[2:], uint16(20+len(body)))
		copy(b[12:], src.AsSlice())
		copy(b[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(b[10:], ^fold(addBytes(0, b)))
	} else {
		b = make([]byte, 40, 40+len(body))
		b[0], b[6], b[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(b[4:], uint16(len(body)))
		copy(b[8:], src.AsSlice())
		copy(b[24:], dst.AsSlice())
	}
	if proto != protoICMP {
		pseudo = addBytes(addBytes(0, src.AsSlice()), dst.AsSlice()) + uint32(len(body)) + uint32(proto)
	}
	at := map[byte]int{protoTCP: 16, protoUDP: 6, protoICMP: 2, protoICMPv6: 2}[proto]
	body = append([]byte(nil), body...)
	binary.BigEndian.PutUint16(body[at:], ^fold(addBytes(pseudo, body)))
	return append(b, body...)
}

// A packet with a new address has to be the same as one that was built with it.
func TestReplace(t *testing.T) {
	for _, proto := range []byte{protoTCP, protoUDP, protoICMP, protoICMPv6} {
		body := make([]byte, 41) // odd
		for i := range body {
			body[i] = byte(i * 37)
		}
		body[0] = 200 // no ICMP error
		for _, six := range []bool{false, true} {
			app, inside, far := app4, tunnel4, far4
			if six {
				app, inside, far = app6, tunnel6, far6
			}
			if six == (proto == protoICMP) || !six && proto == protoICMPv6 {
				continue
			}
			p, ok := parse(build(app, far, proto, body))
			if !ok {
				t.Fatal("not parsed")
			}
			p.setSource(inside)
			if string(p.data) != string(build(inside, far, proto, body)) {
				t.Errorf("protocol %d, IPv6 %v: wrong source", proto, six)
			}
			p, _ = parse(build(far, inside, proto, body))
			p.setDestination(app)
			if string(p.data) != string(build(far, app, proto, body)) {
				t.Errorf("protocol %d, IPv6 %v: wrong destination", proto, six)
			}
		}
	}
}

// An error like "fragmentation needed" quotes the packet that caused it. Without the
// right address in there, the system does not find the connection.
func TestReplaceInError(t *testing.T) {
	quoted := func(src, dst netip.Addr, kind, proto byte) []byte {
		b := build(src, dst, protoUDP, make([]byte, 20))
		// The checksum of UDP in there stays as it was.
		copy(b[len(b)-14:], []byte{0, 0})
		return append([]byte{kind, 0, 0, 0, 0, 0, 0, 0}, b...)
	}
	for _, c := range []struct {
		proto, kind      byte
		app, inside, far netip.Addr
	}{{protoICMP, 3, app4, tunnel4, far4}, {protoICMPv6, 2, app6, tunnel6, far6}} {
		p, _ := parse(build(c.far, c.inside, c.proto, quoted(c.inside, c.far, c.kind, c.proto)))
		p.setDestination(c.app)
		if string(p.data) != string(build(c.far, c.app, c.proto, quoted(c.app, c.far, c.kind, c.proto))) {
			t.Errorf("protocol %d: wrong error to the device", c.proto)
		}
		p, _ = parse(build(c.app, c.far, c.proto, quoted(c.far, c.app, c.kind, c.proto)))
		p.setSource(c.inside)
		if string(p.data) != string(build(c.inside, c.far, c.proto, quoted(c.far, c.inside, c.kind, c.proto))) {
			t.Errorf("protocol %d: wrong error from the device", c.proto)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(build(app4, far4, protoTCP, make([]byte, 20)))
	f.Add(build(app6, far6, protoICMPv6, append([]byte{1, 0, 0, 0, 0, 0, 0, 0}, build(far6, app6, protoUDP, make([]byte, 8))...)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, ok := parse(b); ok {
			p.ports()
			p.setSource(pick(p.src, tunnel4, tunnel6))
			p.setDestination(pick(p.dst, app4, app6))
		}
	})
}
