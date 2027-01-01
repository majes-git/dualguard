package mux

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// packet is an IP packet with the positions of its parts.
type packet struct {
	data     []byte
	src, dst netip.Addr
	proto    byte
	payload  int  // offset of the transport header
	first    bool // not a later fragment, so there is a transport header
}

// parse returns false for everything that is no complete IP packet.
func parse(b []byte) (p packet, ok bool) {
	p = packet{data: b, first: true}
	if len(b) < 1 {
		return p, false
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p, false
		}
		p.payload = int(b[0]&15) * 4
		p.src, _ = netip.AddrFromSlice(b[12:16])
		p.dst, _ = netip.AddrFromSlice(b[16:20])
		p.proto = b[9]
		p.first = binary.BigEndian.Uint16(b[6:])&0x1fff == 0
		return p, p.payload >= 20 && p.payload <= len(b)
	case 6:
		if len(b) < 40 {
			return p, false
		}
		p.src, _ = netip.AddrFromSlice(b[8:24])
		p.dst, _ = netip.AddrFromSlice(b[24:40])
		p.proto, p.payload = b[6], 40
		for {
			var size int
			switch p.proto {
			case 0, 43, 60: // hop-by-hop, routing, and destination options
				if p.payload+2 > len(b) {
					return p, false
				}
				size = 8 + int(b[p.payload+1])*8
			case 44: // fragment
				size = 8
				if p.payload+size > len(b) {
					return p, false
				}
				if binary.BigEndian.Uint16(b[p.payload+2:])&^7 != 0 {
					p.first = false
				}
			default:
				return p, true
			}
			if p.payload+size > len(b) {
				return p, false
			}
			p.proto = b[p.payload]
			p.payload += size
			if !p.first {
				return p, true
			}
		}
	}
	return p, false
}

// ports returns 0 for protocols without ports.
func (p *packet) ports() (src, dst uint16) {
	if !p.first || p.proto != protoTCP && p.proto != protoUDP || len(p.data) < p.payload+4 {
		return 0, 0
	}
	return binary.BigEndian.Uint16(p.data[p.payload:]), binary.BigEndian.Uint16(p.data[p.payload+2:])
}

// setSource and setDestination change an address and everything that depends on it.
func (p *packet) setSource(a netip.Addr)      { p.replace(a, true) }
func (p *packet) setDestination(a netip.Addr) { p.replace(a, false) }

func (p *packet) replace(to netip.Addr, source bool) {
	from := p.dst
	if source {
		from = p.src
	}
	if from == to || from.Is4() != to.Is4() {
		return
	}
	p.writeAddr(to, source)
	if source {
		p.src = to
	} else {
		p.dst = to
	}
	if !p.first {
		return // the checksum is in the first fragment
	}
	if p.icmpError() {
		// The message quotes a packet in the other direction.
		if inner, ok := parse(p.data[p.payload+8:]); ok {
			if old := inner.src; !source && old == from {
				inner.writeAddr(to, true)
			} else if source && inner.dst == from {
				inner.writeAddr(to, false)
			}
		}
		p.resumICMP()
		return
	}
	offset := -1
	switch p.proto {
	case protoTCP:
		offset = 16
	case protoUDP:
		offset = 6
	case protoICMPv6:
		offset = 2
	}
	if offset < 0 || len(p.data) < p.payload+offset+2 {
		return
	}
	sum := p.data[p.payload+offset:]
	if p.proto == protoUDP && binary.BigEndian.Uint16(sum) == 0 {
		return // IPv4 without a checksum
	}
	adjust(sum, from, to)
	if p.proto == protoUDP && binary.BigEndian.Uint16(sum) == 0 {
		binary.BigEndian.PutUint16(sum, 0xffff)
	}
}

// writeAddr keeps the checksum of the IPv4 header right.
func (p *packet) writeAddr(to netip.Addr, source bool) {
	from, at4, at6 := p.dst, 16, 24
	if source {
		from, at4, at6 = p.src, 12, 8
	}
	if to.Is4() {
		copy(p.data[at4:], to.AsSlice())
		adjust(p.data[10:], from, to)
	} else {
		copy(p.data[at6:], to.AsSlice())
	}
}

func (p *packet) icmpError() bool {
	if len(p.data) < p.payload+8 {
		return false
	}
	kind := p.data[p.payload]
	switch p.proto {
	case protoICMP:
		return kind == 3 || kind == 11 || kind == 12
	case protoICMPv6:
		return kind < 128
	}
	return false
}

// resumICMP computes the checksum again, because it covers the quoted packet.
func (p *packet) resumICMP() {
	body := p.data[p.payload:]
	body[2], body[3] = 0, 0
	sum := uint32(0)
	if p.proto == protoICMPv6 {
		sum = addBytes(addBytes(sum, p.src.AsSlice()), p.dst.AsSlice())
		sum += uint32(len(body)) + protoICMPv6
	}
	binary.BigEndian.PutUint16(body[2:], ^fold(addBytes(sum, body)))
}

func addBytes(sum uint32, b []byte) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}

// adjust updates a checksum after an address has changed (RFC 1624).
func adjust(sum []byte, from, to netip.Addr) {
	s := uint32(^binary.BigEndian.Uint16(sum))
	for b := from.AsSlice(); len(b) > 0; b = b[2:] {
		s += uint32(^binary.BigEndian.Uint16(b))
	}
	binary.BigEndian.PutUint16(sum, ^fold(addBytes(s, to.AsSlice())))
}
