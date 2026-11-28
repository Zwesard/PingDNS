package main

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"strings"
)

const (
	TypeA   = 1
	TypeTXT = 16
)

// Msg — разобранный DNS-ответ (нам нужны только флаги и A-записи).
type Msg struct {
	ID      uint16
	Flags   uint16
	RCode   int
	AD      bool
	TC      bool
	ANCount int
	IPs     []net.IP
}

func randLabel() string {
	const hexd = "0123456789abcdef"
	b := make([]byte, 10)
	for i := range b {
		b[i] = hexd[rand.Intn(16)]
	}
	return "pd" + string(b)
}

// buildQuery собирает запрос с EDNS0. dnssec=true добавляет бит DO и AD.
func buildQuery(name string, qtype uint16, dnssec bool) (uint16, []byte) {
	id := uint16(rand.Intn(65536))
	flags := uint16(0x0100) // RD
	if dnssec {
		flags |= 0x0020 // AD
	}
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], 1)  // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1) // ARCOUNT (OPT)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1) // IN
	// OPT RR: root, type 41, payload 1232, ext-rcode/version 0, flags
	var do uint16
	if dnssec {
		do = 0x8000
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 41)
	b = binary.BigEndian.AppendUint16(b, 1232)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, do)
	b = binary.BigEndian.AppendUint16(b, 0)
	return id, b
}

var errShort = errors.New("короткий пакет")

func skipName(p []byte, off int) (int, error) {
	for {
		if off >= len(p) {
			return 0, errShort
		}
		l := int(p[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		default:
			off += l + 1
		}
	}
}

// parseMsg разбирает ответ; ok=false, если это не ответ или битый пакет.
func parseMsg(p []byte) (*Msg, error) {
	if len(p) < 12 {
		return nil, errShort
	}
	m := &Msg{ID: binary.BigEndian.Uint16(p), Flags: binary.BigEndian.Uint16(p[2:])}
	if m.Flags&0x8000 == 0 {
		return nil, errors.New("это не ответ")
	}
	m.RCode = int(m.Flags & 0xF)
	m.AD = m.Flags&0x0020 != 0
	m.TC = m.Flags&0x0200 != 0
	qd := int(binary.BigEndian.Uint16(p[4:]))
	an := int(binary.BigEndian.Uint16(p[6:]))
	m.ANCount = an
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(p, off); err != nil {
			return m, nil
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off, err = skipName(p, off); err != nil || off+10 > len(p) {
			return m, nil
		}
		typ := binary.BigEndian.Uint16(p[off:])
		rdl := int(binary.BigEndian.Uint16(p[off+8:]))
		off += 10
		if off+rdl > len(p) {
			return m, nil
		}
		if typ == TypeA && rdl == 4 {
			m.IPs = append(m.IPs, net.IP(append([]byte(nil), p[off:off+4]...)))
		}
		off += rdl
	}
	return m, nil
}

// parseQuestion нужен тестовому DNS-серверу.
func parseQuestion(p []byte) (string, uint16, int) {
	off := 12
	var parts []string
	for off < len(p) && p[off] != 0 {
		l := int(p[off])
		if off+1+l > len(p) {
			return "", 0, 0
		}
		parts = append(parts, string(p[off+1:off+1+l]))
		off += l + 1
	}
	off++
	if off+4 > len(p) {
		return "", 0, 0
	}
	return strings.Join(parts, "."), binary.BigEndian.Uint16(p[off:]), off + 4
}

func isBogon(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
		(ip.To4() != nil && (ip.To4()[0] == 100 && ip.To4()[1]&0xC0 == 64 || ip.To4()[0] == 0 || ip.To4()[0] >= 240))
}
