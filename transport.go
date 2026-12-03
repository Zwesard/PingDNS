package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// queryUDP шлёт один запрос по UDP и возвращает ответ и время.
func queryUDP(ctx context.Context, addr string, pkt []byte, id uint16, timeout time.Duration) (*Msg, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	deadline := time.Now().Add(timeout)
	c.SetDeadline(deadline)
	t0 := time.Now()
	if _, err = c.Write(pkt); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, 0, err
		}
		m, perr := parseMsg(buf[:n])
		if perr != nil || m.ID != id {
			continue
		}
		return m, time.Since(t0), nil
	}
}

// Enc — результат проверки шифрованного канала (DoT / DoH).
type Enc struct {
	OK      bool    `json:"ok"`
	FirstMs float64 `json:"firstMs"`        // новое соединение + запрос
	WarmMs  float64 `json:"warmMs"`         // запрос по уже открытому соединению
	SPKI    string  `json:"spki,omitempty"` // SHA-256 от SPKI сертификата, Base64 (для поля «Сигнатура SPKI»)
	Err     string  `json:"err,omitempty"`

	Dom map[string]DomAns `json:"-"` // ответы по проверочным сайтам, полученные по шифрованному каналу
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// tlsRoots — дополнительные корневые сертификаты; задаётся только в тестах.
var tlsRoots *x509.CertPool

// spkiPin — хэш SPKI в том виде, как его ждут роутеры и HPKP: base64(sha256(DER SubjectPublicKeyInfo)).
func spkiPin(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(h[:])
}

func toDom(m *Msg) DomAns {
	a := DomAns{Got: true, RCode: m.RCode}
	for _, ip := range m.IPs {
		a.IPs = append(a.IPs, ip.String())
	}
	return a
}

func testDoT(ctx context.Context, ip, host string, port int, timeout time.Duration) Enc {
	if ctx.Err() != nil {
		return Enc{Err: "отменено"}
	}
	if host == "" {
		host = ip
	}
	t0 := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: tlsRoots})
	if err != nil {
		return Enc{Err: shortErr(err)}
	}
	defer conn.Close()
	e := Enc{Dom: map[string]DomAns{}}
	if st := conn.ConnectionState(); len(st.PeerCertificates) > 0 {
		e.SPKI = spkiPin(st.PeerCertificates[0])
	}
	ask := func(name string) (*Msg, error) {
		id, pkt := buildQuery(name, TypeA, false)
		conn.SetDeadline(time.Now().Add(timeout))
		out := binary.BigEndian.AppendUint16(nil, uint16(len(pkt)))
		if _, err := conn.Write(append(out, pkt...)); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		resp := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
		m, err := parseMsg(resp)
		if err != nil || m.ID != id {
			return nil, errors.New("неверный ответ")
		}
		return m, nil
	}
	if _, err := ask("example.com"); err != nil {
		e.Err = shortErr(err)
		return e
	}
	first := time.Since(t0)
	t1 := time.Now()
	if _, err := ask("example.com"); err != nil {
		e.Err = shortErr(err)
		return e
	}
	e.OK, e.FirstMs, e.WarmMs = true, ms(first), ms(time.Since(t1))
	for _, dom := range blockProbe { // те же сайты, что и по UDP — чтобы сравнить ответы
		if m, err := ask(dom); err == nil {
			e.Dom[dom] = toDom(m)
		}
	}
	return e
}

func testDoH(ctx context.Context, ip, rawURL string, timeout time.Duration) Enc {
	if ctx.Err() != nil {
		return Enc{Err: "отменено"}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return Enc{Err: "плохой URL"}
	}
	d := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig:     &tls.Config{RootCAs: tlsRoots},
		DialContext: func(c context.Context, network, a string) (net.Conn, error) {
			if h, _, _ := net.SplitHostPort(a); h == u.Hostname() {
				if conn, err := d.DialContext(c, "tcp", net.JoinHostPort(ip, "443")); err == nil {
					return conn, nil
				}
			}
			return d.DialContext(c, network, a)
		},
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: timeout}
	e := Enc{Dom: map[string]DomAns{}}
	ask := func(name string) (*Msg, error) {
		id, pkt := buildQuery(name, TypeA, false)
		req, _ := http.NewRequestWithContext(ctx, "POST", rawURL, bytes.NewReader(pkt))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := cl.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if e.SPKI == "" && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			e.SPKI = spkiPin(resp.TLS.PeerCertificates[0])
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		m, err := parseMsg(body)
		if err != nil || m.ID != id {
			return nil, errors.New("неверный ответ")
		}
		return m, nil
	}
	t0 := time.Now()
	if _, err := ask("example.com"); err != nil {
		e.Err = shortErr(err)
		return e
	}
	first := time.Since(t0)
	t1 := time.Now()
	if _, err := ask("example.com"); err != nil {
		e.Err = shortErr(err)
		return e
	}
	e.OK, e.FirstMs, e.WarmMs = true, ms(first), ms(time.Since(t1))
	for _, dom := range blockProbe {
		if m, err := ask(dom); err == nil {
			e.Dom[dom] = toDom(m)
		}
	}
	return e
}

func shortErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "таймаут"
	}
	s := err.Error()
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}
