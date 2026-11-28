package main

import (
	"bytes"
	"context"
	"crypto/tls"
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
	FirstMs float64 `json:"firstMs"` // новое соединение + запрос
	WarmMs  float64 `json:"warmMs"`  // запрос по уже открытому соединению
	Err     string  `json:"err,omitempty"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func testDoT(ctx context.Context, ip, host string, port int, timeout time.Duration) Enc {
	if ctx.Err() != nil {
		return Enc{Err: "отменено"}
	}
	if host == "" {
		host = ip
	}
	t0 := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return Enc{Err: shortErr(err)}
	}
	defer conn.Close()
	one := func() error {
		id, pkt := buildQuery("example.com", TypeA, false)
		conn.SetDeadline(time.Now().Add(timeout))
		out := binary.BigEndian.AppendUint16(nil, uint16(len(pkt)))
		if _, err := conn.Write(append(out, pkt...)); err != nil {
			return err
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		resp := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, resp); err != nil {
			return err
		}
		m, err := parseMsg(resp)
		if err != nil || m.ID != id {
			return errors.New("неверный ответ")
		}
		return nil
	}
	if err := one(); err != nil {
		return Enc{Err: shortErr(err)}
	}
	first := time.Since(t0)
	t1 := time.Now()
	if err := one(); err != nil {
		return Enc{Err: shortErr(err)}
	}
	return Enc{OK: true, FirstMs: ms(first), WarmMs: ms(time.Since(t1))}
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
	one := func() error {
		id, pkt := buildQuery("example.com", TypeA, false)
		req, _ := http.NewRequestWithContext(ctx, "POST", rawURL, bytes.NewReader(pkt))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := cl.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		m, err := parseMsg(body)
		if err != nil || m.ID != id {
			return errors.New("неверный ответ")
		}
		return nil
	}
	t0 := time.Now()
	if err := one(); err != nil {
		return Enc{Err: shortErr(err)}
	}
	first := time.Since(t0)
	t1 := time.Now()
	if err := one(); err != nil {
		return Enc{Err: shortErr(err)}
	}
	return Enc{OK: true, FirstMs: ms(first), WarmMs: ms(time.Since(t1))}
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
