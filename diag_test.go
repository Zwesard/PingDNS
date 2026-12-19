package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// startTLSMid — TLS-сервер, который может оборвать соединение (RST) вместо рукопожатия, как это делает DPI.
func startTLSMid(t *testing.T, cert tls.Certificate, reset func(hello []byte) bool) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				c.SetReadDeadline(time.Time{})
				if reset != nil && reset(buf[:n]) {
					if tc, ok := c.(*net.TCPConn); ok {
						tc.SetLinger(0) // закрытие с RST
					}
					return
				}
				tc := tls.Server(&replayConn{c, io.MultiReader(bytes.NewReader(buf[:n]), c)}, &tls.Config{Certificates: []tls.Certificate{cert}})
				if tc.Handshake() == nil {
					io.Copy(io.Discard, tc)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestClassifyErr(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, "ok"},
		{&net.OpError{Op: "dial", Err: timeoutErr{}}, "timeout"},
		{io.EOF, "eof"},
		{io.ErrUnexpectedEOF, "eof"},
		{errors.New("read tcp 1.2.3.4:5->6.7.8.9:443: read: connection reset by peer"), "reset"},
		{errors.New("wsarecv: An existing connection was forcibly closed by the remote host."), "reset"},
		{errors.New("dial tcp 1.2.3.4:443: connect: connection refused"), "refused"},
		{errors.New("dial tcp: connectex: No connection could be made because the target machine actively refused it."), "refused"},
		{x509.HostnameError{}, "cert"},
		{x509.UnknownAuthorityError{}, "cert"},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, "cert"},
		{errors.New("remote error: tls: unrecognized name"), "alert"},
		{errors.New("connect: network is unreachable"), "unreach"},
		{errors.New("что-то странное"), "other"},
	}
	for _, c := range cases {
		if got := classifyErr(c.err); got != c.want {
			t.Errorf("%v → %q, ожидали %q", c.err, got, c.want)
		}
	}
}

func TestDiagVerdicts(t *testing.T) {
	names := []string{"ok.test", "dnsspoof.test", "nxd.test", "bogon.test", "cdn.test", "sni.test", "tlsblock.test", "noref.test", "dnsip.test"}
	cert, _, pool := selfSignedFor(t, names...)
	tlsRoots = pool
	t.Cleanup(func() { tlsRoots = nil })
	stubCert, _, _ := selfSignedFor(t, "stub.local") // «страница-заглушка» провайдера (сертификат не тот)
	mitmCert, _, _ := selfSignedFor(t, "other.test") // перехват: сертификат от другого имени, не из доверенных
	real := startTLSMid(t, cert, nil)                // нормальный сервер
	stub := startTLSMid(t, stubCert, nil)            // заглушка провайдера
	sniBlock := startTLSMid(t, cert, func(h []byte) bool { return bytes.Contains(h, []byte("sni.test")) })
	tlsBlock := startTLSMid(t, cert, func([]byte) bool { return true }) // обрывает любое рукопожатие
	mitm := startTLSMid(t, mitmCert, nil)
	routes := map[string]string{
		"203.0.113.10": real, "203.0.113.11": real, "203.0.113.66": stub, "203.0.113.20": sniBlock,
		"203.0.113.30": tlsBlock, "203.0.113.40": mitm, "203.0.113.50": "127.0.0.1:1", // порт закрыт: отказ
		// 203.0.113.60 нет в маршрутах: соединение «молчит» (таймаут)
	}
	sys := map[string][]string{
		"ok.test": {"203.0.113.10"}, "dnsspoof.test": {"203.0.113.66"}, "bogon.test": {"0.0.0.0"}, "cdn.test": {"203.0.113.11"},
		"sni.test": {"203.0.113.20"}, "ip.test": {"203.0.113.50"}, "hole.test": {"203.0.113.60"}, "tlsblock.test": {"203.0.113.30"},
		"cert.test": {"203.0.113.40"}, "noref.test": {"203.0.113.10"}, "noref2.test": {"0.0.0.0"}, "dnsip.test": {"203.0.113.66"},
		// nxd.test — нет в sys: «нет такого домена»
	}
	ref := map[string][]string{
		"ok.test": {"203.0.113.10"}, "dnsspoof.test": {"203.0.113.10"}, "nxd.test": {"203.0.113.10"}, "bogon.test": {"203.0.113.10"},
		"cdn.test": {"203.0.113.10"}, "sni.test": {"203.0.113.20"}, "ip.test": {"203.0.113.50"}, "hole.test": {"203.0.113.60"},
		"tlsblock.test": {"203.0.113.30"}, "cert.test": {"203.0.113.40"}, "dnsip.test": {"203.0.113.50"},
	}
	d := &Diag{Port: "443", Benign: "example.com",
		SysLookup: func(_ context.Context, name string) ([]string, error) {
			if ips, ok := sys[name]; ok {
				return ips, nil
			}
			return nil, errors.New("нет такого домена")
		},
		RefLookup: func(_ context.Context, name string) ([]string, string, error) {
			if ips, ok := ref[name]; ok {
				return ips, "тест · DoH", nil
			}
			return nil, "", errors.New("нет эталонного канала")
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			target, ok := routes[host]
			if !ok {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}
			}
			nd := net.Dialer{Timeout: 2 * time.Second}
			return nd.DialContext(ctx, network, target)
		},
	}
	want := map[string]string{
		"ok.test": "ok", "dnsspoof.test": "dns", "nxd.test": "dns", "bogon.test": "dns", "cdn.test": "ok",
		"sni.test": "sni", "ip.test": "ip", "hole.test": "ip", "tlsblock.test": "tls", "cert.test": "cert",
		"noref.test": "ok", "noref2.test": "noref", "dnsip.test": "ip",
	}
	for dom, verdict := range want {
		r := d.check(context.Background(), dom)
		if r.Verdict != verdict {
			t.Errorf("%s: вердикт %q, ожидали %q (tcp=%s tls=%s benign=%s) %s", dom, r.Verdict, verdict, r.TCP, r.TLS, r.TLSBenign, r.Detail)
		}
		if r.Detail == "" {
			t.Errorf("%s: нет пояснения", dom)
		}
	}
	// подробности, по которым пользователь поймёт причину
	if r := d.check(context.Background(), "hole.test"); r.TCP != "timeout" {
		t.Errorf("hole: tcp=%s", r.TCP)
	}
	if r := d.check(context.Background(), "ip.test"); r.TCP != "refused" {
		t.Errorf("ip: tcp=%s", r.TCP)
	}
	if r := d.check(context.Background(), "sni.test"); r.TCP != "ok" || (r.TLSBenign != "ok" && r.TLSBenign != "alert") || r.TLS == "ok" {
		t.Errorf("sni: tcp=%s tls=%s benign=%s", r.TCP, r.TLS, r.TLSBenign)
	}
	if r := d.check(context.Background(), "dnsip.test"); !strings.Contains(r.Detail, "чужой ответ") {
		t.Errorf("dnsip: %s", r.Detail)
	}
	if r := d.check(context.Background(), "nxd.test"); r.SysErr == "" || len(r.RefIPs) == 0 {
		t.Errorf("nxd: %+v", r)
	}
}

func TestNormDiagDomains(t *testing.T) {
	got, err := normDiagDomains([]string{" https://WWW.Example.com/path?q=1 ", "example.com", "rutracker.org:443", "", "a-b.c.org."})
	if err != nil || fmt.Sprint(got) != "[example.com rutracker.org a-b.c.org]" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{{}, {"", " "}, {"localhost"}, {"bad domain.com"}, {"exa_mple!.com"}, make([]string, 0)} {
		if _, err := normDiagDomains(bad); err == nil {
			t.Errorf("должно отклоняться: %q", bad)
		}
	}
	many := make([]string, 41)
	for i := range many {
		many[i] = fmt.Sprintf("site%d.example.com", i)
	}
	if _, err := normDiagDomains(many); err == nil {
		t.Error("41 сайт — слишком много")
	}
}

func TestRunDiagFlow(t *testing.T) {
	a := &App{}
	d := &Diag{Port: "443", Benign: "example.com",
		SysLookup: func(_ context.Context, name string) ([]string, error) { return nil, errors.New("x") },
		RefLookup: func(_ context.Context, name string) ([]string, string, error) { return nil, "", errors.New("x") },
	}
	if err := a.RunDiag(d, []string{"a.test", "b.test", "c.test"}); err != nil {
		t.Fatal(err)
	}
	if err := a.RunDiag(d, []string{"z.test"}); err == nil {
		t.Fatal("вторая проверка во время первой должна отклоняться")
	}
	end := time.Now().Add(5 * time.Second)
	var st DiagState
	for time.Now().Before(end) {
		if st = a.diagState(); !st.Running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.Running || st.Done != 3 || st.Total != 3 {
		t.Fatalf("%+v", st)
	}
	for _, r := range st.Results {
		if r.Status != "done" || r.Verdict != "noref" {
			t.Fatalf("%+v", r)
		}
	}
}

func TestDiagMeasuresTime(t *testing.T) {
	d := &Diag{Port: "443", Benign: "example.com",
		SysLookup: func(context.Context, string) ([]string, error) {
			time.Sleep(20 * time.Millisecond)
			return nil, errors.New("x")
		},
		RefLookup: func(context.Context, string) ([]string, string, error) { return nil, "", errors.New("x") },
	}
	if r := d.check(context.Background(), "a.test"); r.Ms < 15 {
		t.Fatalf("время проверки не записано: %v мс", r.Ms)
	}
}
