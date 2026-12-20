package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// живой ClientHello от настоящего crypto/tls
func realHello(t *testing.T, sni string) []byte {
	t.Helper()
	cl, sv := net.Pipe()
	defer cl.Close()
	defer sv.Close()
	go func() {
		tc := tls.Client(cl, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		tc.Handshake()
	}()
	buf := make([]byte, 8192)
	n, err := sv.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestSniSplit(t *testing.T) {
	h := realHello(t, "blocked.example.org")
	i := sniSplit(h)
	pos := bytes.Index(h, []byte("blocked.example.org"))
	if pos < 0 || i <= pos || i >= pos+len("blocked.example.org") {
		t.Fatalf("разрез %d не внутри имени (имя с %d до %d)", i, pos, pos+19)
	}
	// обрезанные и испорченные данные не должны ни паниковать, ни давать выход за границы
	for n := 0; n <= len(h); n++ {
		if j := sniSplit(h[:n]); j < 0 || j >= max(n, 1) && j != 0 {
			t.Fatalf("длина %d: разрез %d", n, j)
		}
	}
	for _, bad := range [][]byte{nil, {}, {0x16}, bytes.Repeat([]byte{0xff}, 100), {0x17, 3, 3, 0, 5, 1, 0, 0, 1, 0}} {
		if sniSplit(bad) != 0 {
			t.Errorf("мусор %v должен давать 0", bad)
		}
	}
	// без SNI (адрес вместо имени)
	if j := sniSplit(realHello(t, "")); j != 0 {
		t.Errorf("без SNI разреза быть не должно, получили %d", j)
	}
}

func TestFragConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	fc := &fragConn{Conn: a, at: func([]byte) int { return 3 }, pause: time.Millisecond}
	got := make(chan []int, 1)
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	go func() {
		var sizes []int
		buf := make([]byte, 100)
		for i := 0; i < 3; i++ {
			n, err := b.Read(buf)
			if err != nil {
				break
			}
			sizes = append(sizes, n)
		}
		got <- sizes
	}()
	for _, p := range []string{"abcdefgh", "xy"} {
		if n, err := fc.Write([]byte(p)); err != nil || n != len(p) {
			t.Fatal(n, err)
		}
	}
	var s []int
	select {
	case s = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("тест завис")
	}
	if len(s) != 3 || s[0] != 3 || s[1] != 5 || s[2] != 2 {
		t.Fatalf("части: %v, ждали [3 5 2]: первая запись режется, вторая нет", s)
	}
	// разрез вне границ — одна запись целиком
	a2, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	go io.Copy(io.Discard, b2)
	fc2 := &fragConn{Conn: a2, at: func(b []byte) int { return len(b) }}
	if n, err := fc2.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatal(n, err)
	}
}

// startTLSReassembling — «умный» DPI: дожидается всей записи ClientHello и только потом смотрит на имя.
func startTLSReassembling(t *testing.T, cert tls.Certificate, host string) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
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
				var buf []byte
				tmp := make([]byte, 4096)
				for len(buf) < 5 || len(buf) < 5+int(binary.BigEndian.Uint16(buf[3:5])) {
					n, err := c.Read(tmp)
					if err != nil {
						return
					}
					buf = append(buf, tmp[:n]...)
				}
				c.SetReadDeadline(time.Time{})
				if bytes.Contains(buf, []byte(host)) {
					c.(*net.TCPConn).SetLinger(0)
					return
				}
				tc := tls.Server(&replayConn{c, io.MultiReader(bytes.NewReader(buf), c)}, &tls.Config{Certificates: []tls.Certificate{cert}})
				if tc.Handshake() == nil {
					io.Copy(io.Discard, tc)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestFragVerdicts(t *testing.T) {
	cert, _, pool := selfSignedFor(t, "simple.test", "smart.test", "tiny.test", "ok.test")
	tlsRoots = pool
	t.Cleanup(func() { tlsRoots = nil })
	simple := startTLSMid(t, cert, func(h []byte) bool { return bytes.Contains(h, []byte("simple.test")) }) // видит только первый пакет
	smart := startTLSReassembling(t, cert, "smart.test")
	tiny := startTLSMid(t, cert, func(h []byte) bool { return len(h) > 1 && bytes.Contains(h, []byte("tiny")) }) // видит начало имени, если первый пакет длиннее байта
	healthy := startTLSMid(t, cert, nil)
	routes := map[string]string{"203.0.113.1": simple, "203.0.113.2": smart, "203.0.113.3": tiny, "203.0.113.4": healthy}
	ipOf := map[string]string{"simple.test": "203.0.113.1", "smart.test": "203.0.113.2", "tiny.test": "203.0.113.3", "ok.test": "203.0.113.4"}
	d := &Diag{Port: "443", Benign: "example.com",
		SysLookup: func(_ context.Context, n string) ([]string, error) { return []string{ipOf[n]}, nil },
		RefLookup: func(_ context.Context, n string) ([]string, string, error) { return []string{ipOf[n]}, "тест", nil },
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			nd := net.Dialer{Timeout: 2 * time.Second}
			return nd.DialContext(ctx, network, routes[host])
		},
	}
	r := d.check(context.Background(), "simple.test")
	if r.Verdict != "sni" || r.Frag != "ok" || r.FragHow != "посередине имени сайта" || !strings.Contains(r.Detail, "разбить") {
		t.Errorf("simple: %+v", r)
	}
	r = d.check(context.Background(), "smart.test")
	if r.Verdict != "sni" || r.Frag == "ok" || r.Frag == "—" || !strings.Contains(r.Detail, "не помогла") {
		t.Errorf("smart: %+v", r)
	}
	r = d.check(context.Background(), "tiny.test")
	if r.Verdict != "sni" || r.Frag != "ok" || r.FragHow != "после первого байта" {
		t.Errorf("tiny: должен помогать только разрез после первого байта: %+v", r)
	}
	for _, dom := range []string{"ok.test"} {
		if r := d.check(context.Background(), dom); r.Verdict != "ok" || r.Frag != "—" || r.FragHow != "" {
			t.Errorf("%s: фрагментацию проверяем только при sni: %+v", dom, r)
		}
	}
}

func TestChannelHint(t *testing.T) {
	cases := []struct {
		kind, tcp, q string
		noSNI        bool
		want         string
	}{
		{"doh", "ok", "ok", false, "Работает"},
		{"dot", "ok", "reset", false, "фильтрацию DoT"},
		{"dot", "ok", "eof", false, "фильтрацию DoT"},
		{"doh", "ok", "timeout", false, "SNI"},
		{"doh", "ok", "timeout", true, "даже без имени"},
		{"doh", "timeout", "—", false, "блокировка по IP"},
		{"doh", "reset", "—", false, "блокировку по IP"},
		{"dot", "refused", "—", false, "Порт закрыт"},
		{"doh", "ok", "cert", false, "подмена"},
		{"doh", "ok", "empty", false, "без адреса"},
		{"doh", "ok", "http", false, "ошибкой HTTP"},
		{"doh", "ok", "other", false, "other"},
	}
	for _, c := range cases {
		if got := channelHint(c.kind, c.tcp, c.q, c.noSNI); !strings.Contains(got, c.want) {
			t.Errorf("%+v → %q, ждали «%s»", c, got, c.want)
		}
	}
}

func TestRefSummary(t *testing.T) {
	ch := func(kind string, nosni, ok bool, tcp string) RefChannel {
		return RefChannel{Kind: kind, NoSNI: nosni, OK: ok, TCP: tcp}
	}
	if refSummary(nil) != "" {
		t.Error("пусто")
	}
	if s := refSummary([]RefChannel{ch("doh", false, false, "ok"), ch("dot", false, false, "ok")}); !strings.Contains(s, "Ни один") || !strings.Contains(s, "другой сети") {
		t.Error(s)
	}
	if s := refSummary([]RefChannel{ch("doh", false, true, "ok"), ch("dot", false, false, "ok")}); !strings.Contains(s, "1 из 2") {
		t.Error(s)
	}
	if s := refSummary([]RefChannel{ch("doh", false, true, "ok"), ch("dot", false, true, "ok")}); !strings.Contains(s, "Все") {
		t.Error(s)
	}
	if s := refSummary([]RefChannel{ch("doh", false, false, "ok"), ch("doh", true, true, "ok")}); !strings.Contains(s, "SNI") {
		t.Error("шаблон «по имени нет, по IP да» должен подсказывать про SNI:", s)
	}
	if s := refSummary([]RefChannel{ch("doh", false, false, "timeout"), ch("doh", true, true, "ok")}); strings.Contains(s, "SNI") {
		t.Error("если по имени нет даже TCP, про SNI говорить нельзя:", s)
	}
}

func startDoHTest(t *testing.T, cert tls.Certificate) string { return startDoHStatus(t, cert, 0) }

// startDoHStatus — тестовый DoH; status != 0 — отвечает этим HTTP-кодом вместо DNS-ответа.
func startDoHStatus(t *testing.T, cert tls.Certificate, status int) string {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if status != 0 {
			http.Error(w, "no", status)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(mockReplyOpts(q, false, false))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestRefSetProbeAndLookup(t *testing.T) {
	cert, _, pool := selfSignedFor(t, "dot.test", "doh.test")
	tlsRoots = pool
	t.Cleanup(func() { tlsRoots = nil })
	dotOK := "127.0.0.1:" + itoa(startDoT(t, cert))
	dohOK := startDoHTest(t, cert)
	dotRST := startTLSMid(t, cert, func([]byte) bool { return true }) // обрывает рукопожатие
	dohFilter := startDoHStatus(t, cert, 403)                         // как прокси или фильтр, который отвечает ошибкой
	closed := "127.0.0.1:1"
	mk := func(label, kind, addr, host string, nosni bool) refCand {
		return refCand{u: upstream{label: label, kind: kind, addr: addr, host: host, key: label}, noSNI: nosni}
	}
	cands := []refCand{
		mk("мёртвый DoT", "dot", closed, "dot.test", false),
		mk("DoT со сбросом", "dot", dotRST, "dot.test", false),
		mk("рабочий DoT", "dot", dotOK, "dot.test", false),
		mk("рабочий DoH", "doh", dohOK, "https://doh.test/dns-query", false),
		mk("DoH с ошибкой", "doh", dohFilter, "https://doh.test/dns-query", false),
	}
	px := newProxy(func(string) (Server, *Result, bool) { return Server{}, nil, false })
	rs := newRefSet(px, cands)
	// без пробы — всё равно находим ответ (пробуются первые четыре, по два сразу)
	if ips, label, err := rs.lookup(context.Background(), "a.example.com"); err != nil || len(ips) == 0 || !strings.HasPrefix(label, "рабочий") {
		t.Fatalf("без пробы: %v %q %v", ips, label, err)
	}
	chs := rs.probe(context.Background())
	if len(chs) != 5 {
		t.Fatal(len(chs))
	}
	if chs[4].OK || chs[4].Query != "http" || !strings.Contains(chs[4].Hint, "HTTP") {
		t.Errorf("DoH с ошибкой: %+v", chs[4])
	}
	if chs[0].OK || chs[0].TCP != "refused" || !strings.Contains(chs[0].Hint, "Порт закрыт") {
		t.Errorf("мёртвый: %+v", chs[0])
	}
	if chs[1].OK || chs[1].TCP != "ok" || (chs[1].Query != "reset" && chs[1].Query != "eof") || !strings.Contains(chs[1].Hint, "DoT") {
		t.Errorf("сброс: %+v", chs[1])
	}
	if !chs[2].OK || !chs[3].OK || chs[2].Query != "ok" {
		t.Errorf("рабочие: %+v %+v", chs[2], chs[3])
	}
	if len(rs.alive) != 2 {
		t.Fatalf("работающих запомнено %d", len(rs.alive))
	}
	if _, label, err := rs.lookup(context.Background(), "b.example.com"); err != nil || !strings.HasPrefix(label, "рабочий") {
		t.Fatalf("после пробы: %q %v", label, err)
	}
	// все каналы мертвы — понятная ошибка, и быстро
	dead := newRefSet(px, cands[:2])
	t0 := time.Now()
	if _, _, err := dead.lookup(context.Background(), "c.example.com"); err == nil {
		t.Fatal("ждали ошибку")
	}
	if time.Since(t0) > 6*time.Second {
		t.Errorf("слишком долго: %v", time.Since(t0))
	}
}

func TestRefCandsSane(t *testing.T) {
	seen := map[string]bool{}
	var noSNI, dot, doh int
	for _, c := range refCands() {
		if seen[c.u.key] {
			t.Errorf("повтор ключа %s", c.u.key)
		}
		seen[c.u.key] = true
		switch c.u.kind {
		case "dot":
			dot++
			if !strings.HasSuffix(c.u.addr, ":853") || c.u.host == "" {
				t.Errorf("DoT: %+v", c.u)
			}
		case "doh":
			doh++
			if !strings.HasPrefix(c.u.host, "https://") || !strings.HasSuffix(c.u.addr, ":443") {
				t.Errorf("DoH: %+v", c.u)
			}
		default:
			t.Errorf("тип %q", c.u.kind)
		}
		if c.noSNI {
			noSNI++
			host := strings.TrimSuffix(strings.TrimPrefix(c.u.host, "https://"), "/dns-query")
			if net.ParseIP(host) == nil || !strings.HasPrefix(c.u.addr, host+":") {
				t.Errorf("DoH по IP должен быть с IP в адресе: %+v", c.u)
			}
		}
	}
	if noSNI < 2 || dot < 3 || doh < 6 {
		t.Errorf("слишком бедный набор: noSNI=%d dot=%d doh=%d", noSNI, dot, doh)
	}
}

func TestRunDiagPrepareStages(t *testing.T) {
	a := &App{}
	gate, gate2 := make(chan struct{}), make(chan struct{})
	d := &Diag{Port: "443", Benign: "example.com",
		SysLookup: func(context.Context, string) ([]string, error) { <-gate2; return nil, io.EOF },
		RefLookup: func(context.Context, string) ([]string, string, error) { return nil, "", io.EOF },
		Prepare: func(context.Context) []RefChannel {
			<-gate
			return []RefChannel{{Label: "x · DoH", Kind: "doh", TCP: "ok", Query: "timeout", Hint: "h"}}
		},
	}
	if err := a.RunDiag(d, []string{"a.test"}); err != nil {
		t.Fatal(err)
	}
	st := a.diagState()
	if !st.Running || st.Stage != "ref" || st.RefChannels == nil || len(st.RefChannels) != 0 {
		t.Fatalf("до пробы: %+v", st)
	}
	close(gate)
	// проба закончилась, сайты ещё проверяются: стадия «sites», каналы уже видны
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && a.diagState().Stage != "sites"; time.Sleep(5 * time.Millisecond) {
	}
	if st = a.diagState(); !st.Running || st.Stage != "sites" || len(st.RefChannels) != 1 || st.Done != 0 {
		t.Fatalf("между пробой и сайтами: %+v", st)
	}
	close(gate2)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && a.diagState().Running; time.Sleep(10 * time.Millisecond) {
	}
	st = a.diagState()
	if st.Running || st.Stage != "" || len(st.RefChannels) != 1 || !strings.Contains(st.RefSummary, "Ни один") || st.Done != 1 {
		t.Fatalf("после: %+v", st)
	}
	if st.Results[0].Frag != "—" {
		t.Errorf("Frag по умолчанию: %q", st.Results[0].Frag)
	}
}
