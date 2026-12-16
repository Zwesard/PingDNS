package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startFixedDNS — тестовый DNS (UDP+TCP на одном порту): на любой запрос отвечает A=ip с TTL 60 и считает запросы.
func startFixedDNS(t *testing.T, ip string, hits *atomic.Int64) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	port := pc.LocalAddr().(*net.UDPAddr).Port
	answer := func(q []byte) []byte {
		_, _, end := parseQuestion(q)
		if end == 0 {
			return nil
		}
		hits.Add(1)
		r := make([]byte, 12, 64)
		copy(r, q[:2])
		binary.BigEndian.PutUint16(r[2:], 0x8180)
		binary.BigEndian.PutUint16(r[4:], 1)
		binary.BigEndian.PutUint16(r[6:], 1)
		r = append(r, q[12:end]...)
		r = append(r, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		return append(r, net.ParseIP(ip).To4()...)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := answer(append([]byte(nil), buf[:n]...)); r != nil {
				pc.WriteTo(r, addr)
			}
		}
	}()
	if ln, err := net.Listen("tcp", pc.LocalAddr().String()); err == nil {
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					for {
						q, err := readFramed(c)
						if err != nil {
							return
						}
						if r := answer(q); r != nil {
							writeFramed(c, r)
						}
					}
				}()
			}
		}()
	}
	return port
}

func testProxy(t *testing.T, servers map[string]Server, cfg ProxyConfig) (*Proxy, string) {
	p := newProxy(func(id string) (Server, *Result, bool) { s, ok := servers[id]; return s, nil, ok })
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	p.SetConfig(cfg)
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	_, addr := p.Running()
	return p, addr
}

func srvAt(id string, port int) Server {
	return Server{ID: id, Name: id, IPs: []string{"127.0.0.1"}, Port: port}
}

func askProxy(t *testing.T, addr, name string) *Msg {
	t.Helper()
	id, pkt := buildQuery(name, TypeA, false)
	m, _, err := queryUDP(context.Background(), addr, pkt, id, 2*time.Second)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return m
}

func firstIP(m *Msg) string {
	if len(m.IPs) == 0 {
		return ""
	}
	return m.IPs[0].String()
}

func TestProxyRouting(t *testing.T) {
	var h1, h2, h3 atomic.Int64
	srvs := map[string]Server{"def": srvAt("def", startFixedDNS(t, "1.1.1.1", &h1)), "ru": srvAt("ru", startFixedDNS(t, "2.2.2.2", &h2)), "deep": srvAt("deep", startFixedDNS(t, "3.3.3.3", &h3))}
	_, addr := testProxy(t, srvs, ProxyConfig{
		Default: []Endpoint{{ID: "def", Proto: "udp"}},
		Rules: []Rule{
			{Pattern: "example.org", Action: "forward", Upstream: []Endpoint{{ID: "ru", Proto: "udp"}}},
			{Pattern: "*.deep.example.org", Action: "forward", Upstream: []Endpoint{{ID: "deep", Proto: "udp"}}},
			{Pattern: "bad.test", Action: "block"},
		}})
	cases := map[string]string{
		"www.google.com": "1.1.1.1", "a.example.org": "2.2.2.2", "example.org": "2.2.2.2", "EXAMPLE.org": "2.2.2.2",
		"x.deep.example.org":   "3.3.3.3",                              // самое длинное совпадение выигрывает
		"example.org.evil.com": "1.1.1.1", "notexample.org": "1.1.1.1", // граница по меткам, а не по символам
	}
	for name, want := range cases {
		if got := firstIP(askProxy(t, addr, name)); got != want {
			t.Errorf("%s → %q, ожидали %q", name, got, want)
		}
	}
	if m := askProxy(t, addr, "ads.bad.test"); m.RCode != 3 || len(m.IPs) != 0 {
		t.Fatalf("блокировка: rcode=%d ips=%v", m.RCode, m.IPs)
	}
}

func TestProxyCache(t *testing.T) {
	var hits atomic.Int64
	srvs := map[string]Server{"def": srvAt("def", startFixedDNS(t, "1.1.1.1", &hits))}
	p, addr := testProxy(t, srvs, ProxyConfig{Default: []Endpoint{{ID: "def", Proto: "udp"}}, Cache: true})
	for i := 0; i < 3; i++ {
		if firstIP(askProxy(t, addr, "cached.test")) != "1.1.1.1" {
			t.Fatal("неверный ответ")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("к серверу обратились %d раз, ожидали 1", hits.Load())
	}
	if st := p.State().Stats; st.Cached != 2 || st.Total != 3 {
		t.Fatalf("статистика: %+v", st)
	}
	// кэш выключен — каждый запрос уходит на сервер
	hits.Store(0)
	p.SetConfig(ProxyConfig{Default: []Endpoint{{ID: "def", Proto: "udp"}}})
	askProxy(t, addr, "nocache.test")
	askProxy(t, addr, "nocache.test")
	if hits.Load() != 2 {
		t.Fatalf("без кэша ожидали 2 обращения, получили %d", hits.Load())
	}
}

func TestProxyFailover(t *testing.T) {
	var hits atomic.Int64
	srvs := map[string]Server{"dead": srvAt("dead", 1), "ok": srvAt("ok", startFixedDNS(t, "9.9.9.9", &hits))}
	p, addr := testProxy(t, srvs, ProxyConfig{Default: []Endpoint{{ID: "dead", Proto: "udp"}, {ID: "ok", Proto: "udp"}}})
	start := time.Now()
	if got := firstIP(askProxy(t, addr, "failover.test")); got != "9.9.9.9" {
		t.Fatalf("ответ %q", got)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("переключение на запасной сервер слишком медленное")
	}
	if l := p.State().Log; len(l) == 0 || !strings.Contains(l[0].Up, "127.0.0.1") || l[0].Status != "ok" {
		t.Fatalf("журнал: %+v", l)
	}
	// все серверы недоступны — клиент получает SERVFAIL, а не тишину
	p.SetConfig(ProxyConfig{Default: []Endpoint{{ID: "dead", Proto: "udp"}}})
	if m := askProxy(t, addr, "alldown.test"); m.RCode != 2 {
		t.Fatalf("ожидали SERVFAIL, rcode=%d", m.RCode)
	}
}

func TestProxyTCP(t *testing.T) {
	var hits atomic.Int64
	srvs := map[string]Server{"def": srvAt("def", startFixedDNS(t, "4.4.4.4", &hits))}
	_, addr := testProxy(t, srvs, ProxyConfig{Default: []Endpoint{{ID: "def", Proto: "udp"}}})
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ { // два запроса по одному соединению; UDP-сервер опрашивается по TCP
		id, pkt := buildQuery("tcp.test", TypeA, false)
		r, err := framedExchange(c, pkt, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := parseMsg(r)
		if m.ID != id || firstIP(m) != "4.4.4.4" {
			t.Fatalf("%+v", m)
		}
	}
}

func TestProxyDoTReuse(t *testing.T) {
	c, _, pool := selfSigned(t)
	tlsRoots = pool
	t.Cleanup(func() { tlsRoots = nil })
	port := startDoT(t, c)
	srv := Server{ID: "dot", IPs: []string{"127.0.0.1"}, DoT: "dns.test", DoTPort: port}
	p, addr := testProxy(t, map[string]Server{"dot": srv}, ProxyConfig{Default: []Endpoint{{ID: "dot", Proto: "dot"}}})
	for i := 0; i < 4; i++ {
		if m := askProxy(t, addr, "dot.test"); m.RCode != 0 || len(m.IPs) == 0 {
			t.Fatalf("DoT-запрос %d: %+v", i, m)
		}
	}
	p.mu.Lock()
	pools := len(p.dot)
	idle := 0
	for _, d := range p.dot {
		idle = len(d.idle)
	}
	p.mu.Unlock()
	if pools != 1 || idle != 1 {
		t.Fatalf("соединение не переиспользуется: пулов %d, свободных соединений %d", pools, idle)
	}
	if l := p.State().Log; !strings.Contains(l[0].Up, "DoT") {
		t.Fatalf("в журнале нет DoT: %+v", l[0])
	}
}

func TestProxyNormalize(t *testing.T) {
	ok := ProxyConfig{Rules: []Rule{{Pattern: " *.Example.COM. ", Action: "forward", Upstream: []Endpoint{{ID: "x"}}}, {Pattern: ".bad.test", Action: "block", Upstream: []Endpoint{{ID: "y"}}}}}
	if err := ok.normalize(); err != nil {
		t.Fatal(err)
	}
	if ok.Rules[0].Pattern != "example.com" || ok.Rules[0].Upstream[0].Proto != "auto" || ok.Rules[1].Pattern != "bad.test" || ok.Rules[1].Upstream != nil {
		t.Fatalf("%+v", ok.Rules)
	}
	bad := []ProxyConfig{
		{Rules: []Rule{{Pattern: "рф", Action: "block"}}},
		{Rules: []Rule{{Pattern: "a b.com", Action: "block"}}},
		{Rules: []Rule{{Pattern: "a.com", Action: "block"}, {Pattern: "*.A.com", Action: "block"}}},
		{Rules: []Rule{{Pattern: "a.com", Action: "forward"}}},
		{Rules: []Rule{{Pattern: "a.com", Action: "explode"}}},
		{Default: []Endpoint{{ID: "x", Proto: "ftp"}}},
		{Default: make([]Endpoint, 9)},
		{Rules: []Rule{{Pattern: "", Action: "block"}}},
	}
	for i, c := range bad {
		if c.normalize() == nil {
			t.Errorf("конфигурация %d должна отклоняться: %+v", i, c)
		}
	}
}

func TestParseQueryAndTTL(t *testing.T) {
	_, pkt := buildQuery("WWW.Example.com", TypeA, true)
	q, ok := parseQuery(pkt)
	if !ok || q.name != "www.example.com" || q.qtype != TypeA || !q.do || q.udpSize != 1232 {
		t.Fatalf("%+v ok=%v", q, ok)
	}
	if q2, _ := parseQuery(func() []byte { _, p := buildQuery("a.b", TypeA, false); return p }()); q2.do {
		t.Fatal("DO без запроса DNSSEC")
	}
	if _, ok := parseQuery(mockReply(pkt, false)); ok {
		t.Fatal("ответ не должен разбираться как запрос")
	}
	if _, ok := parseQuery(pkt[:10]); ok {
		t.Fatal("обрезанный пакет")
	}
	// TTL: A-запись с TTL 60 → кэшируем на 60 с; NXDOMAIN без SOA — не кэшируем
	_, qp := buildQuery("host.test", TypeA, false)
	if ttl, ok := respTTL(mockReplyOpts(qp, false, false)); !ok || ttl != 60 {
		t.Fatalf("ttl=%d ok=%v", ttl, ok)
	}
	_, nq := buildQuery("pdabc.invalid", TypeA, false)
	if _, ok := respTTL(mockReplyOpts(nq, false, false)); ok {
		t.Fatal("NXDOMAIN без SOA не кэшируем")
	}
}

func TestFinishUDPTruncates(t *testing.T) {
	_, pkt := buildQuery("big.test", TypeA, false)
	q, _ := parseQuery(pkt)
	big := mockReplyOpts(pkt, false, false)
	big = append(big, make([]byte, 700)...) // «ответ» больше 512 байт
	q.udpSize = 512
	tr := finishUDP(big, q, false)
	if len(tr) >= 512 || binary.BigEndian.Uint16(tr[2:])&0x0200 == 0 {
		t.Fatalf("ответ не усечён: %d байт, флаги %04x", len(tr), binary.BigEndian.Uint16(tr[2:]))
	}
	if got := finishUDP(big, q, true); len(got) != len(big) {
		t.Fatal("по TCP усекать нельзя")
	}
	if r := reply(pkt, q, 3); binary.BigEndian.Uint16(r[2:])&0xF != 3 || r[0] != pkt[0] || r[1] != pkt[1] {
		t.Fatal("NXDOMAIN построен неверно")
	}
}

// В JSON списки всегда массивы ([]), а не null — иначе интерфейс падает на пустом журнале.
func TestProxyStateEmptyListsAreArrays(t *testing.T) {
	p := newProxy(func(string) (Server, *Result, bool) { return Server{}, nil, false })
	b, _ := json.Marshal(p.State())
	for _, bad := range []string{`"log":null`, `"default":null`, `"rules":null`} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("в состоянии %s: %s", bad, b)
		}
	}
}
