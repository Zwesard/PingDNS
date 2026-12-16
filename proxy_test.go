package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startFixedDNS — тестовый DNS (UDP+TCP на одном порту): на любой запрос отвечает A=ip с TTL 60 и считает запросы.
func startFixedDNS(t *testing.T, ip string, hits *atomic.Int64) int {
	return startFixedDNSDelay(t, ip, hits, 0)
}

// startFixedDNSDelay — то же, но с искусственной задержкой ответа (имитация медленного сервера).
func startFixedDNSDelay(t *testing.T, ip string, hits *atomic.Int64, delay time.Duration) int {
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
			q := append([]byte(nil), buf[:n]...)
			go func() {
				if r := answer(q); r != nil {
					time.Sleep(delay)
					pc.WriteTo(r, addr)
				}
			}()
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

// waitProbed ждёт, пока фоновые пробы измерят все серверы (иначе они попадают в подсчёт обращений).
func waitProbed(t *testing.T, p *Proxy) {
	t.Helper()
	end := time.Now().Add(6 * time.Second)
	for time.Now().Before(end) {
		done := true
		for _, u := range p.knownUpstreams() {
			p.latMu.Lock()
			st := p.lat[u.key]
			ok := st != nil && (st.n > 0 || st.fails > 0)
			p.latMu.Unlock()
			if !ok {
				done = false
			}
		}
		if done {
			time.Sleep(30 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("пробы серверов не завершились")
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
	waitProbed(t, p)
	hits.Store(0)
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
	waitProbed(t, p)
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

// ---------- балансировка ----------

func hitsAfterProbe(t *testing.T, p *Proxy, hits ...*atomic.Int64) {
	t.Helper()
	waitProbed(t, p)
	for _, h := range hits {
		h.Store(0)
	}
}

func TestStrategyFastest(t *testing.T) {
	var hs, hf atomic.Int64
	srvs := map[string]Server{"slow": srvAt("slow", startFixedDNSDelay(t, "1.1.1.1", &hs, 80*time.Millisecond)), "fast": srvAt("fast", startFixedDNSDelay(t, "2.2.2.2", &hf, 3*time.Millisecond))}
	p, addr := testProxy(t, srvs, ProxyConfig{Strategy: "fastest", Default: []Endpoint{{ID: "slow", Proto: "udp"}, {ID: "fast", Proto: "udp"}}})
	hitsAfterProbe(t, p, &hs, &hf)
	for i := 0; i < 12; i++ {
		if got := firstIP(askProxy(t, addr, "q"+strings.Repeat("x", i)+".test")); got != "2.2.2.2" {
			t.Fatalf("запрос %d ушёл не на самый быстрый сервер: %s", i, got)
		}
	}
	if hs.Load() != 0 || hf.Load() != 12 {
		t.Fatalf("медленный получил %d, быстрый %d запросов", hs.Load(), hf.Load())
	}
	// при стратегии «по порядку» тот же набор идёт на первый (медленный) сервер
	p.SetConfig(ProxyConfig{Strategy: "order", Default: []Endpoint{{ID: "slow", Proto: "udp"}, {ID: "fast", Proto: "udp"}}})
	if got := firstIP(askProxy(t, addr, "order.test")); got != "1.1.1.1" {
		t.Fatalf("«по порядку» должен идти на первый: %s", got)
	}
}

func TestStrategyP2SharesLoadAndSkipsSlow(t *testing.T) {
	var ha, hb, hc atomic.Int64
	srvs := map[string]Server{
		"a": srvAt("a", startFixedDNSDelay(t, "1.1.1.1", &ha, 2*time.Millisecond)),
		"b": srvAt("b", startFixedDNSDelay(t, "2.2.2.2", &hb, 6*time.Millisecond)),
		"c": srvAt("c", startFixedDNSDelay(t, "3.3.3.3", &hc, 90*time.Millisecond)),
	}
	p, addr := testProxy(t, srvs, ProxyConfig{Strategy: "p2", Default: []Endpoint{{ID: "c", Proto: "udp"}, {ID: "a", Proto: "udp"}, {ID: "b", Proto: "udp"}}})
	hitsAfterProbe(t, p, &ha, &hb, &hc)
	for i := 0; i < 100; i++ {
		askProxy(t, addr, "p"+strings.Repeat("y", i%9)+string(rune('a'+i%26))+".test")
	}
	if hc.Load() != 0 {
		t.Fatalf("самый медленный не должен получать запросы, получил %d", hc.Load())
	}
	if ha.Load() < 25 || hb.Load() < 25 {
		t.Fatalf("нагрузка не поделилась между двумя быстрыми: %d и %d", ha.Load(), hb.Load())
	}
}

func TestStrategyRace(t *testing.T) {
	var hs, hf atomic.Int64
	srvs := map[string]Server{"slow": srvAt("slow", startFixedDNSDelay(t, "1.1.1.1", &hs, 150*time.Millisecond)), "fast": srvAt("fast", startFixedDNSDelay(t, "2.2.2.2", &hf, 4*time.Millisecond))}
	p, addr := testProxy(t, srvs, ProxyConfig{Strategy: "race", Default: []Endpoint{{ID: "slow", Proto: "udp"}, {ID: "fast", Proto: "udp"}}})
	hitsAfterProbe(t, p, &hs, &hf)
	start := time.Now()
	for i := 0; i < 5; i++ {
		if got := firstIP(askProxy(t, addr, "race"+string(rune('a'+i))+".test")); got != "2.2.2.2" {
			t.Fatalf("в гонке победил %s", got)
		}
	}
	if el := time.Since(start); el > 120*time.Millisecond {
		t.Fatalf("гонка не ускорила ответы: 5 запросов за %v", el)
	}
	time.Sleep(200 * time.Millisecond)
	if hs.Load() == 0 || hf.Load() != 5 {
		t.Fatalf("оба сервера должны получать запрос: медленный %d, быстрый %d", hs.Load(), hf.Load())
	}
	// проигравший в гонке не должен считаться неисправным
	if p.isDown(upKey(t, p, "slow")) {
		t.Fatal("проигравший в гонке попал в список неисправных")
	}
}

func upKey(t *testing.T, p *Proxy, id string) string {
	t.Helper()
	for _, u := range p.knownUpstreams() {
		if strings.Contains(u.addr, "127.0.0.1") {
			s, _, _ := p.lookup(id)
			if u.addr == "127.0.0.1:"+itoa(s.Port) {
				return u.key
			}
		}
	}
	t.Fatalf("нет сервера %s", id)
	return ""
}

func itoa(n int) string { return strconvItoa(n) }

// «Чёрная дыра»: сокет есть, но не отвечает — клиент ждёт таймаут. После сбоя сервер отодвигается.
func TestFailedServerIsSkipped(t *testing.T) {
	hole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	var hok atomic.Int64
	srvs := map[string]Server{"hole": srvAt("hole", hole.LocalAddr().(*net.UDPAddr).Port), "ok": srvAt("ok", startFixedDNS(t, "9.9.9.9", &hok))}
	p, addr := testProxy(t, srvs, ProxyConfig{Strategy: "order", Default: []Endpoint{{ID: "hole", Proto: "udp"}, {ID: "ok", Proto: "udp"}}})
	waitProbed(t, p) // проба узнаёт, что «hole» молчит
	start := time.Now()
	for i := 0; i < 6; i++ {
		if got := firstIP(askProxy(t, addr, "skip"+string(rune('a'+i))+".test")); got != "9.9.9.9" {
			t.Fatalf("ответ %q", got)
		}
	}
	if el := time.Since(start); el > 600*time.Millisecond {
		t.Fatalf("6 запросов заняли %v: молчащий сервер не отодвинут", el)
	}
}

func TestRankAndPenaltyUnit(t *testing.T) {
	p := newProxy(func(string) (Server, *Result, bool) { return Server{}, nil, false })
	a := []upstream{{key: "a", seedMs: 50}}
	b := []upstream{{key: "b", seedMs: 20}}
	c := []upstream{{key: "c", seedMs: 5}}
	if r := p.rank([][]upstream{a, b, c}, "fastest"); r[0][0].key != "c" || r[1][0].key != "b" || r[2][0].key != "a" {
		t.Fatalf("порядок по скорости: %v", r)
	}
	if r := p.rank([][]upstream{a, b, c}, "order"); r[0][0].key != "a" {
		t.Fatal("«по порядку» не должен переставлять")
	}
	p.recordFail("c") // самый быстрый сломался — уходит в конец
	if r := p.rank([][]upstream{a, b, c}, "fastest"); r[0][0].key != "b" || r[2][0].key != "c" {
		t.Fatalf("неисправный должен быть последним: %v", r)
	}
	p.latMu.Lock()
	p.lat["c"].failUntil = time.Now().Add(-time.Second) // срок вышел
	p.latMu.Unlock()
	if r := p.rank([][]upstream{a, b, c}, "fastest"); r[0][0].key != "c" {
		t.Fatal("после срока сервер должен вернуться")
	}
	// скользящее среднее: свежие замеры весят больше старых
	p.recordOK("a", 100)
	p.recordOK("a", 10)
	if st := p.lat["a"]; st.n != 2 || st.ewma < 60 || st.ewma > 80 {
		t.Fatalf("ewma=%v", st.ewma)
	}
}

func strconvItoa(n int) string { return strconv.Itoa(n) }
