package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- эталонные каналы ----------
//
// Эталон нужен, чтобы узнать настоящий адрес сайта в обход DNS провайдера. С августа 2026 года часть операторов режет
// DoH/DoT к самым известным серверам (по порту, по имени в SNI, по IP), поэтому каналов несколько: разные провайдеры,
// запасные адреса и DoH «по IP» (в адресе нет имени, значит, нет и SNI). Перед проверкой сайтов каждый канал
// пробуется один раз, а для сайтов берутся только работающие.

// RefChannel — результат пробы одного эталонного канала.
type RefChannel struct {
	Label string  `json:"label"`
	Kind  string  `json:"kind"`  // doh | dot
	NoSNI bool    `json:"noSni"` // DoH по IP: в TLS нет имени сервера
	TCP   string  `json:"tcp"`   // ok | timeout | reset | refused | unreach | other
	Query string  `json:"query"` // ok | timeout | reset | eof | cert | alert | empty | other | —
	OK    bool    `json:"ok"`
	Hint  string  `json:"hint"`
	Ms    float64 `json:"ms"`
}

type refCand struct {
	u     upstream
	noSNI bool
}

func refCands() []refCand {
	doh := func(label, addr, url string) refCand {
		return refCand{u: upstream{label: label + " · DoH", kind: "doh", addr: addr, host: url, key: "rd:" + addr + url}}
	}
	dohIP := func(label, ip string) refCand {
		return refCand{u: upstream{label: label + " · DoH по IP", kind: "doh", addr: ip + ":443", host: "https://" + ip + "/dns-query", key: "rn:" + ip}, noSNI: true}
	}
	dot := func(label, ip, host string) refCand {
		return refCand{u: upstream{label: label + " · DoT", kind: "dot", addr: ip + ":853", host: host, key: "rt:" + ip + host}}
	}
	return []refCand{
		doh("1.1.1.1", "1.1.1.1:443", "https://cloudflare-dns.com/dns-query"),
		doh("8.8.8.8", "8.8.8.8:443", "https://dns.google/dns-query"),
		doh("9.9.9.9", "9.9.9.9:443", "https://dns.quad9.net/dns-query"),
		doh("1.0.0.1", "1.0.0.1:443", "https://cloudflare-dns.com/dns-query"),
		doh("8.8.4.4", "8.8.4.4:443", "https://dns.google/dns-query"),
		doh("AdGuard", "94.140.14.140:443", "https://unfiltered.adguard-dns.com/dns-query"),
		doh("Mullvad", "194.242.2.2:443", "https://dns.mullvad.net/dns-query"),
		doh("DNS.SB", "185.222.222.222:443", "https://doh.dns.sb/dns-query"),
		doh("CZ.NIC", "193.17.47.1:443", "https://odvr.nic.cz/doh"),
		dohIP("1.1.1.1", "1.1.1.1"),
		dohIP("8.8.8.8", "8.8.8.8"),
		dohIP("9.9.9.9", "9.9.9.9"),
		dot("1.1.1.1", "1.1.1.1", "one.one.one.one"),
		dot("8.8.8.8", "8.8.8.8", "dns.google"),
		dot("9.9.9.9", "9.9.9.9", "dns.quad9.net"),
		dot("AdGuard", "94.140.14.140", "unfiltered.adguard-dns.com"),
		dot("Mullvad", "194.242.2.2", "dns.mullvad.net"),
	}
}

// channelHint объясняет, что означает сочетание результатов. Это признаки, а не доказательство: словами «похоже на».
func channelHint(kind, tcp, q string, noSNI bool) string {
	switch {
	case q == "ok":
		return "Работает."
	case tcp == "timeout":
		return "Адрес не отвечает на подключение: блокировка по IP или сбой сети."
	case tcp == "reset":
		return "Подключение сбрасывается сразу: похоже на блокировку по IP."
	case tcp == "refused":
		return "Порт закрыт: сервер не принимает такие подключения отсюда."
	case tcp != "ok":
		return "Нет подключения (" + tcp + ")."
	case q == "cert":
		return "Сертификат не подошёл: возможна подмена соединения."
	case kind == "dot" && (q == "reset" || q == "eof"):
		return "Соединение есть, затем сброс: похоже на фильтрацию DoT (порт 853)."
	case kind == "doh" && (q == "timeout" || q == "reset" || q == "eof"):
		if noSNI {
			return "Соединение есть, а ответа нет даже без имени сервера: похоже на фильтрацию по IP или по самому DoH."
		}
		return "Соединение есть, а ответа нет: похоже на фильтрацию DoH по имени сервера (SNI) или по IP."
	case q == "http":
		return "Сервер ответил ошибкой HTTP: так отвечают прокси, фильтры или сервер, которому не нравится запрос."
	case q == "empty":
		return "Сервер ответил, но без адреса."
	}
	return "Ответа нет (" + q + ")."
}

// refSummary — общий вывод по каналам эталона, в одну-две фразы.
func refSummary(chs []RefChannel) string {
	if len(chs) == 0 {
		return ""
	}
	ok := 0
	var hostFail, ipOK bool
	for _, c := range chs {
		if c.OK {
			ok++
		}
		if c.Kind == "doh" && !c.NoSNI && !c.OK && c.TCP == "ok" {
			hostFail = true
		}
		if c.Kind == "doh" && c.NoSNI && c.OK {
			ipOK = true
		}
	}
	var s string
	switch {
	case ok == 0:
		s = "Ни один эталонный канал не отвечает: зашифрованный DNS в вашей сети, похоже, режется целиком. Сравнить ответ DNS с эталоном нельзя; сайты проверяются по адресам, которые отдаёт ваш DNS. Для сравнения запустите проверку из другой сети (например, раздача с телефона)."
	case ok < len(chs):
		s = "Работает каналов: " + strconv.Itoa(ok) + " из " + strconv.Itoa(len(chs)) + "; сравнение идёт по ним."
	default:
		s = "Все эталонные каналы отвечают."
	}
	if hostFail && ipOK {
		s += " DoH по IP (без имени сервера) проходит, а по имени нет: фильтр, похоже, смотрит на имя в SNI."
	}
	return s
}

type refSet struct {
	px    *Proxy
	cands []refCand
	mu    sync.Mutex
	alive []refCand
	probd bool
}

func newRefSet(px *Proxy, cands []refCand) *refSet { return &refSet{px: px, cands: cands} }

func rawTCP(ctx context.Context, addr string) string {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return classifyErr(err)
	}
	c.Close()
	return "ok"
}

func (s *refSet) ask(ctx context.Context, u upstream, name string) ([]string, string) {
	_, pkt := buildQuery(name, TypeA, false)
	resp, err := s.px.exchange(ctx, u, pkt, false)
	if err != nil {
		if strings.HasPrefix(err.Error(), "HTTP ") {
			return nil, "http"
		}
		return nil, classifyErr(err)
	}
	m, err := parseMsg(resp)
	if err != nil || m.RCode != 0 || len(m.IPs) == 0 {
		return nil, "empty"
	}
	var out []string
	for _, ip := range m.IPs {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out, "ok"
}

// probe пробует все каналы параллельно (по 9) и запоминает работающие в порядке списка.
func (s *refSet) probe(ctx context.Context) []RefChannel {
	res := make([]RefChannel, len(s.cands))
	sem := make(chan struct{}, 9)
	var wg sync.WaitGroup
	for i, c := range s.cands {
		wg.Add(1)
		go func(i int, c refCand) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			t0 := time.Now()
			ch := RefChannel{Label: c.u.label, Kind: c.u.kind, NoSNI: c.noSNI, Query: "—"}
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if ch.TCP = rawTCP(cctx, c.u.addr); ch.TCP == "ok" {
				_, ch.Query = s.ask(cctx, c.u, "example.com")
			}
			ch.OK = ch.Query == "ok"
			ch.Hint = channelHint(c.u.kind, ch.TCP, ch.Query, c.noSNI)
			ch.Ms = float64(time.Since(t0).Microseconds()) / 1000
			res[i] = ch
		}(i, c)
	}
	wg.Wait()
	s.mu.Lock()
	s.alive = nil
	for i, ch := range res {
		if ch.OK {
			s.alive = append(s.alive, s.cands[i])
		}
	}
	s.probd = true
	s.mu.Unlock()
	return res
}

// lookup спрашивает работающие каналы по два сразу, побеждает первый ответивший.
// Если пробы не было или ни один канал не прошёл, пробуются первые четыре из списка.
func (s *refSet) lookup(ctx context.Context, name string) ([]string, string, error) {
	s.mu.Lock()
	order := append([]refCand(nil), s.alive...)
	s.mu.Unlock()
	if len(order) == 0 {
		n := len(s.cands)
		if n > 4 {
			n = 4
		}
		order = s.cands[:n]
	}
	last := errors.New("нет эталонного канала")
	type ans struct {
		ips   []string
		label string
		code  string
	}
	for i := 0; i < len(order); i += 2 {
		end := i + 2
		if end > len(order) {
			end = len(order)
		}
		wctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ch := make(chan ans, end-i)
		for _, c := range order[i:end] {
			go func(c refCand) {
				ips, code := s.ask(wctx, c.u, name)
				ch <- ans{ips, c.u.label, code}
			}(c)
		}
		for k := i; k < end; k++ {
			a := <-ch
			if a.code == "ok" {
				cancel()
				return a.ips, a.label, nil
			}
			last = errors.New("эталон: " + a.code)
		}
		cancel()
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", last
}

// ---------- проверка «поможет ли разбить первый пакет TLS» ----------

// sniSplit возвращает смещение внутри ClientHello, где удобно разрезать пакет: середина имени сайта (SNI).
// 0 — если разобрать не удалось (тогда режем после первого байта).
func sniSplit(b []byte) int {
	if len(b) < 9 || b[0] != 0x16 || b[5] != 0x01 {
		return 0
	}
	p := 9 + 2 + 32 // заголовок записи и рукопожатия, версия, random
	skip := func(lenBytes int) bool {
		if p+lenBytes > len(b) {
			return false
		}
		n := 0
		for _, x := range b[p : p+lenBytes] {
			n = n<<8 | int(x)
		}
		p += lenBytes + n
		return p <= len(b)
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return 0
	}
	if p+2 > len(b) {
		return 0
	}
	end := p + 2 + int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		typ, l := binary.BigEndian.Uint16(b[p:]), int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+l > end {
			return 0
		}
		if typ == 0 { // server_name: список(2) тип(1) длина(2) имя
			if l < 5 {
				return 0
			}
			nl := int(binary.BigEndian.Uint16(b[p+3:]))
			start := p + 5
			if nl < 2 || start+nl > p+l {
				return 0
			}
			return start + nl/2
		}
		p += l
	}
	return 0
}

// fragConn режет первую запись (ClientHello) на две части с короткой паузой между ними.
type fragConn struct {
	net.Conn
	at    func(b []byte) int
	pause time.Duration
	done  bool
}

func (c *fragConn) Write(b []byte) (int, error) {
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
	i := c.at(b)
	if i <= 0 || i >= len(b) {
		return c.Conn.Write(b)
	}
	n, err := c.Conn.Write(b[:i])
	if err != nil {
		return n, err
	}
	time.Sleep(c.pause)
	m, err := c.Conn.Write(b[i:])
	return n + m, err
}

// fragProbe: то же TLS-соединение с настоящей проверкой сертификата, но ClientHello уходит двумя пакетами.
func (d *Diag) fragProbe(ctx context.Context, ip, sni string, at func([]byte) int) string {
	c, err := d.dial(ctx, ip)
	if err != nil {
		return classifyErr(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	tc := tls.Client(&fragConn{Conn: c, at: at, pause: 30 * time.Millisecond}, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, RootCAs: tlsRoots})
	return classifyErr(tc.HandshakeContext(ctx))
}

// fragTest пробует два способа разреза и возвращает результат и название способа.
func (d *Diag) fragTest(ctx context.Context, ip, sni string) (string, string) {
	first := d.fragProbe(ctx, ip, sni, sniSplit)
	if first == "ok" {
		return "ok", "посередине имени сайта"
	}
	if second := d.fragProbe(ctx, ip, sni, func([]byte) int { return 1 }); second == "ok" {
		return "ok", "после первого байта"
	}
	return first, ""
}
