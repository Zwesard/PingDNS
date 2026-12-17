package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------- конфигурация ----------

// Endpoint — куда пересылать запросы: сервер из списка и способ (auto = лучший из доступных, иначе udp | dot | doh).
type Endpoint struct {
	ID    string `json:"id"`
	Proto string `json:"proto"`
}

// Rule — правило для домена и всех его поддоменов: переслать на свои серверы или заблокировать.
type Rule struct {
	Pattern  string     `json:"pattern"`
	Action   string     `json:"action"` // forward | block
	Upstream []Endpoint `json:"upstream"`
}

type ProxyConfig struct {
	Default   []Endpoint   `json:"default"`   // куда идут все остальные запросы (по порядку, при сбое — следующий)
	Rules     []Rule       `json:"rules"`     // исключения по доменам
	Cache     bool         `json:"cache"`     // кэшировать ответы
	AutoStart bool         `json:"autoStart"` // запускать прокси вместе с программой
	Strategy  string       `json:"strategy"`  // order | fastest | p2 | race — как выбирать из нескольких серверов
	BlockMode string       `json:"blockMode"` // nxdomain | null — чем отвечать на заблокированное
	Allow     []string     `json:"allow"`     // исключения: эти домены списки не блокируют
	Lists     []ListSource `json:"lists"`     // списки блокировки
	ListsAuto bool         `json:"listsAuto"` // обновлять списки раз в неделю
}

var patRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

func normPattern(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s, "*."), "."), ".")
	if s == "" || len(s) > 253 {
		return "", errors.New("пустой или слишком длинный домен")
	}
	if !patRe.MatchString(s) {
		return "", fmt.Errorf("домен «%s»: только латиница, цифры, дефис и точки (для кириллических зон пишите punycode, например xn--p1ai)", s)
	}
	return s, nil
}

func normEndpoints(eps []Endpoint) error {
	if len(eps) > 8 {
		return errors.New("не больше 8 серверов в списке")
	}
	for i := range eps {
		eps[i].ID = strings.TrimSpace(eps[i].ID)
		if eps[i].Proto == "" {
			eps[i].Proto = "auto"
		}
		if eps[i].ID == "" || len(eps[i].ID) > 64 {
			return errors.New("не выбран сервер")
		}
		switch eps[i].Proto {
		case "auto", "udp", "dot", "doh":
		default:
			return fmt.Errorf("неизвестный способ «%s»", eps[i].Proto)
		}
	}
	return nil
}

func (c *ProxyConfig) normalize() error {
	switch c.Strategy {
	case "":
		c.Strategy = stratOrder
	case stratOrder, stratFastest, stratP2, stratRace:
	default:
		return fmt.Errorf("неизвестная стратегия «%s»", c.Strategy)
	}
	if len(c.Rules) > 300 {
		return errors.New("не больше 300 правил")
	}
	if err := normEndpoints(c.Default); err != nil {
		return err
	}
	seen := map[string]bool{}
	if err := c.normalizeLists(); err != nil {
		return err
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		p, err := normPattern(r.Pattern)
		if err != nil {
			return err
		}
		if seen[p] {
			return fmt.Errorf("правило для «%s» повторяется", p)
		}
		seen[p], r.Pattern = true, p
		switch r.Action {
		case "block":
			r.Upstream = nil
		case "forward":
			if len(r.Upstream) == 0 {
				return fmt.Errorf("для «%s» не выбран сервер", p)
			}
			if err := normEndpoints(r.Upstream); err != nil {
				return err
			}
		default:
			return fmt.Errorf("правило «%s»: неизвестное действие", p)
		}
	}
	return nil
}

// match возвращает самое конкретное правило для имени (самый длинный совпавший суффикс).
func (c *ProxyConfig) match(name string) *Rule {
	idx := make(map[string]*Rule, len(c.Rules))
	for i := range c.Rules {
		idx[c.Rules[i].Pattern] = &c.Rules[i]
	}
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(name, ".")), ".")
	for i := range labels {
		if r, ok := idx[strings.Join(labels[i:], ".")]; ok {
			return r
		}
	}
	return nil
}

// ---------- разбор запроса / ответа ----------

type query struct {
	name          string
	qtype, qclass uint16
	do            bool
	udpSize       int
	qEnd          int // конец секции вопроса
}

func skipRR(p []byte, off int) (next int, typ uint16, ttl uint32, ok bool) {
	var err error
	if off, err = skipName(p, off); err != nil || off+10 > len(p) {
		return 0, 0, 0, false
	}
	typ = binary.BigEndian.Uint16(p[off:])
	ttl = binary.BigEndian.Uint32(p[off+4:])
	rdl := int(binary.BigEndian.Uint16(p[off+8:]))
	if off+10+rdl > len(p) {
		return 0, 0, 0, false
	}
	return off + 10 + rdl, typ, ttl, true
}

func parseQuery(p []byte) (q query, ok bool) {
	if len(p) < 12 {
		return
	}
	flags := binary.BigEndian.Uint16(p[2:])
	if flags&0x8000 != 0 || (flags>>11)&0xF != 0 || binary.BigEndian.Uint16(p[4:]) != 1 {
		return
	}
	off := 12
	var labels []string
	total := 0
	for {
		if off >= len(p) {
			return
		}
		l := int(p[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 != 0 || off+1+l > len(p) {
			return
		}
		total += l + 1
		if total > 254 {
			return
		}
		labels = append(labels, string(p[off+1:off+1+l]))
		off += l + 1
	}
	if off+4 > len(p) {
		return
	}
	q.name = strings.ToLower(strings.Join(labels, "."))
	q.qtype = binary.BigEndian.Uint16(p[off:])
	q.qclass = binary.BigEndian.Uint16(p[off+2:])
	off += 4
	q.qEnd, q.udpSize = off, 512
	an, ns, ar := int(binary.BigEndian.Uint16(p[6:])), int(binary.BigEndian.Uint16(p[8:])), int(binary.BigEndian.Uint16(p[10:]))
	for i := 0; i < an+ns; i++ {
		var good bool
		if off, _, _, good = skipRR(p, off); !good {
			return q, true
		}
	}
	for i := 0; i < ar; i++ {
		start := off
		next, typ, ttl, good := skipRR(p, off)
		if !good {
			break
		}
		if typ == 41 && p[start] == 0 { // OPT: размер UDP-буфера клиента и бит DO
			q.udpSize = int(binary.BigEndian.Uint16(p[start+3:]))
			if q.udpSize < 512 {
				q.udpSize = 512
			}
			q.do = ttl&0x8000 != 0
		}
		off = next
	}
	return q, true
}

// reply строит короткий ответ с заданным кодом (3 = NXDOMAIN, 2 = SERVFAIL) на запрос pkt.
func reply(pkt []byte, q query, rcode int) []byte {
	r := make([]byte, 12, q.qEnd)
	copy(r, pkt[:2])
	binary.BigEndian.PutUint16(r[2:], 0x8180|uint16(rcode))
	binary.BigEndian.PutUint16(r[4:], 1)
	return append(r, pkt[12:q.qEnd]...)
}

// respTTL — сколько секунд ответ можно хранить в кэше (минимальный TTL записей); ok=false — кэшировать нельзя.
func respTTL(p []byte) (uint32, bool) {
	if len(p) < 12 {
		return 0, false
	}
	flags := binary.BigEndian.Uint16(p[2:])
	if flags&0x0200 != 0 { // обрезан
		return 0, false
	}
	if rc := flags & 0xF; rc != 0 && rc != 3 {
		return 0, false
	}
	qd, an, ns := int(binary.BigEndian.Uint16(p[4:])), int(binary.BigEndian.Uint16(p[6:])), int(binary.BigEndian.Uint16(p[8:]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		if off, err = skipName(p, off); err != nil {
			return 0, false
		}
		off += 4
	}
	min, found := uint32(0), false
	for i := 0; i < an+ns; i++ {
		next, typ, ttl, ok := skipRR(p, off)
		if !ok {
			return 0, false
		}
		if typ != 41 && (!found || ttl < min) {
			min, found = ttl, true
		}
		off = next
	}
	return min, found && min > 0
}

var qtypeNames = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

func qtypeName(t uint16) string {
	if s, ok := qtypeNames[t]; ok {
		return s
	}
	return strconv.Itoa(int(t))
}

// ---------- кэш ----------

type cacheEntry struct {
	resp []byte
	exp  time.Time
}

type respCache struct {
	mu  sync.Mutex
	m   map[string]cacheEntry
	max int
}

func newCache(max int) *respCache { return &respCache{m: map[string]cacheEntry{}, max: max} }

func (c *respCache) get(k string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || time.Now().After(e.exp) {
		delete(c.m, k)
		return nil, false
	}
	return append([]byte(nil), e.resp...), true
}

func (c *respCache) set(k string, resp []byte, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max { // сначала выбрасываем просроченное, затем произвольные записи
		now := time.Now()
		for key, e := range c.m {
			if now.After(e.exp) {
				delete(c.m, key)
			}
		}
		for key := range c.m {
			if len(c.m) < c.max*9/10 {
				break
			}
			delete(c.m, key)
		}
	}
	c.m[k] = cacheEntry{append([]byte(nil), resp...), time.Now().Add(ttl)}
}

func (c *respCache) clear() {
	c.mu.Lock()
	c.m = map[string]cacheEntry{}
	c.mu.Unlock()
}

// ---------- восходящие серверы ----------

type upstream struct {
	label  string  // «1.1.1.1 · DoH»
	kind   string  // udp | dot | doh
	addr   string  // host:port
	host   string  // имя TLS (dot) или URL (doh)
	key    string  // для учёта скорости
	seedMs float64 // оценка из теста, пока нет своих замеров
}

// ProxyLog — одна запись журнала запросов.
type ProxyLog struct {
	T      string  `json:"t"`
	Name   string  `json:"name"`
	Type   string  `json:"type"`
	Rule   string  `json:"rule"`
	Up     string  `json:"up"`
	Ms     float64 `json:"ms"`
	Status string  `json:"status"` // ok | cache | block | error
	RCode  int     `json:"rcode"`
}

type ProxyStats struct {
	Total   int64   `json:"total"`
	Cached  int64   `json:"cached"`
	Blocked int64   `json:"blocked"`
	Errors  int64   `json:"errors"`
	AvgMs   float64 `json:"avgMs"`
}

type Proxy struct {
	lookup func(id string) (Server, *Result, bool)

	mu       sync.Mutex
	cfg      ProxyConfig
	logs     []ProxyLog
	cache    *respCache
	dot      map[string]*dotPool
	doh      map[string]*http.Client
	pc       net.PacketConn
	tcp      net.Listener
	listen   string
	running  bool
	sem      chan struct{}
	latMu    sync.Mutex
	lat      map[string]*latStat
	stopPr   chan struct{}
	lists    []*loadedList
	allowSet *domainSet
	lrt      map[string]*listRuntime
	logHook  func(level, format string, args ...any)

	total, cached, blocked, errs atomic.Int64
	sumMicros                    atomic.Int64
}

func newProxy(lookup func(string) (Server, *Result, bool)) *Proxy {
	return &Proxy{lookup: lookup, cache: newCache(5000), dot: map[string]*dotPool{}, doh: map[string]*http.Client{}, sem: make(chan struct{}, 512), lat: map[string]*latStat{}, lrt: map[string]*listRuntime{}}
}

func (p *Proxy) SetConfig(c ProxyConfig) {
	p.mu.Lock()
	p.cfg = c
	run := p.running
	p.mu.Unlock()
	p.reloadLists()
	if run {
		go p.probeAll(false)
	}
}

func (p *Proxy) Config() ProxyConfig {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg
}

func (p *Proxy) Running() (bool, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running, p.listen
}

// resolve превращает Endpoint в список способов подключения (для auto — от лучшего к худшему).
func (p *Proxy) resolve(ep Endpoint) []upstream {
	srv, res, ok := p.lookup(ep.ID)
	if !ok || len(srv.IPs) == 0 {
		return nil
	}
	ip := srv.IPs[0]
	udpPort, dotPort, dohPort := srv.Port, srv.DoTPort, srv.DoHPort
	if udpPort == 0 {
		udpPort = 53
	}
	if dotPort == 0 {
		dotPort = 853
	}
	if dohPort == 0 {
		dohPort = 443
	}
	var out []upstream
	okEnc := func(e *Enc) bool { return e == nil || e.OK } // не проверяли — пробуем; проверяли и не прошло — пропускаем
	seed := func(kind string) float64 {                    // оценка скорости из теста, пока нет своих замеров
		if res == nil {
			return 0
		}
		switch kind {
		case "udp":
			if res.Cached != nil {
				return res.Cached.Med
			}
		case "doh":
			if res.DoHRes != nil && res.DoHRes.OK {
				return res.DoHRes.WarmMs
			}
		case "dot":
			if res.DoTRes != nil && res.DoTRes.OK {
				return res.DoTRes.WarmMs
			}
		}
		return 0
	}
	mk := func(kind, addr, host string) upstream {
		return upstream{label: srv.IPs[0] + " · " + map[string]string{"udp": "UDP", "dot": "DoT", "doh": "DoH"}[kind], kind: kind, addr: addr, host: host, key: kind + "|" + addr + "|" + host, seedMs: seed(kind)}
	}
	add := func(kind string) {
		switch kind {
		case "doh":
			if srv.DoH != "" && (ep.Proto == "doh" || okEnc(resDoH(res))) {
				out = append(out, mk("doh", net.JoinHostPort(ip, strconv.Itoa(dohPort)), srv.DoH))
			}
		case "dot":
			if srv.DoT != "" && (ep.Proto == "dot" || okEnc(resDoT(res))) {
				out = append(out, mk("dot", net.JoinHostPort(ip, strconv.Itoa(dotPort)), srv.DoT))
			}
		case "udp":
			out = append(out, mk("udp", net.JoinHostPort(ip, strconv.Itoa(udpPort)), ""))
		}
	}
	if ep.Proto == "auto" || ep.Proto == "" {
		for _, k := range []string{"doh", "dot", "udp"} {
			add(k)
		}
	} else {
		add(ep.Proto)
	}
	return out
}

func resDoH(r *Result) *Enc {
	if r == nil {
		return nil
	}
	return r.DoHRes
}

func resDoT(r *Result) *Enc {
	if r == nil {
		return nil
	}
	return r.DoTRes
}

func (p *Proxy) upstreams(eps []Endpoint) []upstream {
	var out []upstream
	for _, ep := range eps {
		out = append(out, p.resolve(ep)...)
	}
	return out
}

// ---------- транспорт ----------

func udpExchange(ctx context.Context, addr string, pkt []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })() // отмена (например, проигрыш в гонке) прерывает ожидание
	if _, err := c.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && buf[0] == pkt[0] && buf[1] == pkt[1] && buf[2]&0x80 != 0 {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func readFramed(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeFramed(c net.Conn, pkt []byte) error {
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(pkt))), pkt...))
	return err
}

func framedExchange(c net.Conn, pkt []byte, timeout time.Duration) ([]byte, error) {
	c.SetDeadline(time.Now().Add(timeout))
	if err := writeFramed(c, pkt); err != nil {
		return nil, err
	}
	for {
		r, err := readFramed(c)
		if err != nil {
			return nil, err
		}
		if len(r) >= 12 && r[0] == pkt[0] && r[1] == pkt[1] {
			return r, nil
		}
	}
}

func tcpExchange(ctx context.Context, addr string, pkt []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })()
	return framedExchange(c, pkt, timeout)
}

// dotPool — небольшой пул соединений DNS-over-TLS: повторное использование соединения даёт
// отклик в единицы миллисекунд вместо нового TLS-рукопожатия на каждый запрос.
type dotPool struct {
	addr, host string
	mu         sync.Mutex
	idle       []*dotConn
}

type dotConn struct {
	c    *tls.Conn
	used time.Time
}

func (d *dotPool) get(ctx context.Context, timeout time.Duration) (*tls.Conn, bool, error) {
	d.mu.Lock()
	for len(d.idle) > 0 {
		dc := d.idle[len(d.idle)-1]
		d.idle = d.idle[:len(d.idle)-1]
		if time.Since(dc.used) < 20*time.Second {
			d.mu.Unlock()
			return dc.c, true, nil
		}
		dc.c.Close()
	}
	d.mu.Unlock()
	nd := &net.Dialer{Timeout: timeout}
	raw, err := nd.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, false, err
	}
	c := tls.Client(raw, &tls.Config{ServerName: d.host, MinVersion: tls.VersionTLS12, RootCAs: tlsRoots})
	raw.SetDeadline(time.Now().Add(timeout))
	if err := c.Handshake(); err != nil {
		raw.Close()
		return nil, false, err
	}
	return c, false, nil
}

func (d *dotPool) put(c *tls.Conn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.idle) >= 4 {
		c.Close()
		return
	}
	d.idle = append(d.idle, &dotConn{c, time.Now()})
}

func (d *dotPool) exchange(ctx context.Context, pkt []byte, timeout time.Duration) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		c, reused, err := d.get(ctx, timeout)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
		r, err := framedExchange(c, pkt, timeout)
		stop()
		if err == nil {
			d.put(c)
			return r, nil
		}
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !reused { // свежее соединение не сработало — повторять нет смысла
			return nil, err
		}
	}
	return nil, errors.New("DoT: соединение не восстановилось")
}

func (p *Proxy) dohClient(u upstream) *http.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := u.addr + "|" + u.host
	if c, ok := p.doh[key]; ok {
		return c
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	c := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: tlsRoots}, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		// всегда соединяемся с IP сервера напрямую: имя через системный DNS не ищем, иначе запрос зациклится на нас самих
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", u.addr)
		},
	}}
	p.doh[key] = c
	return c
}

func (p *Proxy) exchange(ctx context.Context, u upstream, pkt []byte, tcp bool) ([]byte, error) {
	switch u.kind {
	case "udp":
		if tcp {
			return tcpExchange(ctx, u.addr, pkt, 3*time.Second)
		}
		return udpExchange(ctx, u.addr, pkt, 1500*time.Millisecond)
	case "dot":
		p.mu.Lock()
		pool := p.dot[u.addr+"|"+u.host]
		if pool == nil {
			pool = &dotPool{addr: u.addr, host: u.host}
			p.dot[u.addr+"|"+u.host] = pool
		}
		p.mu.Unlock()
		return pool.exchange(ctx, pkt, 3*time.Second)
	case "doh":
		req, _ := http.NewRequestWithContext(ctx, "POST", u.host, strings.NewReader(string(pkt)))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := p.dohClient(u).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 65535))
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if len(b) < 12 || b[0] != pkt[0] || b[1] != pkt[1] {
			return nil, errors.New("неверный ответ")
		}
		return b, nil
	}
	return nil, errors.New("неизвестный тип сервера")
}

// ---------- обработка запроса ----------

func (p *Proxy) addLog(e ProxyLog) {
	p.total.Add(1)
	p.sumMicros.Add(int64(e.Ms * 1000))
	switch e.Status {
	case "cache":
		p.cached.Add(1)
	case "block":
		p.blocked.Add(1)
	case "error":
		p.errs.Add(1)
	}
	p.mu.Lock()
	p.logs = append(p.logs, e)
	if len(p.logs) > 300 {
		p.logs = p.logs[len(p.logs)-300:]
	}
	p.mu.Unlock()
}

// handle обрабатывает один запрос клиента и возвращает готовый ответ (nil — не отвечать).
func (p *Proxy) handle(ctx context.Context, pkt []byte, tcp bool) []byte {
	start := time.Now()
	q, ok := parseQuery(pkt)
	p.mu.Lock()
	cfg := p.cfg
	p.mu.Unlock()
	logf := func(rule, up, status string, rcode int) {
		p.addLog(ProxyLog{T: time.Now().Format("15:04:05"), Name: q.name, Type: qtypeName(q.qtype), Rule: rule, Up: up, Ms: float64(time.Since(start).Microseconds()) / 1000, Status: status, RCode: rcode})
	}
	if !ok { // нестандартный запрос — просто пересылаем на основной сервер
		if r, _, err := p.query(ctx, p.groups(cfg.Default), cfg.Strategy, pkt, tcp); err == nil {
			return r
		}
		return nil
	}
	rule := cfg.match(q.name)
	ruleName := "по умолчанию"
	eps := cfg.Default
	if rule != nil {
		ruleName = rule.Pattern
		if rule.Action == "block" {
			logf(ruleName, "—", "block", 0)
			return finishUDP(blockReply(pkt, q, cfg.BlockMode), q, tcp)
		}
		eps = rule.Upstream
	} else if l := p.listMatch(q.name); l != nil { // правила пользователя сильнее списков; исключения сильнее списков
		ruleName = "список: " + l.src.Name
		l.rt.blocked.Add(1)
		if l.src.Action == "block" {
			logf(ruleName, "—", "block", 0)
			return finishUDP(blockReply(pkt, q, cfg.BlockMode), q, tcp)
		}
		eps = l.src.Upstream
	}
	key := ""
	if cfg.Cache {
		key = fmt.Sprintf("%s|%d|%d|%t|%s", q.name, q.qtype, q.qclass, q.do, ruleName)
		if r, hit := p.cache.get(key); hit {
			r[0], r[1] = pkt[0], pkt[1]
			logf(ruleName, "кэш", "cache", int(binary.BigEndian.Uint16(r[2:])&0xF))
			return finishUDP(r, q, tcp)
		}
	}
	r, u, err := p.query(ctx, p.groups(eps), cfg.Strategy, pkt, tcp)
	if err != nil {
		logf(ruleName, shortErr(err), "error", 2)
		return finishUDP(reply(pkt, q, 2), q, tcp)
	}
	if cfg.Cache {
		if ttl, ok := respTTL(r); ok {
			if ttl > 3600 {
				ttl = 3600
			}
			p.cache.set(key, r, time.Duration(ttl)*time.Second)
		}
	}
	logf(ruleName, u.label, "ok", int(binary.BigEndian.Uint16(r[2:])&0xF))
	return finishUDP(r, q, tcp)
}

// finishUDP: если ответ не помещается в UDP-буфер клиента — отдаём усечённый ответ (клиент повторит по TCP).
func finishUDP(r []byte, q query, tcp bool) []byte {
	if tcp || len(r) <= q.udpSize {
		return r
	}
	t := make([]byte, 12, q.qEnd)
	copy(t, r[:12])
	binary.BigEndian.PutUint16(t[2:], binary.BigEndian.Uint16(r[2:])|0x0200)
	binary.BigEndian.PutUint16(t[4:], 1)
	copy(t[6:12], make([]byte, 6))
	if e, err := skipName(r, 12); err == nil && e+4 <= len(r) { // вопрос берём из ответа сразу после заголовка
		t = append(t, r[12:e+4]...)
	}
	return t
}

// ---------- сервер ----------

func (p *Proxy) Start(listen string) error {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return errors.New("прокси уже запущен")
	}
	p.mu.Unlock()
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return fmt.Errorf("не удалось занять %s (UDP): %v — возможно, порт занят другой программой", listen, shortErr(err))
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String()) // TCP на том же порту, что и UDP
	if err != nil {
		ln = nil // без TCP тоже можно: клиенты спросят по UDP
	}
	p.mu.Lock()
	p.pc, p.tcp, p.listen, p.running = pc, ln, pc.LocalAddr().String(), true
	p.stopPr = make(chan struct{})
	stop := p.stopPr
	p.mu.Unlock()
	go p.probeLoop(stop)
	go p.serveUDP(pc)
	if ln != nil {
		go p.serveTCP(ln)
	}
	return nil
}

func (p *Proxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running {
		return
	}
	close(p.stopPr)
	p.pc.Close()
	if p.tcp != nil {
		p.tcp.Close()
	}
	for _, d := range p.dot {
		d.mu.Lock()
		for _, c := range d.idle {
			c.c.Close()
		}
		d.idle = nil
		d.mu.Unlock()
	}
	p.running = false
}

func (p *Proxy) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		p.sem <- struct{}{}
		go func() {
			defer func() { <-p.sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			if r := p.handle(ctx, pkt, false); r != nil {
				pc.WriteTo(r, addr)
			}
		}()
	}
}

func (p *Proxy) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				pkt, err := readFramed(c)
				if err != nil {
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				r := p.handle(ctx, pkt, true)
				cancel()
				if r == nil {
					return
				}
				c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if writeFramed(c, r) != nil {
					return
				}
			}
		}()
	}
}

// ProxyState — состояние прокси для интерфейса.
type ProxyState struct {
	Running bool         `json:"running"`
	Listen  string       `json:"listen"`
	Config  ProxyConfig  `json:"config"`
	Stats   ProxyStats   `json:"stats"`
	Log     []ProxyLog   `json:"log"`
	Servers []UpStat     `json:"servers"` // скорость серверов, по которым идёт выбор
	Lists   []ListStatus `json:"lists"`
}

func (p *Proxy) State() ProxyState {
	run, listen := p.Running()
	p.mu.Lock()
	logs := append([]ProxyLog{}, p.logs...) // не nil: в JSON должен быть [], а не null
	cfg := p.cfg
	p.mu.Unlock()
	for i, j := 0, len(logs)-1; i < j; i, j = i+1, j-1 { // свежие сверху
		logs[i], logs[j] = logs[j], logs[i]
	}
	if len(logs) > 100 {
		logs = logs[:100]
	}
	st := ProxyStats{Total: p.total.Load(), Cached: p.cached.Load(), Blocked: p.blocked.Load(), Errors: p.errs.Load()}
	if st.Total > 0 {
		st.AvgMs = float64(p.sumMicros.Load()) / 1000 / float64(st.Total)
	}
	if cfg.Default == nil {
		cfg.Default = []Endpoint{}
	}
	if cfg.Rules == nil {
		cfg.Rules = []Rule{}
	}
	if cfg.Lists == nil {
		cfg.Lists = []ListSource{}
	}
	if cfg.Allow == nil {
		cfg.Allow = []string{}
	}
	return ProxyState{Running: run, Listen: listen, Config: cfg, Stats: st, Log: logs, Servers: p.upStats(), Lists: p.listStatuses()}
}
