package main

import (
	"context"
	"net"
	"sort"
	"strconv"
	"time"
)

// Options — параметры теста (задаются в «Настройках»).
type Options struct {
	Queries   int      `json:"queries"`   // запросов в каждой серии
	TimeoutMs int      `json:"timeoutMs"` // таймаут одного запроса
	Workers   int      `json:"workers"`   // серверов проверяется параллельно
	Encrypted bool     `json:"encrypted"` // проверять DoT/DoH
	IPv6      bool     `json:"ipv6"`      // проверять IPv6-адреса (если у вас есть IPv6)
	Custom    []string `json:"custom"`    // свои адреса: ip или ip:порт
}

func (o *Options) norm() {
	if o.Queries < 2 || o.Queries > 15 {
		o.Queries = 5
	}
	if o.TimeoutMs < 300 || o.TimeoutMs > 8000 {
		o.TimeoutMs = 1500
	}
	if o.Workers < 1 || o.Workers > 32 {
		o.Workers = 8
	}
}

// Stat — статистика серии запросов, мс.
type Stat struct {
	Min float64 `json:"min"`
	Med float64 `json:"med"`
	Max float64 `json:"max"`
	N   int     `json:"n"`
}

func stat(xs []float64) *Stat {
	if len(xs) == 0 {
		return nil
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	med := s[len(s)/2]
	if len(s)%2 == 0 {
		med = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	return &Stat{Min: s[0], Med: med, Max: s[len(s)-1], N: len(s)}
}

// DomAns — ответ сервера по одному «проверочному» домену.
type DomAns struct {
	Got   bool
	RCode int
	IPs   []string
}

// Result — итог проверки одного адреса.
type Result struct {
	Server
	Status      string   `json:"status"` // pending | running | done | down
	Cached      *Stat    `json:"cached"`
	Uncached    *Stat    `json:"uncached"`
	RU          *Stat    `json:"ru"`
	Sent        int      `json:"sent"`
	Recv        int      `json:"recv"`
	Loss        float64  `json:"loss"`
	Hijack      bool     `json:"hijack"`
	HijackIP    string   `json:"hijackIp,omitempty"`
	DNSSEC      bool     `json:"dnssec"`
	Blocked     []string `json:"blocked"`
	BlockedN    int      `json:"blockedOf"`
	V6          *Stat    `json:"v6"` // из кэша, по IPv6
	DoTRes      *Enc     `json:"dotRes"`
	DoHRes      *Enc     `json:"dohRes"`
	EncBlocked  []string `json:"encBlocked"` // подменённые сайты по DoH/DoT
	EncBlockedN int      `json:"encBlockedOf"`
	Dpi         string   `json:"dpi"`    // bypass | safe | filtered | blocked | none | ""
	DpiWhy      string   `json:"dpiWhy"` // короткое объяснение
	Clean       bool     `json:"clean"`  // честный хотя бы по одному каналу
	Score       float64  `json:"score"`
	Rank        int      `json:"rank"`
	Err         string   `json:"err,omitempty"`

	Dom    map[string]DomAns `json:"-"`
	EncDom map[string]DomAns `json:"-"`
}

var (
	globalZones = []string{"wikipedia.org", "microsoft.com", "amazon.com", "github.com", "apple.com"}
	ruZones     = []string{"yandex.ru", "mail.ru", "ozon.ru", "avito.ru", "gosuslugi.ru"}
	// сайты, которые в РФ чаще всего режутся на уровне DNS провайдеров
	blockProbe = []string{"rutracker.org", "linkedin.com", "instagram.com", "facebook.com", "meduza.io", "torproject.org"}
)

func benchServer(ctx context.Context, srv Server, o Options) Result {
	r := Result{Server: srv, Status: "done", Dom: map[string]DomAns{}}
	to := time.Duration(o.TimeoutMs) * time.Millisecond
	addr := net.JoinHostPort(srv.IPs[0], strconv.Itoa(srv.Port))
	ask := func(name string, dnssec bool) (*Msg, time.Duration, bool) {
		id, pkt := buildQuery(name, TypeA, dnssec)
		m, d, err := queryUDP(ctx, addr, pkt, id, to)
		return m, d, err == nil
	}

	alive := false
	for i := 0; i < 3 && ctx.Err() == nil; i++ { // сначала проверка доступности
		if m, _, ok := ask("example.com", false); ok && m.RCode == 0 {
			alive = true
			break
		}
	}
	if ctx.Err() != nil {
		r.Status = "pending"
		return r
	}
	if !alive {
		r.Status, r.Err = "down", "нет ответа по UDP/53"
	} else {
		series := func(name func(i int) string) *Stat {
			var xs []float64
			for i := 0; i < o.Queries && ctx.Err() == nil; i++ {
				r.Sent++
				if m, d, ok := ask(name(i), false); ok && (m.RCode == 0 || m.RCode == 3) {
					r.Recv++
					xs = append(xs, ms(d))
				}
			}
			return stat(xs)
		}
		r.Cached = series(func(int) string { return "example.com" })
		r.Uncached = series(func(i int) string { return randLabel() + "." + globalZones[i%len(globalZones)] })
		r.RU = series(func(i int) string { return randLabel() + "." + ruZones[i%len(ruZones)] })
		if r.Sent > 0 {
			r.Loss = float64(r.Sent-r.Recv) * 100 / float64(r.Sent)
		}
		// подмена NXDOMAIN: домен .invalid существовать не может
		for _, n := range []string{randLabel() + ".invalid", randLabel() + ".example.com"} {
			if m, _, ok := ask(n, false); ok && m.RCode == 0 && m.ANCount > 0 {
				r.Hijack = true
				if len(m.IPs) > 0 {
					r.HijackIP = m.IPs[0].String()
				}
			}
		}
		if m, _, ok := ask("cloudflare.com", true); ok {
			r.DNSSEC = m.AD
		}
		for _, d := range blockProbe {
			if m, _, ok := ask(d, false); ok {
				a := DomAns{Got: true, RCode: m.RCode}
				for _, ip := range m.IPs {
					a.IPs = append(a.IPs, ip.String())
				}
				r.Dom[d] = a
			}
		}
	}
	if o.IPv6 && len(srv.IPv6) > 0 && !srv.Custom && ctx.Err() == nil {
		addr6 := net.JoinHostPort(srv.IPv6[0], strconv.Itoa(srv.Port))
		var xs []float64
		fails := 0
		for i := 0; i <= o.Queries && ctx.Err() == nil && fails < 2; i++ { // первый запрос — прогрев кэша
			id, pkt := buildQuery("example.com", TypeA, false)
			m, d, err := queryUDP(ctx, addr6, pkt, id, to)
			if err != nil || m.RCode != 0 {
				fails++
				continue
			}
			if i > 0 {
				xs = append(xs, ms(d))
			}
		}
		r.V6 = stat(xs)
	}
	if o.Encrypted && ctx.Err() == nil {
		if srv.DoT != "" && !srv.Custom {
			e := testDoT(ctx, srv.IPs[0], srv.DoT, 853, 2*to)
			r.DoTRes = &e
		}
		if srv.DoH != "" && !srv.Custom {
			e := testDoH(ctx, srv.IPs[0], srv.DoH, 2*to)
			r.DoHRes = &e
		}
		r.EncDom = map[string]DomAns{}
		for _, e := range []*Enc{r.DoTRes, r.DoHRes} { // DoH приоритетнее: он ближе к обычному HTTPS
			if e != nil && e.OK {
				for k, v := range e.Dom {
					r.EncDom[k] = v
				}
			}
		}
	}
	return r
}

// detectV6 проверяет, есть ли у вас рабочий IPv6: пробуем два крупных публичных резолвера.
func detectV6(ctx context.Context, timeout time.Duration) bool {
	for _, a := range []string{"[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"} {
		id, pkt := buildQuery("example.com", TypeA, false)
		if _, _, err := queryUDP(ctx, a, pkt, id, timeout); err == nil {
			return true
		}
	}
	return false
}
