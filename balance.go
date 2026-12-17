package main

import (
	"context"
	"errors"
	"math/rand"
	"sort"
	"time"
)

// Стратегии выбора сервера, когда их несколько:
//
//	order   — по порядку, следующий только при сбое (как раньше);
//	fastest — самый быстрый по измерениям;
//	p2      — случайный из двух самых быстрых (нагрузка делится, медленные не используются);
//	race    — запрос уходит двум самым быстрым сразу, берётся тот, кто ответил первым.
const (
	stratOrder   = "order"
	stratFastest = "fastest"
	stratP2      = "p2"
	stratRace    = "race"
)

// latStat — измеренная скорость одного способа подключения (сервер + протокол).
type latStat struct {
	ewma      float64 // скользящее среднее времени ответа, мс
	n         int     // сколько замеров
	queries   int64
	fails     int
	last      time.Time
	failUntil time.Time // до этого момента сервер считается неисправным и пробуется в последнюю очередь
}

const (
	defaultLatMs = 100.0 // пока ничего не известно о сервере
	probeEvery   = 20 * time.Second
	probeStale   = 60 * time.Second
)

func (p *Proxy) recordOK(key string, ms float64) {
	p.latMu.Lock()
	defer p.latMu.Unlock()
	st := p.lat[key]
	if st == nil {
		st = &latStat{}
		p.lat[key] = st
	}
	if st.n == 0 {
		st.ewma = ms
	} else {
		st.ewma = 0.7*st.ewma + 0.3*ms
	}
	st.n++
	st.queries++
	st.fails, st.failUntil, st.last = 0, time.Time{}, time.Now()
}

// recordFail отодвигает сервер: 15 с, затем 30, 60 и до 120 с при повторных сбоях.
func (p *Proxy) recordFail(key string) {
	p.latMu.Lock()
	defer p.latMu.Unlock()
	st := p.lat[key]
	if st == nil {
		st = &latStat{}
		p.lat[key] = st
	}
	st.fails++
	d := 15 * time.Second << uint(min(st.fails-1, 3))
	st.failUntil, st.last = time.Now().Add(d), time.Now()
}

func (p *Proxy) isDown(key string) bool {
	p.latMu.Lock()
	defer p.latMu.Unlock()
	st := p.lat[key]
	return st != nil && time.Now().Before(st.failUntil)
}

// groups: по одной группе на сервер; внутри группы способы идут от предпочтительного (DoH → DoT → UDP).
func (p *Proxy) groups(eps []Endpoint) [][]upstream {
	var out [][]upstream
	for _, ep := range eps {
		if g := p.resolve(ep); len(g) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// groupLat — ожидаемое время ответа группы по первому исправному способу; down — исправных способов нет.
func (p *Proxy) groupLat(g []upstream) (ms float64, down bool) {
	p.latMu.Lock()
	defer p.latMu.Unlock()
	now := time.Now()
	for _, u := range g {
		st := p.lat[u.key]
		if st != nil && now.Before(st.failUntil) {
			continue
		}
		if st != nil && st.n > 0 {
			return st.ewma, false
		}
		if u.seedMs > 0 {
			return u.seedMs, false
		}
		return defaultLatMs, false
	}
	return defaultLatMs, true
}

// rank упорядочивает группы по стратегии. Неисправные всегда в конце.
func (p *Proxy) rank(gs [][]upstream, strategy string) [][]upstream {
	type item struct {
		g    []upstream
		lat  float64
		down bool
	}
	items := make([]item, len(gs))
	for i, g := range gs {
		l, d := p.groupLat(g)
		items[i] = item{g, l, d}
	}
	less := func(a, b item) bool {
		return a.down != b.down && b.down || (a.down == b.down && strategy != stratOrder && a.lat < b.lat)
	}
	sort.SliceStable(items, func(i, j int) bool { return less(items[i], items[j]) })
	if strategy == stratP2 && len(items) >= 2 && !items[1].down && rand.Intn(2) == 0 {
		items[0], items[1] = items[1], items[0]
	}
	out := make([][]upstream, len(items))
	for i, it := range items {
		out[i] = it.g
	}
	return out
}

// tryGroup пробует способы одного сервера: сначала исправные, затем отодвинутые.
func (p *Proxy) tryGroup(ctx context.Context, g []upstream, pkt []byte, tcp bool) ([]byte, upstream, error) {
	var order []upstream
	for _, u := range g {
		if !p.isDown(u.key) {
			order = append(order, u)
		}
	}
	for _, u := range g {
		if p.isDown(u.key) {
			order = append(order, u)
		}
	}
	var last error = errors.New("нет способов подключения")
	for _, u := range order {
		t0 := time.Now()
		r, err := p.exchange(ctx, u, pkt, tcp)
		if err == nil {
			p.recordOK(u.key, float64(time.Since(t0).Microseconds())/1000)
			return r, u, nil
		}
		if ctx.Err() == nil { // сбой по вине сервера, а не отмена нами проигравшего в гонке
			p.recordFail(u.key)
		}
		last = err
	}
	return nil, upstream{}, last
}

type raced struct {
	r   []byte
	u   upstream
	err error
}

// query выполняет запрос по группам серверов согласно стратегии.
func (p *Proxy) query(ctx context.Context, gs [][]upstream, strategy string, pkt []byte, tcp bool) ([]byte, upstream, error) {
	if len(gs) == 0 {
		return nil, upstream{}, errors.New("не настроен ни один сервер")
	}
	gs = p.rank(gs, strategy)
	rest := gs
	if strategy == stratRace && len(gs) >= 2 {
		rctx, cancel := context.WithCancel(ctx)
		ch := make(chan raced, 2)
		for _, g := range gs[:2] {
			go func(g []upstream) {
				r, u, err := p.tryGroup(rctx, g, pkt, tcp)
				ch <- raced{r, u, err}
			}(g)
		}
		for i := 0; i < 2; i++ {
			if x := <-ch; x.err == nil {
				cancel() // проигравший отменяется и не считается сбойным
				return x.r, x.u, nil
			}
		}
		cancel()
		rest = gs[2:]
	}
	var last error = errors.New("не настроен ни один сервер")
	for _, g := range rest {
		r, u, err := p.tryGroup(ctx, g, pkt, tcp)
		if err == nil {
			return r, u, nil
		}
		last = err
	}
	return nil, upstream{}, last
}

// ---------- фоновые пробы ----------

func (p *Proxy) knownUpstreams() []upstream {
	cfg := p.Config()
	seen := map[string]bool{}
	var out []upstream
	add := func(eps []Endpoint) {
		for _, g := range p.groups(eps) {
			for _, u := range g {
				if !seen[u.key] && len(out) < 24 {
					seen[u.key] = true
					out = append(out, u)
				}
			}
		}
	}
	add(cfg.Default)
	for _, r := range cfg.Rules {
		add(r.Upstream)
	}
	for _, l := range cfg.Lists {
		if l.Enabled && l.Action == "forward" {
			add(l.Upstream)
		}
	}
	return out
}

func (p *Proxy) probeOne(u upstream) {
	_, pkt := buildQuery("example.com", TypeA, false)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	t0 := time.Now()
	if _, err := p.exchange(ctx, u, pkt, false); err == nil {
		p.recordOK(u.key, float64(time.Since(t0).Microseconds())/1000)
	} else {
		p.recordFail(u.key)
	}
}

// probeAll измеряет серверы, по которым давно нет данных (force — все сразу).
func (p *Proxy) probeAll(force bool) {
	sem := make(chan struct{}, 8)
	for _, u := range p.knownUpstreams() {
		p.latMu.Lock()
		st := p.lat[u.key]
		stale := force || st == nil || time.Since(st.last) > probeStale
		p.latMu.Unlock()
		if !stale {
			continue
		}
		sem <- struct{}{}
		go func(u upstream) {
			defer func() { <-sem }()
			p.probeOne(u)
		}(u)
	}
}

func (p *Proxy) probeLoop(stop <-chan struct{}) {
	p.probeAll(true)
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			p.probeAll(false)
		}
	}
}

// UpStat — скорость одного способа подключения для интерфейса.
type UpStat struct {
	Label   string  `json:"label"`
	Ms      float64 `json:"ms"`
	N       int     `json:"n"`
	Queries int64   `json:"queries"`
	Down    bool    `json:"down"`
}

func (p *Proxy) upStats() []UpStat {
	out := []UpStat{}
	for _, u := range p.knownUpstreams() {
		s := UpStat{Label: u.label, Ms: u.seedMs}
		p.latMu.Lock()
		if st := p.lat[u.key]; st != nil {
			if st.n > 0 {
				s.Ms = st.ewma
			}
			s.N, s.Queries, s.Down = st.n, st.queries, time.Now().Before(st.failUntil)
		}
		p.latMu.Unlock()
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Down != out[j].Down {
			return out[j].Down
		}
		return out[i].Ms < out[j].Ms
	})
	return out
}
