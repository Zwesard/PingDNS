package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxCustomText = 400 << 10 // свой список, введённый вручную
	listStaleAge  = 7 * 24 * time.Hour
)

var maxListBytes int64 = 40 << 20 // больше не скачиваем: защита памяти и трафика (переменная — чтобы проверить в тестах)

var listIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,30}$`)

// Эти домены не блокируются списками никогда: без них ломаются проверка связи Windows и сама программа.
var builtinAllow = []string{"github.com", "githubusercontent.com", "msftconnecttest.com", "msftncsi.com"}

// ---------- множество доменов ----------

func fnv64(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// domainSet хранит только 64-битные хэши доменов (8 байт на запись): миллион доменов — около 8 МБ.
type domainSet struct{ h []uint64 }

func buildSet(hs []uint64) *domainSet {
	sort.Slice(hs, func(i, j int) bool { return hs[i] < hs[j] })
	out := hs[:0]
	for i, v := range hs {
		if i == 0 || v != hs[i-1] {
			out = append(out, v)
		}
	}
	return &domainSet{h: append([]uint64(nil), out...)}
}

func (s *domainSet) has(h uint64) bool {
	i := sort.Search(len(s.h), func(i int) bool { return s.h[i] >= h })
	return i < len(s.h) && s.h[i] == h
}

// matches: есть ли в множестве сам домен или любой его родитель (a.b.c → a.b.c, b.c, c).
func (s *domainSet) matches(name string) bool {
	if s == nil || len(s.h) == 0 {
		return false
	}
	for i := 0; ; {
		if s.has(fnv64(name[i:])) {
			return true
		}
		j := strings.IndexByte(name[i:], '.')
		if j < 0 {
			return false
		}
		i += j + 1
	}
}

// ---------- разбор списков ----------

type parsed struct {
	block, allow []uint64
	skipped      int
}

var hostsJunk = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true}

// parseList понимает форматы: hosts («0.0.0.0 example.com»), просто домены, «*.example.com»,
// AdGuard («||example.com^», исключения «@@||example.com^»). Шаблоны, которые не выразить как «домен и поддомены»
// (звёздочка посередине, пути, модификаторы $), пропускаются.
func parseList(r io.Reader, allowTLD bool) (parsed, error) {
	var res parsed
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	add := func(d string, exception bool) {
		d = strings.ToLower(strings.Trim(strings.TrimPrefix(d, "*."), "."))
		if d == "" || net.ParseIP(d) != nil || hostsJunk[d] || len(d) > 253 || !patRe.MatchString(d) || (!allowTLD && !strings.Contains(d, ".")) {
			res.skipped++
			return
		}
		if exception {
			res.allow = append(res.allow, fnv64(d))
		} else {
			res.block = append(res.block, fnv64(d))
		}
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		switch line[0] {
		case '#', '!', ';', '[':
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		exception := strings.HasPrefix(line, "@@")
		line = strings.TrimPrefix(line, "@@")
		if strings.HasPrefix(line, "||") {
			line = line[2:]
			if i := strings.IndexAny(line, "^/$|"); i >= 0 {
				if line[i:] != "^" {
					res.skipped++
					continue
				}
				line = line[:i]
			}
			add(line, exception)
			continue
		}
		f := strings.Fields(line)
		switch {
		case len(f) >= 2 && net.ParseIP(f[0]) != nil:
			for _, d := range f[1:] {
				add(d, exception)
			}
		case len(f) == 1:
			add(f[0], exception)
		default:
			res.skipped++
		}
	}
	return res, sc.Err()
}

// ---------- настройка списков ----------

// ListSource — один список блокировки: по ссылке или введённый вручную.
type ListSource struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	URL      string     `json:"url,omitempty"`
	Text     string     `json:"text,omitempty"` // «свой список»: домены по одному в строке
	Enabled  bool       `json:"enabled"`
	Action   string     `json:"action"` // block | forward
	Upstream []Endpoint `json:"upstream,omitempty"`
}

func (c *ProxyConfig) normalizeLists() error {
	switch c.BlockMode {
	case "":
		c.BlockMode = "nxdomain"
	case "nxdomain", "null":
	default:
		return fmt.Errorf("неизвестный способ блокировки «%s»", c.BlockMode)
	}
	if len(c.Allow) > 500 {
		return errors.New("не больше 500 исключений")
	}
	seen := map[string]bool{}
	var allow []string
	for _, a := range c.Allow {
		if strings.TrimSpace(a) == "" {
			continue
		}
		p, err := normPattern(a)
		if err != nil {
			return err
		}
		if !seen[p] {
			seen[p] = true
			allow = append(allow, p)
		}
	}
	c.Allow = allow
	if len(c.Lists) > 20 {
		return errors.New("не больше 20 списков")
	}
	ids := map[string]bool{}
	for i := range c.Lists {
		l := &c.Lists[i]
		l.ID = strings.ToLower(strings.TrimSpace(l.ID))
		if !listIDRe.MatchString(l.ID) {
			return fmt.Errorf("недопустимый идентификатор списка «%s»", l.ID)
		}
		if ids[l.ID] {
			return fmt.Errorf("список «%s» повторяется", l.ID)
		}
		ids[l.ID] = true
		if l.Name = strings.TrimSpace(l.Name); l.Name == "" {
			l.Name = l.ID
		}
		if len([]rune(l.Name)) > 60 {
			return errors.New("слишком длинное название списка")
		}
		l.URL = strings.TrimSpace(l.URL)
		if l.URL != "" {
			u, err := url.Parse(l.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(l.URL) > 500 {
				return fmt.Errorf("список «%s»: нужна ссылка http:// или https://", l.Name)
			}
			l.Text = ""
		}
		if len(l.Text) > maxCustomText {
			return fmt.Errorf("список «%s» слишком большой (не больше %d КБ)", l.Name, maxCustomText>>10)
		}
		switch l.Action {
		case "block":
			l.Upstream = nil
		case "forward":
			if len(l.Upstream) == 0 {
				return fmt.Errorf("для списка «%s» не выбран сервер", l.Name)
			}
			if err := normEndpoints(l.Upstream); err != nil {
				return err
			}
		default:
			return fmt.Errorf("список «%s»: неизвестное действие", l.Name)
		}
	}
	return nil
}

// ---------- каталог ----------

type CatalogItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Desc     string `json:"desc"`
	URL      string `json:"url"`
	Approx   int    `json:"approx"` // примерное число доменов на момент проверки
}

// Адреса проверены на доступность; размеры — на момент выпуска, фактическое число доменов программа покажет после загрузки.
var catalog = []CatalogItem{
	{"stevenblack", "StevenBlack — реклама и вредоносные", "Реклама и трекеры", "Популярный сводный список (формат hosts). Хороший первый выбор.", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", 93000},
	{"adguard", "AdGuard DNS filter", "Реклама и трекеры", "Список AdGuard для DNS-блокировки рекламы и трекеров.", "https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/main/assets/filter_1.txt", 206000},
	{"hagezi-light", "HaGeZi Light", "Реклама и трекеры", "Лёгкий список: меньше всего ложных срабатываний.", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt", 92000},
	{"hagezi-pro", "HaGeZi Pro", "Реклама и трекеры", "Сильнее блокирует рекламу, трекеры и вредоносное; иногда ломает мелкие сайты.", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt", 237000},
	{"blp-ads", "Blocklist Project — реклама", "Реклама и трекеры", "Рекламные домены (около 7 МБ).", "https://raw.githubusercontent.com/blocklistproject/Lists/master/ads.txt", 236000},
	{"blp-tracking", "Blocklist Project — трекеры", "Реклама и трекеры", "Домены слежения и телеметрии.", "https://raw.githubusercontent.com/blocklistproject/Lists/master/tracking.txt", 144000},
	{"blp-phishing", "Blocklist Project — фишинг", "Вредоносные и мошеннические", "Фишинговые домены (около 6 МБ).", "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt", 190000},
	{"blp-scam", "Blocklist Project — мошенничество", "Вредоносные и мошеннические", "Небольшой список мошеннических сайтов.", "https://raw.githubusercontent.com/blocklistproject/Lists/master/scam.txt", 8500},
}

// ---------- загрузка и кэш на диске ----------

var listsDir = func() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "PingDNS", "lists")
}

func listFile(id string) string { return filepath.Join(listsDir(), id+".txt") }

// downloadList скачивает список в кэш. Старая копия заменяется только если в новой нашлись домены.
func downloadList(ctx context.Context, src ListSource) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", src.URL, nil)
	req.Header.Set("User-Agent", "PingDNS/"+Version)
	resp, err := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if err != nil {
		return fmt.Errorf("не удалось скачать: %v", shortErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("сервер ответил %d", resp.StatusCode)
	}
	if resp.ContentLength > maxListBytes {
		return fmt.Errorf("список слишком большой (больше %d МБ)", maxListBytes>>20)
	}
	if err := os.MkdirAll(listsDir(), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(listsDir(), src.ID+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxListBytes+1))
	tmp.Close()
	if err != nil {
		return fmt.Errorf("обрыв загрузки: %v", shortErr(err))
	}
	if n > maxListBytes {
		return fmt.Errorf("список слишком большой (больше %d МБ)", maxListBytes>>20)
	}
	f, err := os.Open(tmp.Name())
	if err != nil {
		return err
	}
	res, perr := parseList(f, false)
	f.Close()
	if perr != nil || len(res.block) == 0 {
		return errors.New("в файле не найдено доменов — это не список блокировки")
	}
	return os.Rename(tmp.Name(), listFile(src.ID))
}

// ---------- состояние ----------

type listRuntime struct {
	loading bool
	err     string
	count   int
	updated time.Time
	blocked atomic.Int64
}

type loadedList struct {
	src        ListSource
	set, allow *domainSet
	rt         *listRuntime
}

// ListStatus — состояние списка для интерфейса.
type ListStatus struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // ok | loading | error | empty (ещё не загружен) | off
	Count   int    `json:"count"`
	Updated int64  `json:"updated"`
	Err     string `json:"err,omitempty"`
	Blocked int64  `json:"blocked"`
}

func (p *Proxy) runtimeFor(id string) *listRuntime {
	rt := p.lrt[id]
	if rt == nil {
		rt = &listRuntime{}
		p.lrt[id] = rt
	}
	return rt
}

// reloadLists перечитывает списки (из кэша на диске или собственный текст) и исключения.
func (p *Proxy) reloadLists() {
	cfg := p.Config()
	var out []*loadedList
	for _, src := range cfg.Lists {
		p.mu.Lock()
		rt := p.runtimeFor(src.ID)
		p.mu.Unlock()
		rt.count = 0
		if !src.Enabled {
			continue
		}
		var res parsed
		var err error
		var mtime time.Time
		if src.URL == "" {
			res, err = parseList(strings.NewReader(src.Text), true)
			mtime = time.Now()
		} else if f, ferr := os.Open(listFile(src.ID)); ferr == nil {
			if st, serr := f.Stat(); serr == nil {
				mtime = st.ModTime()
			}
			res, err = parseList(f, false)
			f.Close()
		}
		if err != nil {
			rt.err = err.Error()
			continue
		}
		rt.count, rt.updated = len(res.block), mtime
		ll := &loadedList{src: src, set: buildSet(res.block), rt: rt}
		if len(res.allow) > 0 {
			ll.allow = buildSet(res.allow)
		}
		out = append(out, ll)
	}
	var ah []uint64
	for _, a := range append(append([]string{}, builtinAllow...), cfg.Allow...) {
		ah = append(ah, fnv64(a))
	}
	p.mu.Lock()
	p.lists, p.allowSet = out, buildSet(ah)
	p.mu.Unlock()
	p.cache.clear()
}

// listMatch возвращает список, который блокирует (или перенаправляет) имя.
func (p *Proxy) listMatch(name string) *loadedList {
	p.mu.Lock()
	lists, allow := p.lists, p.allowSet
	p.mu.Unlock()
	if len(lists) == 0 || allow.matches(name) {
		return nil
	}
	for _, l := range lists {
		if l.set.matches(name) && !l.allow.matches(name) {
			return l
		}
	}
	return nil
}

// UpdateLists скачивает списки по ссылкам (ids пусто — все включённые) в фоне.
func (p *Proxy) UpdateLists(ids []string) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var todo []ListSource
	for _, s := range p.Config().Lists {
		if s.URL != "" && s.Enabled && (len(want) == 0 || want[s.ID]) {
			todo = append(todo, s)
		}
	}
	p.mu.Lock()
	for _, s := range todo {
		p.runtimeFor(s.ID).loading = true
	}
	p.mu.Unlock()
	go func() {
		for _, s := range todo {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			err := downloadList(ctx, s)
			cancel()
			p.mu.Lock()
			rt := p.runtimeFor(s.ID)
			rt.loading = false
			if err != nil {
				rt.err = err.Error()
			} else {
				rt.err = ""
			}
			p.mu.Unlock()
			if p.logHook != nil {
				if err != nil {
					p.logHook("warn", "Список «%s»: %v", s.Name, err)
				} else {
					p.logHook("info", "Список «%s» обновлён", s.Name)
				}
			}
		}
		p.reloadLists()
		if p.logHook != nil {
			p.logHook("info", "Списки блокировки обновлены")
		}
	}()
}

// listsStale: есть ли включённые списки, которых нет на диске или они старше недели.
func (p *Proxy) listsStale() bool {
	for _, s := range p.Config().Lists {
		if s.URL == "" || !s.Enabled {
			continue
		}
		st, err := os.Stat(listFile(s.ID))
		if err != nil || time.Since(st.ModTime()) > listStaleAge {
			return true
		}
	}
	return false
}

func (p *Proxy) listStatuses() []ListStatus {
	cfg := p.Config()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []ListStatus{}
	for _, s := range cfg.Lists {
		rt := p.runtimeFor(s.ID)
		st := ListStatus{ID: s.ID, Count: rt.count, Err: rt.err, Blocked: rt.blocked.Load()}
		if !rt.updated.IsZero() {
			st.Updated = rt.updated.Unix()
		}
		switch {
		case !s.Enabled:
			st.Status = "off"
		case rt.loading:
			st.Status = "loading"
		case rt.err != "":
			st.Status = "error"
		case rt.count == 0 && s.URL != "":
			st.Status = "empty"
		default:
			st.Status = "ok"
		}
		out = append(out, st)
	}
	return out
}

// ---------- ответ на блокировку ----------

// blockReply: NXDOMAIN или (режим null) адрес-пустышка 0.0.0.0 / :: — приложение сразу получает отказ, а не ошибку DNS.
func blockReply(pkt []byte, q query, mode string) []byte {
	if mode != "null" {
		return reply(pkt, q, 3)
	}
	r := reply(pkt, q, 0)
	var rdata []byte
	switch q.qtype {
	case TypeA:
		rdata = make([]byte, 4)
	case 28: // AAAA
		rdata = make([]byte, 16)
	default:
		return r // NOERROR без данных
	}
	r = append(r, 0xC0, 0x0C, byte(q.qtype>>8), byte(q.qtype), 0, 1, 0, 0, 1, 0x2C, byte(len(rdata)>>8), byte(len(rdata)))
	r = append(r, rdata...)
	r[6], r[7] = 0, 1
	return r
}
