package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------- проверка: какой DNS на самом деле использует роутер ----------

// namedServer — DNS-сервер для опроса (addr в виде ip:порт).
type namedServer struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// RouterProbe — ответ одного сервера на запрос whoami.akamai.net (адрес, с которого к Akamai пришёл запрос).
type RouterProbe struct {
	Name string   `json:"name"`
	Addr string   `json:"addr"`
	IPs  []string `json:"ips"`
	Err  string   `json:"err"`
	// Owner — кому принадлежит адрес (если опознан); Suspect — отвечал не тот, кого спрашивали (по UDP, возможен перехват).
	Owner   string `json:"owner"`
	Suspect bool   `json:"suspect"`
}

// RouterReport — итог проверки.
type RouterReport struct {
	Routers []RouterProbe `json:"routers"`
	Refs    []RouterProbe `json:"refs"`
	Verdict string        `json:"verdict"` // public / provider / other / unknown / none
	Detail  string        `json:"detail"`
}

// publicRefs — публичные серверы для сравнения.
func publicRefs() []namedServer {
	return []namedServer{
		{"Cloudflare", "1.1.1.1:53"},
		{"Google", "8.8.8.8:53"},
		{"Quad9", "9.9.9.9:53"},
		{"Яндекс", "77.88.8.8:53"},
	}
}

var whoamiName = "whoami.akamai.net"

func probeWhoami(ctx context.Context, s namedServer) RouterProbe {
	p := RouterProbe{Name: s.Name, Addr: s.Addr, IPs: []string{}}
	id, pkt := buildQuery(whoamiName, TypeA, false)
	m, _, err := queryUDP(ctx, s.Addr, pkt, id, 3*time.Second)
	if err != nil {
		p.Err = shortErr(err)
		return p
	}
	for _, ip := range m.IPs {
		p.IPs = append(p.IPs, ip.String())
	}
	sort.Strings(p.IPs)
	if len(p.IPs) == 0 {
		p.Err = "пустой ответ"
	}
	return p
}

func net24(ip string) string {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", p[0], p[1], p[2])
}

func same24(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range a {
		if n := net24(x); n != "" {
			set[n] = true
		}
	}
	for _, y := range b {
		if set[net24(y)] && net24(y) != "" {
			return true
		}
	}
	return false
}

// ---------- опознание владельца адреса ----------
//
// whoami показывает адрес, с которого резолвер обратился к Akamai. Если по UDP до «публичного» сервера отвечает не он
// (провайдер перехватывает такие запросы), сравнение адресов «роутер против публичного сервера» ничего не стоит.
// Поэтому адрес сначала опознаётся: по известным сетям и по обратной записи (PTR). Списки могут устареть;
// неопознанный адрес означает «не знаю», а не «чужой».

var ownerNets = map[string][]string{
	"Google":     {"172.217.0.0/16", "172.253.0.0/16", "74.125.0.0/16", "142.250.0.0/15", "173.194.0.0/16", "192.178.0.0/15", "209.85.128.0/17", "108.177.0.0/17"},
	"Cloudflare": {"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"},
	"Яндекс":     {"77.88.0.0/18", "87.250.224.0/19", "213.180.192.0/19", "37.140.128.0/18", "5.45.192.0/18", "93.158.128.0/18", "95.108.128.0/17", "141.8.128.0/18", "178.154.128.0/17"},
}

var ownerSuffixes = []struct{ suffix, owner string }{
	{".1e100.net", "Google"}, {".google.com", "Google"}, {".cloudflare.com", "Cloudflare"}, {".quad9.net", "Quad9"},
	{".yandex.ru", "Яндекс"}, {".yandex.net", "Яндекс"}, {".yandex.com", "Яндекс"},
}

var parsedOwnerNets = func() map[string][]*net.IPNet {
	m := map[string][]*net.IPNet{}
	for o, list := range ownerNets {
		for _, c := range list {
			if _, n, err := net.ParseCIDR(c); err == nil {
				m[o] = append(m[o], n)
			}
		}
	}
	return m
}()

// ptrLookup — подменяется в тестах.
var ptrLookup = func(ctx context.Context, ip string) []string {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, _ := net.DefaultResolver.LookupAddr(c, ip)
	return names
}

// ownerOf возвращает «Google», «Cloudflare» и т. п. или "" (не опознан). Переменная — чтобы подменять в тестах.
var ownerOf = func(ctx context.Context, ip string) string {
	if p := net.ParseIP(ip); p != nil {
		for o, nets := range parsedOwnerNets {
			for _, n := range nets {
				if n.Contains(p) {
					return o
				}
			}
		}
	}
	for _, name := range ptrLookup(ctx, ip) {
		name = "." + strings.TrimSuffix(strings.ToLower(name), ".")
		for _, x := range ownerSuffixes {
			if strings.HasSuffix(name, x.suffix) {
				return x.owner
			}
		}
	}
	return ""
}

// expectedOwner — кого ожидаем увидеть по имени опрашиваемого сервера; "" — у нас нет данных для опознания.
func expectedOwner(name string) string {
	if _, ok := ownerNets[name]; ok {
		return name
	}
	return ""
}

func fillOwner(ctx context.Context, p *RouterProbe, expected string) {
	for _, ip := range p.IPs {
		if o := ownerOf(ctx, ip); o != "" {
			p.Owner = o
			break
		}
	}
	// «подозрительный» ответ: спрашивали, например, Google, а отвечает адрес не Google
	p.Suspect = expected != "" && len(p.IPs) > 0 && p.Owner != expected
}

// routerCheck спрашивает whoami у роутера(ов) и у публичных серверов и выясняет, куда роутер пересылает запросы.
//   - public: адрес роутера опознан как публичный сервер (или совпал по /24 с подлинным ответом такого сервера);
//   - provider: роутер отвечает с той же сети, что и «ответы» публичных серверов, которые на самом деле им не принадлежат
//     (их перехватывает провайдер), то есть, похоже, использует DNS провайдера;
//   - other: адрес не опознан и ни с чем не совпал (DNS провайдера или другой сервер);
//   - unknown: роутер не ответил или сравнить не с чем; none: роутера в настройках нет.
func routerCheck(ctx context.Context, routers, refs []namedServer) RouterReport {
	rep := RouterReport{Routers: []RouterProbe{}, Refs: []RouterProbe{}}
	run := func(in []namedServer) []RouterProbe {
		out := make([]RouterProbe, len(in))
		var wg sync.WaitGroup
		for i, s := range in {
			wg.Add(1)
			go func(i int, s namedServer) {
				defer wg.Done()
				out[i] = probeWhoami(ctx, s)
				fillOwner(ctx, &out[i], expectedOwner(s.Name))
			}(i, s)
		}
		wg.Wait()
		return out
	}
	rep.Routers = run(routers)
	for i := range rep.Routers {
		rep.Routers[i].Suspect = false // для роутера «ожидаемого владельца» нет
	}
	rep.Refs = run(refs)

	if len(routers) == 0 {
		rep.Verdict = "none"
		rep.Detail = "В настройках сети нет частного адреса (роутера): компьютер ходит к DNS напрямую."
		return rep
	}
	var rIPs []string
	rOwner := ""
	for _, r := range rep.Routers {
		rIPs = append(rIPs, r.IPs...)
		if rOwner == "" {
			rOwner = r.Owner
		}
	}
	if len(rIPs) == 0 {
		rep.Verdict = "unknown"
		rep.Detail = "Роутер не ответил на проверочный запрос (возможно, фильтрует такие имена). Определить, куда он пересылает запросы, не удалось."
		return rep
	}
	const noEnc = " По этому тесту нельзя сказать, шифруется ли канал до сервера."
	if rOwner != "" {
		rep.Verdict = "public"
		rep.Detail = "Роутер пересылает запросы на сервер " + rOwner + " (по адресу, с которого пришёл запрос)." + noEnc
		return rep
	}
	var genuine, suspect int
	for _, f := range rep.Refs {
		switch {
		case f.Owner != "" && !f.Suspect:
			genuine++
			if same24(rIPs, f.IPs) {
				rep.Verdict = "public"
				rep.Detail = "Роутер пересылает запросы на сервер " + f.Name + "." + noEnc
				return rep
			}
		case f.Suspect:
			suspect++
			if same24(rIPs, f.IPs) {
				rep.Verdict = "provider"
				rep.Detail = "Роутер отвечает с той же сети, что и «ответы» сервера " + f.Name + ", которые на самом деле ему не принадлежат (по UDP их, похоже, перехватывает провайдер). Скорее всего, роутер использует DNS провайдера, и его ответы могут подменяться."
				return rep
			}
		}
	}
	if genuine == 0 {
		rep.Verdict = "unknown"
		rep.Detail = "Сравнить не с чем: ни один публичный сервер не ответил своим адресом"
		if suspect > 0 {
			rep.Detail += " (по UDP их, похоже, перехватывают)"
		}
		rep.Detail += ". Адрес роутера опознать не удалось."
		return rep
	}
	rep.Verdict = "other"
	rep.Detail = "Адрес, с которого запросы роутера доходят до Akamai, не опознан и не совпал с публичными серверами: это может быть DNS провайдера или другой сервер (AdGuard, NextDNS и т. п.)."
	return rep
}

// ---------- скрипты для Netcraze / Keenetic (NDMS) ----------

var (
	ipv4Re   = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$`)
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	dohURLRe = regexp.MustCompile(`^https://[a-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$`)
	ifaceRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
)

const netcrazeMaxUpstreams = 8

// netcrazeDNSScript собирает команды для dns-proxy роутера: на каждый сервер сначала DoH, затем DoT по каждому адресу.
// Порядок серверов сохраняется, записей не больше 8 (лимит роутера).
func netcrazeDNSScript(servers []Server) (string, int, error) {
	var lines []string
	add := func(l string) bool {
		if len(lines) >= netcrazeMaxUpstreams {
			return false
		}
		lines = append(lines, "    "+l)
		return true
	}
loop:
	for _, s := range servers {
		if s.DoH != "" && dohURLRe.MatchString(s.DoH) {
			if !add("https upstream " + s.DoH + " dnsm") {
				break loop
			}
		}
		host := strings.ToLower(s.DoT)
		if host == "" || !hostRe.MatchString(host) {
			continue
		}
		port := s.DoTPort
		if port == 0 {
			port = 853
		}
		for _, ip := range s.IPs {
			if !ipv4Re.MatchString(ip) || net.ParseIP(ip) == nil {
				continue
			}
			if !add(fmt.Sprintf("tls upstream %s %d sni %s", ip, port, host)) {
				break loop
			}
		}
	}
	if len(lines) == 0 {
		return "", 0, errors.New("у выбранных серверов нет данных для DoT/DoH")
	}
	text := "dns-proxy\n" + strings.Join(lines, "\n") + "\nexit\nsystem configuration save\n"
	return text, len(lines), nil
}

const netcrazeMaxRoutes = 300

// netcrazeRouteScript собирает список доменов (object-group fqdn) и маршрут через указанное подключение.
func netcrazeRouteScript(domains []string, iface string) (string, int, error) {
	if !ifaceRe.MatchString(iface) {
		return "", 0, errors.New("имя подключения: латиница, цифры, «-», «_», «.» (до 32 знаков)")
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || seen[d] {
			continue
		}
		if !hostRe.MatchString(d) || len(d) > 253 {
			return "", 0, fmt.Errorf("«%s» не похоже на домен", d)
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) == 0 {
		return "", 0, errors.New("список доменов пуст")
	}
	if len(out) > netcrazeMaxRoutes {
		return "", 0, fmt.Errorf("не больше %d доменов в одном списке", netcrazeMaxRoutes)
	}
	var b strings.Builder
	b.WriteString("object-group fqdn pingdns\n")
	for _, d := range out {
		b.WriteString("    include " + d + "\n")
	}
	b.WriteString("exit\ndns-proxy\n    route object-group pingdns " + iface + " auto\nexit\nsystem configuration save\n")
	return b.String(), len(out), nil
}
