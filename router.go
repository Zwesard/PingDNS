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
}

// RouterReport — итог проверки.
type RouterReport struct {
	Routers []RouterProbe `json:"routers"`
	Refs    []RouterProbe `json:"refs"`
	Verdict string        `json:"verdict"` // public / provider / unknown / none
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

// routerCheck спрашивает whoami у роутера(ов) и у публичных серверов и сравнивает адреса по /24.
// Если роутер получил ответ из той же сети, что и у публичного DNS, он пересылает запросы туда;
// иначе — провайдеру (или другому неизвестному серверу).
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
			}(i, s)
		}
		wg.Wait()
		return out
	}
	rep.Routers = run(routers)
	rep.Refs = run(refs)

	if len(routers) == 0 {
		rep.Verdict = "none"
		rep.Detail = "В настройках сети нет частного адреса (роутера): компьютер ходит к DNS напрямую."
		return rep
	}
	var rIPs []string
	for _, r := range rep.Routers {
		rIPs = append(rIPs, r.IPs...)
	}
	if len(rIPs) == 0 {
		rep.Verdict = "unknown"
		rep.Detail = "Роутер не ответил на проверочный запрос (возможно, фильтрует такие имена). Определить, куда он пересылает запросы, не удалось."
		return rep
	}
	for _, f := range rep.Refs {
		if same24(rIPs, f.IPs) {
			rep.Verdict = "public"
			rep.Detail = "Роутер пересылает запросы на публичный DNS (" + f.Name + "). Это не говорит о том, шифруется ли канал: по whoami UDP и DoT/DoH выглядят одинаково."
			return rep
		}
	}
	rep.Verdict = "provider"
	rep.Detail = "Запросы роутера уходят на сервер, не похожий на публичные: скорее всего, это DNS провайдера. Его ответы могут подменяться."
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
