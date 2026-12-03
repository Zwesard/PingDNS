package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

func score(r *Result) float64 {
	var sum float64
	n := 0
	for _, s := range []*Stat{r.Cached, r.Uncached, r.RU} { // итог — среднее трёх замеров
		if s != nil && s.N > 0 {
			sum += s.Med
			n++
		}
	}
	if n == 0 {
		return -1
	}
	return sum / float64(n) * (1 + 3*r.Loss/100)
}

func anyBogon(ips []string) bool {
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && isBogon(ip) {
			return true
		}
	}
	return false
}

// judgeBlocks ищет подмену ответов для сайтов из blockProbe — отдельно по UDP и по DoH/DoT.
// Признаки подмены: приватный/пустой ответ там, где остальные отдают настоящие адреса, и «заглушка» —
// один и тот же IP для разных сайтов.
func judgeBlocks(rs []Result) {
	udp := make([]map[string]DomAns, len(rs))
	enc := make([]map[string]DomAns, len(rs))
	for i := range rs {
		udp[i], enc[i] = rs[i].Dom, rs[i].EncDom
	}
	// какие сайты вообще можно оценивать: по большинству ответов приходят настоящие адреса.
	// Шифрованным ответам доверяем больше: DPI их не подменяет, а по UDP в «грязной» сети подменено может быть всё.
	resolvable := map[string]bool{}
	count := func(set []map[string]DomAns, dom string) (resp, good int) {
		for _, m := range set {
			if a, ok := m[dom]; ok && a.Got {
				resp++
				if len(a.IPs) > 0 && !anyBogon(a.IPs) {
					good++
				}
			}
		}
		return
	}
	for _, dom := range blockProbe {
		if resp, good := count(enc, dom); resp >= 2 {
			resolvable[dom] = good*100/resp >= 60
		} else if resp, good := count(udp, dom); resp >= 3 {
			resolvable[dom] = good*100/resp >= 60
		}
	}
	su, se := newStubStats(udp), newStubStats(enc)
	for i := range rs {
		rs[i].Blocked, rs[i].BlockedN = judgeOne(udp[i], resolvable, su)
		rs[i].EncBlocked, rs[i].EncBlockedN = judgeOne(enc[i], resolvable, se)
	}
}

type stubStats struct {
	resp map[string]int            // сколько серверов ответили по домену
	ip   map[string]map[string]int // домен → IP → у скольких серверов он встретился
}

func newStubStats(maps []map[string]DomAns) stubStats {
	st := stubStats{resp: map[string]int{}, ip: map[string]map[string]int{}}
	for _, dom := range blockProbe {
		st.ip[dom] = map[string]int{}
		for _, m := range maps {
			if a, ok := m[dom]; ok && a.Got {
				st.resp[dom]++
				seen := map[string]bool{}
				for _, ip := range a.IPs {
					if !seen[ip] {
						seen[ip] = true
						st.ip[dom][ip]++
					}
				}
			}
		}
	}
	return st
}

func judgeOne(m map[string]DomAns, resolvable map[string]bool, st stubStats) ([]string, int) {
	blocked := []string{}
	n := 0
	ipDoms := map[string]int{}
	for _, dom := range blockProbe {
		seen := map[string]bool{}
		for _, ip := range m[dom].IPs {
			if !seen[ip] {
				seen[ip] = true
				ipDoms[ip]++
			}
		}
	}
	for _, dom := range blockProbe {
		a, ok := m[dom]
		if !ok || !a.Got || !resolvable[dom] {
			continue
		}
		n++
		bad := len(a.IPs) == 0 || anyBogon(a.IPs)
		for _, ip := range a.IPs {
			// «заглушка»: один IP у трёх и более разных сайтов — подмена при любом раскладе;
			// у двух — если этот адрес не отдают другие серверы
			if ipDoms[ip] >= 3 || (ipDoms[ip] >= 2 && st.ip[dom][ip]*100/st.resp[dom] <= 40) {
				bad = true
			}
		}
		if bad {
			blocked = append(blocked, dom)
		}
	}
	return blocked, n
}

func encOK(r *Result) bool {
	return r.DoHRes != nil && r.DoHRes.OK || r.DoTRes != nil && r.DoTRes.OK
}

// dpiVerdict: кто сможет обойти DPI-оборудование провайдера. Подмена DNS на уровне DPI бьёт по открытому UDP/53;
// шифрованный DNS (DoH/DoT) её обходит, если канал у вас проходит и отдаёт настоящие адреса.
func dpiVerdict(r *Result) (string, string) {
	if r.Status != "done" && r.Status != "down" {
		return "", ""
	}
	if r.Server.DoH == "" && r.Server.DoT == "" {
		return "none", "У сервера нет DoH/DoT — запросы идут открытым UDP и могут быть подменены DPI."
	}
	if r.DoTRes == nil && r.DoHRes == nil {
		return "", "" // проверка шифрования выключена
	}
	udpBad := r.Status == "down" || r.Hijack || len(r.Blocked) > 0
	switch {
	case !encOK(r):
		return "blocked", "DoH/DoT у сервера есть, но в вашей сети не проходит — канал, вероятно, режется оборудованием провайдера."
	case len(r.EncBlocked) > 0:
		return "filtered", "Шифрованный канал работает, но сам сервер подменяет часть сайтов (фильтрация на стороне сервера)."
	case udpBad:
		return "bypass", "Обычный запрос (UDP) у вас подменяется или не проходит, а DoH/DoT отдаёт настоящие адреса — DPI обойдён."
	default:
		return "safe", "DoH/DoT работает, подмены DNS у вас не замечено; если провайдер начнёт её делать, шифрование защитит."
	}
}

// finalize считает оценки и сортирует: самые быстрые — первыми.
func finalize(rs []Result) []Result {
	judgeBlocks(rs)
	for i := range rs {
		r := &rs[i]
		r.Score = -1
		if r.Status == "done" {
			r.Score = score(r)
		}
		r.Dpi, r.DpiWhy = dpiVerdict(r)
		udpClean := !r.Hijack && len(r.Blocked) == 0
		encClean := encOK(r) && len(r.EncBlocked) == 0
		r.Clean = r.Status == "done" && r.Score >= 0 && r.Loss <= 5 && (udpClean || encClean)
	}
	group := func(r *Result) int {
		switch {
		case r.Status == "done" && r.Score >= 0:
			return 0
		case r.Status == "running":
			return 1
		case r.Status == "pending":
			return 2
		}
		return 3
	}
	sort.SliceStable(rs, func(a, b int) bool {
		ga, gb := group(&rs[a]), group(&rs[b])
		if ga != gb {
			return ga < gb
		}
		if ga == 0 {
			return rs[a].Score < rs[b].Score
		}
		return false
	})
	for i := range rs {
		rs[i].Rank = 0
		if group(&rs[i]) == 0 {
			rs[i].Rank = i + 1
		}
	}
	return rs
}

func clean(r *Result) bool { return r.Clean }

// Reco — рекомендованный сервер и объяснение, почему он хорош (для пользователя из РФ).
type Reco struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Rank    int      `json:"rank"`
	Score   float64  `json:"score"`
	Reasons []string `json:"reasons"`
	Warns   []string `json:"warns"`
}

func recommend(rs []Result, sys *Result) []Reco {
	out := []Reco{}
	used := map[string]bool{}
	for i := range rs {
		r := &rs[i]
		// семейные фильтры и «гео-DNS» намеренно меняют ответы — в лучшие не берём
		if !clean(r) || used[r.Provider] || hasTag(r.Server, "family") || hasTag(r.Server, "geo") {
			continue
		}
		used[r.Provider] = true
		out = append(out, explain(r, sys, len(out) == 0))
		if len(out) == 3 {
			break
		}
	}
	return out
}

func explain(r *Result, sys *Result, first bool) Reco {
	c := Reco{ID: r.ID, Name: r.Name, Rank: r.Rank, Score: r.Score, Reasons: []string{}, Warns: []string{}}
	add := func(f string, a ...any) { c.Reasons = append(c.Reasons, fmt.Sprintf(f, a...)) }
	warn := func(f string, a ...any) { c.Warns = append(c.Warns, fmt.Sprintf(f, a...)) }

	lead := "Быстрый отклик"
	if first {
		lead = "Самый быстрый среди честных серверов"
	}
	add("%s: %.0f мс из кэша, %.0f мс для новых доменов, %.0f мс для зон .ru — в среднем %.0f мс.", lead, med(r.Cached), med(r.Uncached), med(r.RU), r.Score)
	if sys != nil && sys.Score > 0 && sys.ID != r.ID {
		if d := (sys.Score - r.Score) * 100 / sys.Score; d >= 5 {
			add("На %.0f%% быстрее вашего текущего DNS (%s: %.0f мс).", d, sys.ID, sys.Score)
		} else if d <= -5 {
			warn("Ваш текущий DNS (%s) быстрее на %.0f%% — выигрыш здесь не в скорости, а в честности ответов.", sys.ID, -d)
		}
	}
	if r.Loss == 0 {
		add("Ни одного потерянного запроса — отвечает стабильно.")
	} else {
		warn("Потеряно %.0f%% запросов.", r.Loss)
	}
	if r.Hijack || len(r.Blocked) > 0 {
		warn("Обычный UDP-запрос у вас подменяется (%s) — используйте этот сервер только через DoH/DoT.", dpiList(r))
	} else if r.BlockedN > 0 {
		add("Не подменяет ответы: несуществующие домены дают честный NXDOMAIN, а сайты из реестра блокировок (%d проверено) возвращают настоящие адреса, без заглушек провайдера.", r.BlockedN)
	} else {
		add("Не подменяет ответы: несуществующие домены дают честный NXDOMAIN.")
	}
	if r.Dpi == "bypass" {
		add("Обходит DPI: DoH/DoT отдаёт настоящие адреса, хотя обычный запрос по UDP у вас подменяется или не проходит.")
	}
	if r.DNSSEC {
		add("Проверяет DNSSEC — подделанные записи отсекаются.")
	}
	switch {
	case r.DoHRes != nil && r.DoHRes.OK || r.DoTRes != nil && r.DoTRes.OK:
		s := ""
		if r.DoTRes != nil && r.DoTRes.OK {
			s += fmt.Sprintf("DoT %.0f мс", r.DoTRes.WarmMs)
		}
		if r.DoHRes != nil && r.DoHRes.OK {
			if s != "" {
				s += ", "
			}
			s += fmt.Sprintf("DoH %.0f мс", r.DoHRes.WarmMs)
		}
		add("Шифрованный DNS работает в вашей сети (%s): провайдер не видит запросы и не может подменить ответ на пути — главная защита от DNS-блокировок.", s)
	case r.DoHRes != nil || r.DoTRes != nil:
		warn("DoH/DoT у сервера есть, но в вашей сети не прошли (возможна блокировка) — используйте обычный DNS по UDP.")
	}
	if r.V6 != nil {
		add("Работает и по IPv6 (%.0f мс из кэша).", r.V6.Med)
	}
	if hasTag(r.Server, "ru") {
		warn("Российский сервис: близко и быстро для .ru, но, как правило, исполняет реестр блокировок РФ.")
	}
	if hasTag(r.Server, "ads") {
		add("Дополнительно режет рекламу и трекеры.")
	} else if hasTag(r.Server, "malware") {
		add("Дополнительно блокирует фишинг и вредоносные домены.")
	}
	if hasTag(r.Server, "family") {
		warn("Семейный фильтр: закрывает сайты для взрослых.")
	}
	return c
}

func med(s *Stat) float64 {
	if s == nil {
		return 0
	}
	return s.Med
}

func dpiList(r *Result) string {
	if r.Hijack {
		return "несуществующие домены получают чужой адрес"
	}
	return strings.Join(r.Blocked, ", ")
}
