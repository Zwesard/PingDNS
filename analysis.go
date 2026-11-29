package main

import (
	"fmt"
	"net"
	"sort"
)

func score(r *Result) float64 {
	var sum float64
	n := 0
	for _, s := range []*Stat{r.Cached, r.Uncached, r.RU} { // как «Best» в GRC DNS Benchmark v2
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

// judgeBlocks ищет подмену ответов для сайтов из blockProbe: сравнивает серверы между собой,
// ловит «заглушки» (один IP для разных сайтов), приватные адреса и пустые ответы.
func judgeBlocks(rs []Result) {
	resolvable := map[string]bool{}
	respN := map[string]int{}            // сколько серверов ответили по домену
	ipCnt := map[string]map[string]int{} // домен → IP → у скольких серверов он встретился
	for _, dom := range blockProbe {
		resp, good := 0, 0
		ipCnt[dom] = map[string]int{}
		for i := range rs {
			if a, ok := rs[i].Dom[dom]; ok && a.Got {
				resp++
				seen := map[string]bool{}
				for _, ip := range a.IPs {
					if !seen[ip] {
						seen[ip] = true
						ipCnt[dom][ip]++
					}
				}
				if len(a.IPs) > 0 && !anyBogon(a.IPs) {
					good++
				}
			}
		}
		respN[dom] = resp
		resolvable[dom] = resp >= 3 && good*100/resp >= 60
	}
	for i := range rs {
		r := &rs[i]
		r.Blocked, r.BlockedN = nil, 0
		ipDoms := map[string]int{}
		for _, dom := range blockProbe {
			seen := map[string]bool{}
			for _, ip := range r.Dom[dom].IPs {
				if !seen[ip] {
					seen[ip] = true
					ipDoms[ip]++
				}
			}
		}
		for _, dom := range blockProbe {
			a, ok := r.Dom[dom]
			if !ok || !a.Got || !resolvable[dom] {
				continue
			}
			r.BlockedN++
			bad := len(a.IPs) == 0 || anyBogon(a.IPs)
			for _, ip := range a.IPs {
				// «заглушка»: один и тот же IP для разных сайтов, и другие серверы его не отдают
				if ipDoms[ip] >= 2 && ipCnt[dom][ip]*100/respN[dom] <= 40 {
					bad = true
				}
			}
			if bad {
				r.Blocked = append(r.Blocked, dom)
			}
		}
	}
}

// finalize считает оценки и сортирует: самые быстрые — первыми.
func finalize(rs []Result) []Result {
	judgeBlocks(rs)
	for i := range rs {
		rs[i].Score = -1
		if rs[i].Status == "done" {
			rs[i].Score = score(&rs[i])
		}
		if rs[i].Blocked == nil {
			rs[i].Blocked = []string{}
		}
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

func clean(r *Result) bool {
	return r.Status == "done" && r.Score >= 0 && !r.Hijack && len(r.Blocked) == 0 && r.Loss <= 5
}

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
	if r.BlockedN > 0 {
		add("Не подменяет ответы: несуществующие домены дают честный NXDOMAIN, а сайты из реестра блокировок (%d проверено) возвращают настоящие адреса, без заглушек провайдера.", r.BlockedN)
	} else {
		add("Не подменяет ответы: несуществующие домены дают честный NXDOMAIN.")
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
