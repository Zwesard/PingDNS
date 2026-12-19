package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Диагностика блокировок: по каждому сайту выясняем, ЧТО именно мешает открыться, потому что лечится это по-разному:
//   dns  — провайдер подменяет ответ DNS (лечится шифрованным DNS);
//   sni  — соединение есть, но обрывается, когда в TLS указано имя сайта (DPI; DNS не поможет);
//   ip   — настоящий адрес сервера недоступен (блокировка по IP или сайт не работает; DNS не поможет);
//   tls  — TLS обрывается даже без имени сайта (фильтрация или сбой сервера);
//   cert — сертификат не подходит (возможен перехват соединения);
//   ok   — открывается.

type DiagResult struct {
	Domain    string   `json:"domain"`
	Status    string   `json:"status"` // pending | running | done
	SysIPs    []string `json:"sysIps"`
	SysErr    string   `json:"sysErr,omitempty"`
	RefIPs    []string `json:"refIps"`
	RefSrc    string   `json:"refSrc,omitempty"`
	TCP       string   `json:"tcp"`       // ok | timeout | reset | refused | unreach | other | —
	TLS       string   `json:"tls"`       // ok | reset | timeout | eof | cert | alert | other | —
	TLSBenign string   `json:"tlsBenign"` // тот же сервер, но с посторонним именем в TLS
	Verdict   string   `json:"verdict"`
	Detail    string   `json:"detail"`
	Ms        float64  `json:"ms"`
}

// Diag — зависимости проверки; в тестах подменяются на локальные серверы.
type Diag struct {
	SysLookup func(ctx context.Context, name string) ([]string, error)
	RefLookup func(ctx context.Context, name string) ([]string, string, error) // адреса, источник
	Dialer    func(ctx context.Context, network, addr string) (net.Conn, error)
	Port      string
	Benign    string // посторонний SNI для сравнения
}

func classifyErr(err error) string {
	if err == nil {
		return "ok"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	var (
		cv *tls.CertificateVerificationError
		he x509.HostnameError
		ua x509.UnknownAuthorityError
		ci x509.CertificateInvalidError
	)
	if errors.As(err, &cv) || errors.As(err, &he) || errors.As(err, &ua) || errors.As(err, &ci) {
		return "cert"
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "remote error"): // сервер ответил TLS-предупреждением — значит, путь до него открыт
		return "alert"
	case strings.Contains(s, "refused"):
		return "refused"
	case strings.Contains(s, "reset") || strings.Contains(s, "forcibly closed") || strings.Contains(s, "broken pipe"):
		return "reset"
	case errors.Is(err, io.EOF) || strings.Contains(s, "eof"):
		return "eof"
	case strings.Contains(s, "unreachable") || strings.Contains(s, "no route"):
		return "unreach"
	}
	return "other"
}

func (d *Diag) dial(ctx context.Context, ip string) (net.Conn, error) {
	addr := net.JoinHostPort(ip, d.Port)
	if d.Dialer != nil {
		return d.Dialer(ctx, "tcp", addr)
	}
	nd := net.Dialer{Timeout: 5 * time.Second}
	return nd.DialContext(ctx, "tcp", addr)
}

func (d *Diag) tcpProbe(ctx context.Context, ip string) string {
	c, err := d.dial(ctx, ip)
	if err != nil {
		return classifyErr(err)
	}
	c.Close()
	return "ok"
}

// tlsProbe: рукопожатие TLS с заданным именем. verify=false — проверяем только сам факт ответа сервера.
func (d *Diag) tlsProbe(ctx context.Context, ip, sni string, verify bool) string {
	c, err := d.dial(ctx, ip)
	if err != nil {
		return classifyErr(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	tc := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: !verify, MinVersion: tls.VersionTLS12, RootCAs: tlsRoots})
	return classifyErr(tc.HandshakeContext(ctx))
}

func intersect(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
			return true
		}
	}
	return false
}

func bogonAny(ips []string) bool { return anyBogon(ips) }

func (d *Diag) check(ctx context.Context, domain string) (r DiagResult) {
	t0 := time.Now()
	r = DiagResult{Domain: domain, Status: "done", TCP: "—", TLS: "—", TLSBenign: "—", SysIPs: []string{}, RefIPs: []string{}}
	defer func() { r.Ms = float64(time.Since(t0).Microseconds()) / 1000 }()

	if ips, err := d.SysLookup(ctx, domain); err != nil {
		r.SysErr = "нет ответа / нет такого домена"
	} else {
		r.SysIPs = ips
	}
	ref, src, rerr := d.RefLookup(ctx, domain)
	haveRef := rerr == nil && len(ref) > 0
	if haveRef {
		r.RefIPs, r.RefSrc = ref, src
	}

	sysBad := len(r.SysIPs) == 0 || bogonAny(r.SysIPs)
	sysDiffers := haveRef && len(r.SysIPs) > 0 && !intersect(r.SysIPs, r.RefIPs)

	// куда подключаемся: к настоящим адресам (эталон), а если эталона нет — к тем, что дал DNS системы
	targets := r.SysIPs
	if haveRef {
		targets = r.RefIPs
	}
	if !haveRef && sysBad {
		r.Verdict = "noref"
		r.Detail = "DNS вашей сети не вернул адрес (или вернул служебный), а зашифрованные каналы (DoH/DoT) до эталонных серверов не проходят — вероятно, они режутся. Различить подмену DNS и блокировку нельзя."
		return r
	}
	if len(targets) == 0 {
		r.Verdict, r.Detail = "down", "DNS не вернул адрес, а эталонный канал недоступен: определить причину нельзя."
		if !haveRef {
			r.Verdict = "noref"
			r.Detail = "DNS вашей сети не вернул адрес, а зашифрованные каналы (DoH/DoT) до эталонных серверов не проходят — вероятно, они режутся. Сначала проверьте раздел «Результаты»."
		}
		return r
	}
	if len(targets) > 2 {
		targets = targets[:2]
	}

	// путь до настоящих адресов
	tcpOK, tlsOK := false, false
	var tcpErr, tlsErr string
	for _, ip := range targets {
		if c := d.tcpProbe(ctx, ip); c != "ok" {
			tcpErr = c
			continue
		}
		tcpOK = true
		if tlsErr = d.tlsProbe(ctx, ip, domain, true); tlsErr == "ok" {
			tlsOK = true
			break
		}
	}
	if tcpOK {
		r.TCP, r.TLS = "ok", tlsErr
	} else {
		r.TCP = tcpErr
	}

	// путь, который отдаёт DNS системы: если адрес отличается от эталона, проверяем, настоящий ли там сайт
	// (разные адреса из-за CDN — норма, а «заглушка» провайдера не пройдёт проверку сертификата)
	sysPathOK := !sysBad
	if !sysBad && sysDiffers {
		sysPathOK = d.tlsProbe(ctx, r.SysIPs[0], domain, true) == "ok"
	}

	switch {
	case !tcpOK:
		r.Verdict = "ip"
		r.Detail = "Соединение с настоящим адресом сервера не устанавливается (" + tcpErr + "): блокировка по IP или сайт не работает. Смена DNS не поможет."
		if sysBad || sysDiffers {
			r.Detail += " Кроме того, DNS вашей сети отдаёт чужой ответ."
		}
	case tlsOK && sysPathOK:
		r.Verdict, r.Detail = "ok", "Открывается."
	case tlsOK:
		r.Verdict = "dns"
		r.Detail = "DNS вашей сети подменяет ответ, а по шифрованному каналу сайт отвечает и открывается. Лечится включением DoH/DoT (прокси или роутер)."
	case tlsErr == "cert":
		r.Verdict, r.Detail = "cert", "Сервер отвечает, но сертификат не подходит к сайту: возможен перехват соединения (или неверные дата/время на компьютере)."
	default:
		// TCP есть, а TLS с нужным именем не проходит: смотрим, виновато ли именно имя сайта (SNI)
		r.TLSBenign = d.tlsProbe(ctx, targets[0], d.Benign, false)
		if r.TLSBenign == "ok" || r.TLSBenign == "alert" || r.TLSBenign == "cert" {
			r.Verdict = "sni"
			r.Detail = "Сервер отвечает на запрос с другим именем, но обрывает соединение, когда указано имя этого сайта (" + tlsErr + "): блокировка по SNI (DPI). Смена DNS не поможет."
		} else {
			r.Verdict = "tls"
			r.Detail = "Соединение устанавливается, но TLS обрывается и без имени сайта (" + tlsErr + "): фильтрация по IP/DPI или сбой сервера."
		}
	}
	return r
}

// ---------- запуск ----------

type DiagState struct {
	Running bool         `json:"running"`
	Done    int          `json:"done"`
	Total   int          `json:"total"`
	Results []DiagResult `json:"results"`
	RefInfo string       `json:"refInfo"` // каким эталонным каналом пользовались
}

type diagRun struct {
	mu      sync.Mutex
	running bool
	results []DiagResult
	done    int
	refInfo string
}

// RunDiag проверяет домены параллельно (по 6) и складывает результаты по мере готовности.
func (a *App) RunDiag(d *Diag, domains []string) error {
	a.diag.mu.Lock()
	if a.diag.running {
		a.diag.mu.Unlock()
		return errors.New("проверка уже идёт")
	}
	a.diag.running, a.diag.done, a.diag.refInfo = true, 0, ""
	a.diag.results = make([]DiagResult, len(domains))
	for i, dom := range domains {
		a.diag.results[i] = DiagResult{Domain: dom, Status: "pending", SysIPs: []string{}, RefIPs: []string{}, TCP: "—", TLS: "—", TLSBenign: "—"}
	}
	a.diag.mu.Unlock()
	go func() {
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < 6; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
					res := d.check(ctx, domains[i])
					cancel()
					a.diag.mu.Lock()
					a.diag.results[i] = res
					a.diag.done++
					if res.RefSrc != "" && a.diag.refInfo == "" {
						a.diag.refInfo = res.RefSrc
					}
					a.diag.mu.Unlock()
				}
			}()
		}
		for i := range domains {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		a.diag.mu.Lock()
		a.diag.running = false
		a.diag.mu.Unlock()
	}()
	return nil
}

func (a *App) diagState() DiagState {
	a.diag.mu.Lock()
	defer a.diag.mu.Unlock()
	return DiagState{Running: a.diag.running, Done: a.diag.done, Total: len(a.diag.results), Results: append([]DiagResult{}, a.diag.results...), RefInfo: a.diag.refInfo}
}

// normDiagDomains проверяет список сайтов: домен вида example.com, не больше 40 штук.
func normDiagDomains(in []string) ([]string, error) { return normDomainList(in, 40) }

// normDomainList чистит список сайтов (URL, www, регистр, повторы) и проверяет, что их не больше max.
func normDomainList(in []string, max int) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
		if i := strings.IndexAny(s, "/?#:"); i >= 0 {
			s = s[:i]
		}
		s = strings.TrimSuffix(strings.TrimPrefix(s, "www."), ".")
		if s == "" {
			continue
		}
		if !patRe.MatchString(s) || !strings.Contains(s, ".") || len(s) > 253 {
			return nil, fmt.Errorf("«%s» не похоже на домен (латиницей, например example.com)", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("список сайтов пуст")
	}
	if len(out) > max {
		return nil, fmt.Errorf("не больше %d сайтов за раз", max)
	}
	return out, nil
}

// ---------- настоящие источники ответов ----------

// realDiag собирает проверку для настоящей сети: DNS системы + эталон по DoH/DoT.
func realDiag() *Diag {
	var refs = []upstream{
		{label: "1.1.1.1 · DoH", kind: "doh", addr: "1.1.1.1:443", host: "https://cloudflare-dns.com/dns-query", key: "d1"},
		{label: "8.8.8.8 · DoH", kind: "doh", addr: "8.8.8.8:443", host: "https://dns.google/dns-query", key: "d2"},
		{label: "9.9.9.9 · DoH", kind: "doh", addr: "9.9.9.9:443", host: "https://dns.quad9.net/dns-query", key: "d3"},
		{label: "1.1.1.1 · DoT", kind: "dot", addr: "1.1.1.1:853", host: "one.one.one.one", key: "t1"},
		{label: "8.8.8.8 · DoT", kind: "dot", addr: "8.8.8.8:853", host: "dns.google", key: "t2"},
	}
	px := newProxy(func(string) (Server, *Result, bool) { return Server{}, nil, false })
	return &Diag{
		Port:   "443",
		Benign: "example.com",
		SysLookup: func(ctx context.Context, name string) ([]string, error) {
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
			if err != nil {
				return nil, err
			}
			var out []string
			for _, ip := range ips {
				out = append(out, ip.String())
			}
			sort.Strings(out)
			return out, nil
		},
		RefLookup: func(ctx context.Context, name string) ([]string, string, error) {
			var last error = errors.New("нет эталонного канала")
			for _, u := range refs {
				cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				id, pkt := buildQuery(name, TypeA, false)
				_ = id
				resp, err := px.exchange(cctx, u, pkt, false)
				cancel()
				if err != nil {
					last = err
					continue
				}
				m, err := parseMsg(resp)
				if err != nil || m.RCode != 0 || len(m.IPs) == 0 {
					last = errors.New("пустой ответ")
					continue
				}
				var out []string
				for _, ip := range m.IPs {
					out = append(out, ip.String())
				}
				sort.Strings(out)
				return out, u.label, nil
			}
			return nil, "", last
		},
	}
}
