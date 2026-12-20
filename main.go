package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var Version = "2.2.10"

//go:embed web
var webFS embed.FS

type LogEntry struct {
	T     string `json:"t"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type App struct {
	mu      sync.Mutex
	results []Result
	status  string // idle | running | done | stopped
	done    int
	total   int
	started time.Time
	ended   time.Time
	opts    Options
	cancel  context.CancelFunc
	logs    []LogEntry
	applied *Applied
	busy    bool
	upd     UpdateInfo
	rel     *ghRelease
	ln      net.Listener
	port    int
	token   string
	proxy   *Proxy
	diag    diagRun

	lastSeen   atomic.Int64
	byeAt      atomic.Int64
	restarting atomic.Bool
}

func (a *App) logf(level, f string, args ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.logs = append(a.logs, LogEntry{time.Now().Format("15:04:05"), level, fmt.Sprintf(f, args...)})
	if len(a.logs) > 400 {
		a.logs = a.logs[len(a.logs)-400:]
	}
}

// buildList: встроенный список + системные DNS (помечаются «ваш») + свои адреса.
func buildList(custom []string) []Server {
	list := defaultServers()
	idx := map[string]int{}
	for i, s := range list {
		idx[s.ID] = i
	}
	for _, ip := range systemDNS() {
		if net.ParseIP(ip) == nil || net.ParseIP(ip).To4() == nil {
			continue
		}
		if i, ok := idx[ip]; ok {
			list[i].System = true
			continue
		}
		idx[ip] = len(list)
		name, prov := "Ваш текущий DNS", "Провайдер"
		if p := net.ParseIP(ip); p.IsPrivate() || p.IsLoopback() {
			name, prov = "Ваш роутер (локальный DNS)", "Локальная сеть"
		}
		list = append(list, Server{ID: ip, Name: name, Provider: prov, Country: "—", IPs: []string{ip}, Port: 53, System: true})
	}
	for _, c := range custom {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		host, port := c, 53
		if h, p, err := net.SplitHostPort(c); err == nil {
			host = h
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
				port = n
			}
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		id := host
		if port != 53 {
			id = c
		}
		if _, dup := idx[id]; dup {
			continue
		}
		idx[id] = len(list)
		list = append(list, Server{ID: id, Name: "Свой DNS", Provider: "Свой адрес", Country: "—", IPs: []string{host}, Port: port, Custom: true})
	}
	return list
}

func (a *App) reset(list []Server) {
	a.results = make([]Result, len(list))
	for i, s := range list {
		a.results[i] = Result{Server: s, Status: "pending", Blocked: []string{}}
	}
}

func (a *App) start(o Options) bool {
	o.norm()
	a.mu.Lock()
	if a.status == "running" {
		a.mu.Unlock()
		return false
	}
	list := buildList(o.Custom)
	a.reset(list)
	a.opts, a.status, a.done, a.total = o, "running", 0, len(list)
	a.started, a.ended = time.Now(), time.Time{}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.mu.Unlock()
	if o.IPv6 {
		if detectV6(ctx, time.Duration(o.TimeoutMs)*time.Millisecond) {
			a.logf("info", "IPv6 доступен — проверяю IPv6-адреса")
		} else {
			o.IPv6 = false
			a.logf("info", "IPv6 у вас не работает — IPv6-адреса пропущены")
		}
	}
	a.mu.Lock()
	a.opts = o
	a.mu.Unlock()
	a.logf("info", "Старт: %d адресов, %d запросов в серии, таймаут %d мс, потоков %d", len(list), o.Queries, o.TimeoutMs, o.Workers)

	go func() {
		jobs := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < o.Workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					a.mu.Lock()
					srv := a.results[i].Server
					a.results[i].Status = "running"
					a.mu.Unlock()
					res := benchServer(ctx, srv, o)
					a.mu.Lock()
					a.results[i] = res
					if res.Status != "pending" {
						a.done++
					}
					a.mu.Unlock()
					switch res.Status {
					case "done":
						a.logf("info", "%s (%s): кэш %.0f мс · без кэша %.0f мс · .ru %.0f мс · потери %.0f%%", res.Name, res.ID, med(res.Cached), med(res.Uncached), med(res.RU), res.Loss)
					case "down":
						a.logf("warn", "%s (%s): %s", res.Name, res.ID, res.Err)
					}
				}
			}()
		}
		for i := range list {
			if ctx.Err() != nil {
				break
			}
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		a.mu.Lock()
		if ctx.Err() != nil {
			a.status = "stopped"
		} else {
			a.status = "done"
		}
		a.ended = time.Now()
		st := a.status
		a.mu.Unlock()
		a.logf("info", "Тест завершён (%s)", st)
	}()
	return true
}

type State struct {
	Version string     `json:"version"`
	Status  string     `json:"status"`
	Done    int        `json:"done"`
	Total   int        `json:"total"`
	Elapsed float64    `json:"elapsed"`
	Results []Result   `json:"results"`
	Recos   []Reco     `json:"recos"`
	SysID   string     `json:"sysId"`
	Gain    float64    `json:"gain"` // % выигрыша лучшего честного сервера у вашего DNS
	Log     []LogEntry `json:"log"`
	Opts    Options    `json:"opts"`
	Applied *Applied   `json:"applied"`
	OS      string     `json:"os"`
	ProxyOn bool       `json:"proxyOn"`
	Update  UpdateInfo `json:"update"`
}

func (a *App) state() State {
	a.mu.Lock()
	rs := append([]Result(nil), a.results...)
	st := State{Update: a.upd, OS: runtime.GOOS, Applied: a.applied, Version: Version, Status: a.status, Done: a.done, Total: a.total, Log: append([]LogEntry(nil), a.logs...), Opts: a.opts}
	if !a.started.IsZero() {
		end := a.ended
		if end.IsZero() {
			end = time.Now()
		}
		st.Elapsed = end.Sub(a.started).Seconds()
	}
	a.mu.Unlock()
	rs = finalize(rs)
	var sys *Result
	for i := range rs {
		if rs[i].System && rs[i].Score > 0 && (sys == nil || rs[i].Score < sys.Score) {
			sys = &rs[i]
		}
	}
	st.Results = rs
	st.ProxyOn, _ = a.proxy.Running()
	st.Update.Current = Version
	if st.Log == nil {
		st.Log = []LogEntry{}
	}
	st.Recos = recommend(rs, sys)
	if sys != nil {
		st.SysID = sys.ID
		if len(st.Recos) > 0 {
			st.Gain = (sys.Score - st.Recos[0].Score) * 100 / sys.Score
		}
	}
	return st
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *App) routes(addr, token string) http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	index, _ := fs.ReadFile(sub, "index.html")
	page := strings.ReplaceAll(string(index), "{{TOKEN}}", token)
	page = strings.ReplaceAll(page, "{{VERSION}}", Version)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.FileServer(http.FS(sub)).ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, page)
	})
	// healthz без токена: по нему обновление убеждается, что новая версия поднялась
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "pingdns "+Version) })
	api := func(path string, h http.HandlerFunc) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			t := r.Header.Get("X-Token")
			if t == "" {
				t = r.URL.Query().Get("t")
			}
			if t != token {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			h(w, r)
		})
	}
	api("/api/state", func(w http.ResponseWriter, r *http.Request) {
		a.lastSeen.Store(time.Now().UnixNano())
		a.byeAt.Store(0)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(a.state())
	})
	api("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST", 405)
			return
		}
		var o Options
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&o)
		if !a.start(o) {
			http.Error(w, "уже запущено", 409)
		}
	})
	api("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if a.cancel != nil {
			a.cancel()
		}
		a.mu.Unlock()
	})
	api("/api/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST", 405)
			return
		}
		var req struct {
			ID  string `json:"id"`
			DoH bool   `json:"doh"`
		}
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req)
		a.mu.Lock()
		var srv *Server
		for i := range a.results {
			if a.results[i].ID == req.ID {
				s := a.results[i].Server
				srv = &s
				if a.results[i].DoHRes == nil || !a.results[i].DoHRes.OK {
					req.DoH = false // DoH включаем только если он реально прошёл в вашей сети
				}
			}
		}
		running, busy := a.status == "running", a.busy
		if srv != nil && !running && !busy {
			a.busy = true
		}
		a.mu.Unlock()
		switch {
		case srv == nil:
			http.Error(w, "сервер не найден", 404)
			return
		case running:
			http.Error(w, "дождитесь окончания теста", 409)
			return
		case busy:
			http.Error(w, "операция уже выполняется", 409)
			return
		}
		defer func() { a.mu.Lock(); a.busy = false; a.mu.Unlock() }()
		ap, err := a.applyDNS(*srv, req.DoH)
		if err != nil {
			a.logf("warn", "Применение DNS %s: %v", srv.ID, err)
			http.Error(w, err.Error(), 400)
			return
		}
		a.logf("info", "DNS изменён на %s (%s) для %d адаптеров", srv.Name, strings.Join(ap.IPs, ", "), len(ap.Adapters))
		json.NewEncoder(w).Encode(ap)
	})
	api("/api/revert", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST", 405)
			return
		}
		a.mu.Lock()
		if a.busy {
			a.mu.Unlock()
			http.Error(w, "операция уже выполняется", 409)
			return
		}
		a.busy = true
		a.mu.Unlock()
		defer func() { a.mu.Lock(); a.busy = false; a.mu.Unlock() }()
		if err := a.revertDNS(); err != nil {
			a.logf("warn", "Откат DNS: %v", err)
			http.Error(w, err.Error(), 400)
			return
		}
		a.logf("info", "DNS возвращён к прежним настройкам")
	})
	api("/api/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST", 405)
			return
		}
		a.mu.Lock()
		if a.busy {
			a.mu.Unlock()
			http.Error(w, "операция уже выполняется", 409)
			return
		}
		a.busy = true
		a.mu.Unlock()
		defer func() { a.mu.Lock(); a.busy = false; a.mu.Unlock() }()
		if err := a.resetDNS(); err != nil {
			a.logf("warn", "Сброс DNS: %v", err)
			http.Error(w, err.Error(), 400)
			return
		}
		a.logf("info", "DNS сброшен на автоматический (от провайдера/роутера)")
	})
	api("/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST", 405)
			return
		}
		a.mu.Lock()
		busy := a.upd.Status == "downloading" || a.upd.Status == "verifying" || a.upd.Status == "installing" || a.upd.Status == "restarting"
		a.mu.Unlock()
		if busy {
			http.Error(w, "обновление уже идёт", 409)
			return
		}
		err := a.checkUpdate(r.Context())
		if err != nil {
			a.logf("warn", "Проверка обновлений: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a.state().Update)
	})
	api("/api/update/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST", 405)
			return
		}
		a.mu.Lock()
		u, st, busyDNS := a.upd, a.status, a.busy
		active := u.Status == "downloading" || u.Status == "verifying" || u.Status == "installing" || u.Status == "restarting"
		ok := u.Available && u.Supported && a.rel != nil && !active && st != "running" && !busyDNS
		if ok {
			a.upd.Status, a.upd.Error, a.upd.Progress = "downloading", "", 0
		}
		a.mu.Unlock()
		switch {
		case active:
			http.Error(w, "обновление уже идёт", 409)
		case st == "running":
			http.Error(w, "дождитесь окончания теста", 409)
		case !u.Available:
			http.Error(w, "нечего обновлять", 409)
		case !u.Supported:
			http.Error(w, "для этой системы нет файла обновления — скачайте вручную", 409)
		case !ok:
			http.Error(w, "сейчас обновиться нельзя", 409)
		default:
			go a.runUpdate()
			w.WriteHeader(http.StatusAccepted)
		}
	})
	a.proxyRoutes(api)
	a.diagRoutes(api)
	api("/api/bye", func(w http.ResponseWriter, r *http.Request) { a.byeAt.Store(time.Now().UnixNano()) })
	api("/api/quit", func(w http.ResponseWriter, r *http.Request) {
		go func() { time.Sleep(200 * time.Millisecond); os.Exit(0) }()
	})
	api("/api/export.csv", func(w http.ResponseWriter, r *http.Request) {
		st := a.state()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="pingdns-results.csv"`)
		w.Write([]byte("\xEF\xBB\xBF"))
		cw := csv.NewWriter(w)
		cw.Write([]string{"Rank", "Name", "Provider", "Country", "IP", "Cached ms", "Uncached ms", "RU ms", "Loss %", "Score ms", "DNSSEC", "NXDOMAIN hijack", "Blocked probes", "DoT warm ms", "DoH warm ms", "IPv6 ms", "DPI"})
		f := func(x float64) string { return strconv.FormatFloat(x, 'f', 1, 64) }
		for _, r := range st.Results {
			if r.Status != "done" {
				continue
			}
			dot, doh, v6 := "", "", ""
			if r.V6 != nil {
				v6 = f(r.V6.Med)
			}
			if r.DoTRes != nil && r.DoTRes.OK {
				dot = f(r.DoTRes.WarmMs)
			}
			if r.DoHRes != nil && r.DoHRes.OK {
				doh = f(r.DoHRes.WarmMs)
			}
			cw.Write([]string{strconv.Itoa(r.Rank), r.Name, r.Provider, r.Country, r.ID, f(med(r.Cached)), f(med(r.Uncached)), f(med(r.RU)), f(r.Loss), f(r.Score),
				strconv.FormatBool(r.DNSSEC), strconv.FormatBool(r.Hijack), fmt.Sprintf("%d/%d", len(r.Blocked), r.BlockedN), dot, doh, v6, r.Dpi})
		}
		cw.Flush()
	})
	// защита от DNS-rebinding: принимаем только запросы к нашему адресу
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if host != addr && host != "localhost:"+strings.Split(addr, ":")[1] {
			http.Error(w, "bad host", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *App) watchdog(noBrowser bool) {
	start := time.Now()
	for range time.Tick(time.Second) {
		now := time.Now().UnixNano()
		if b := a.byeAt.Load(); b != 0 && now-b > int64(4*time.Second) {
			os.Exit(0) // окно закрыли
		}
		ls := a.lastSeen.Load()
		if ls != 0 && now-ls > int64(3*time.Minute) {
			os.Exit(0)
		}
		if ls == 0 && !noBrowser && time.Since(start) > 2*time.Minute {
			os.Exit(0)
		}
	}
}

func main() {
	noBrowser := flag.Bool("no-browser", false, "не открывать окно (для отладки)")
	port := flag.Int("port", 0, "порт (по умолчанию постоянный, а если занят — случайный)")
	showVer := flag.Bool("version", false, "показать версию и выйти")
	handoff := flag.Bool("handoff", false, "служебный: запуск после обновления на прежнем порту")
	flag.StringVar(&updateURL, "update-url", defaultUpdateURL, "служебный: адрес API релизов (для проверки обновления)")
	flag.Parse()
	if *showVer {
		fmt.Println(Version)
		return
	}

	var ln net.Listener
	var err error
	switch {
	case *handoff && *port != 0: // после обновления нужен тот же порт, чтобы окно переподключилось само
		ln, err = listenWithRetry(fmt.Sprintf("127.0.0.1:%d", *port), 15*time.Second)
	case *port != 0:
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	default:
		// постоянный порт даёт окну один и тот же адрес, и настройки в браузере сохраняются между запусками
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", defaultPort)); err != nil {
			ln, err = net.Listen("tcp", "127.0.0.1:0")
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	addr := ln.Addr().String()
	token := randHex(16)
	if t := os.Getenv("PINGDNS_TOKEN"); *handoff && len(t) == 32 {
		token = t
	}
	app := &App{status: "idle", applied: loadApplied(), ln: ln, token: token, port: ln.Addr().(*net.TCPAddr).Port}
	app.upd.Current = Version
	app.proxy = newProxy(app.lookupServer)
	app.reset(buildList(nil))
	app.logf("info", "PingDNS %s запущен", Version)
	go cleanupOld()
	app.proxy.logHook = app.logf
	app.proxy.SetConfig(loadProxyConfig())
	if c := app.proxy.Config(); c.ListsAuto && app.proxy.listsStale() { // раз в неделю освежаем списки
		go func() { time.Sleep(5 * time.Second); app.proxy.UpdateLists(nil) }()
	}
	if c := app.proxy.Config(); c.AutoStart && len(c.Default) > 0 {
		if err := app.startProxy(); err != nil {
			app.logf("warn", "Автозапуск DNS-прокси не удался: %v", err)
		}
	}
	go app.watchdog(*noBrowser && !*handoff)
	url := "http://" + addr + "/"
	switch {
	case *handoff:
		app.logf("info", "Программа обновлена и перезапущена")
	case *noBrowser:
		fmt.Println(url)
	default:
		go openWindow(url)
	}
	http.Serve(ln, app.routes(addr, token))
	if app.restarting.Load() {
		select {} // порт закрыт ради обновления: процесс завершит горутина обновления
	}
}
