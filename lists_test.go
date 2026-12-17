package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseListFormats(t *testing.T) {
	src := `# комментарий
! комментарий AdGuard
[Adblock Plus 2.0]
127.0.0.1 localhost
0.0.0.0 0.0.0.0
0.0.0.0 ads.example.com tracker.example.net # хвостовой комментарий
plain.example.org
*.wild.example.org
||adguard.example.com^
||ad-*.mid.example.com^
||path.example.com/ads^
||mod.example.com^$important
@@||allowed.example.com^
UPPER.Example.COM
nodot
192.168.1.1
bad_domain!.com
`
	res, err := parseList(strings.NewReader(src), false)
	if err != nil {
		t.Fatal(err)
	}
	blk, alw := buildSet(res.block), buildSet(res.allow)
	for _, d := range []string{"ads.example.com", "tracker.example.net", "plain.example.org", "wild.example.org", "adguard.example.com", "upper.example.com"} {
		if !blk.matches(d) {
			t.Errorf("должен блокироваться: %s", d)
		}
	}
	for _, d := range []string{"localhost", "0.0.0.0", "ad-x.mid.example.com", "path.example.com", "mod.example.com", "nodot", "192.168.1.1", "allowed.example.com", "bad_domain!.com", "example.com"} {
		if blk.matches(d) {
			t.Errorf("не должен блокироваться: %s", d)
		}
	}
	if !alw.matches("allowed.example.com") || len(res.block) != 6 || res.skipped < 6 {
		t.Fatalf("исключения/счётчики: allow=%v block=%d skipped=%d", alw.matches("allowed.example.com"), len(res.block), res.skipped)
	}
	// в собственном списке одиночная зона (TLD) допустима
	own, _ := parseList(strings.NewReader("xyz\nexample.com"), true)
	if !buildSet(own.block).matches("anything.xyz") {
		t.Fatal("зона xyz в своём списке должна работать")
	}
}

func TestDomainSetMatches(t *testing.T) {
	s := buildSet([]uint64{fnv64("example.com"), fnv64("ads.tracker.net"), fnv64("example.com")})
	yes := []string{"example.com", "www.example.com", "a.b.c.example.com", "ads.tracker.net", "x.ads.tracker.net"}
	no := []string{"notexample.com", "example.com.evil.org", "tracker.net", "com", "example.co"}
	for _, d := range yes {
		if !s.matches(d) {
			t.Errorf("должен совпасть: %s", d)
		}
	}
	for _, d := range no {
		if s.matches(d) {
			t.Errorf("не должен совпасть: %s", d)
		}
	}
	if len(s.h) != 2 {
		t.Fatalf("дубликаты не убраны: %d", len(s.h))
	}
	var empty *domainSet
	if empty.matches("a.com") {
		t.Fatal("пустое множество")
	}
}

func TestBlockReplyModes(t *testing.T) {
	mk := func(typ uint16) ([]byte, query) {
		_, pkt := buildQuery("ads.example.com", typ, false)
		q, _ := parseQuery(pkt)
		return pkt, q
	}
	pkt, q := mk(TypeA)
	if m, _ := parseMsg(blockReply(pkt, q, "nxdomain")); m.RCode != 3 || len(m.IPs) != 0 {
		t.Fatalf("nxdomain: %+v", m)
	}
	if m, _ := parseMsg(blockReply(pkt, q, "null")); m.RCode != 0 || len(m.IPs) != 1 || m.IPs[0].String() != "0.0.0.0" {
		t.Fatalf("null A: %+v", m)
	}
	pkt6, q6 := mk(28)
	r := blockReply(pkt6, q6, "null")
	if m, _ := parseMsg(r); m.RCode != 0 || m.ANCount != 1 || len(r) < q6.qEnd+12+16 || binary.BigEndian.Uint16(r[q6.qEnd+10:]) != 16 {
		t.Fatalf("null AAAA: %+v", m)
	}
	pktMX, qMX := mk(15)
	if m, _ := parseMsg(blockReply(pktMX, qMX, "null")); m.RCode != 0 || m.ANCount != 0 {
		t.Fatalf("null MX: %+v", m)
	}
}

func useTempLists(t *testing.T) {
	dir := t.TempDir()
	old := listsDir
	listsDir = func() string { return dir }
	t.Cleanup(func() { listsDir = old })
}

func hostsServer(t *testing.T, body string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	t.Cleanup(srv.Close)
	return srv
}

func waitList(t *testing.T, p *Proxy, id, want string) ListStatus {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	var last ListStatus
	for time.Now().Before(end) {
		for _, s := range p.listStatuses() {
			if s.ID == id {
				last = s
			}
		}
		if last.Status == want {
			return last
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("список %s: ждали статус %s, получили %+v", id, want, last)
	return last
}

func TestProxyListsIntegration(t *testing.T) {
	useTempLists(t)
	web := hostsServer(t, "0.0.0.0 blocked.example\n0.0.0.0 ads.tracker.test\n0.0.0.0 github.com\n0.0.0.0 allowed.test\n")
	var h1, h2 atomic.Int64
	srvs := map[string]Server{"def": srvAt("def", startFixedDNS(t, "1.1.1.1", &h1)), "alt": srvAt("alt", startFixedDNS(t, "5.5.5.5", &h2))}
	cfg := ProxyConfig{
		Default: []Endpoint{{ID: "def", Proto: "udp"}},
		Allow:   []string{"allowed.test"},
		Lists:   []ListSource{{ID: "t1", Name: "Тест", URL: web.URL + "/hosts.txt", Enabled: true, Action: "block"}},
		Rules:   []Rule{{Pattern: "user.blocked.example", Action: "forward", Upstream: []Endpoint{{ID: "alt", Proto: "udp"}}}},
	}
	p, addr := testProxy(t, srvs, cfg)
	if got := firstIP(askProxy(t, addr, "blocked.example")); got != "1.1.1.1" {
		t.Fatalf("список ещё не загружен — запрос должен пройти: %s", got)
	}
	if s := waitList(t, p, "t1", "empty"); s.Count != 0 {
		t.Fatalf("%+v", s)
	}
	p.UpdateLists(nil)
	s := waitList(t, p, "t1", "ok")
	if s.Count != 4 {
		t.Fatalf("загружено доменов: %d, ожидали 4", s.Count)
	}
	for _, d := range []string{"blocked.example", "www.blocked.example", "ads.tracker.test"} {
		if m := askProxy(t, addr, d); m.RCode != 3 || len(m.IPs) != 0 {
			t.Errorf("%s должен блокироваться: rcode=%d", d, m.RCode)
		}
	}
	pass := map[string]string{
		"notblocked.example":   "1.1.1.1",
		"github.com":           "1.1.1.1", // встроенное исключение сильнее списка
		"allowed.test":         "1.1.1.1", // исключение пользователя сильнее списка
		"user.blocked.example": "5.5.5.5", // правило пользователя сильнее списка
	}
	for d, want := range pass {
		if got := firstIP(askProxy(t, addr, d)); got != want {
			t.Errorf("%s → %q, ожидали %q", d, got, want)
		}
	}
	if st := waitList(t, p, "t1", "ok"); st.Blocked < 3 {
		t.Fatalf("счётчик блокировок списка: %d", st.Blocked)
	}
	if l := p.State().Log; l[len(l)-1].Rule == "" {
		t.Fatal("в журнале нет названия правила")
	}
	// режим «пустышка»: приложение получает 0.0.0.0 вместо ошибки DNS
	cfg.BlockMode = "null"
	p.SetConfig(cfg)
	if m := askProxy(t, addr, "blocked.example"); m.RCode != 0 || len(m.IPs) != 1 || m.IPs[0].String() != "0.0.0.0" {
		t.Fatalf("режим null: %+v", m)
	}
	// выключенный список не действует
	cfg.Lists[0].Enabled = false
	p.SetConfig(cfg)
	if got := firstIP(askProxy(t, addr, "blocked.example")); got != "1.1.1.1" {
		t.Fatalf("выключенный список блокирует: %s", got)
	}
}

func TestListForwardAction(t *testing.T) {
	useTempLists(t)
	var h1, h2 atomic.Int64
	srvs := map[string]Server{"def": srvAt("def", startFixedDNS(t, "1.1.1.1", &h1)), "alt": srvAt("alt", startFixedDNS(t, "5.5.5.5", &h2))}
	cfg := ProxyConfig{
		Default: []Endpoint{{ID: "def", Proto: "udp"}},
		Lists:   []ListSource{{ID: "own", Name: "Свой", Enabled: true, Action: "forward", Upstream: []Endpoint{{ID: "alt", Proto: "udp"}}, Text: "# мои сайты\nspecial.example\n"}},
	}
	_, addr := testProxy(t, srvs, cfg)
	if got := firstIP(askProxy(t, addr, "x.special.example")); got != "5.5.5.5" {
		t.Fatalf("список с пересылкой: %s", got)
	}
	if got := firstIP(askProxy(t, addr, "other.example")); got != "1.1.1.1" {
		t.Fatalf("остальное — на основной: %s", got)
	}
}

func TestListCachedOnDisk(t *testing.T) {
	useTempLists(t)
	web := hostsServer(t, "0.0.0.0 cached.example\n")
	cfg := ProxyConfig{Lists: []ListSource{{ID: "c1", Name: "К", URL: web.URL, Enabled: true, Action: "block"}}}
	cfg.normalize()
	p1 := newProxy(func(string) (Server, *Result, bool) { return Server{}, nil, false })
	p1.SetConfig(cfg)
	p1.UpdateLists(nil)
	waitList(t, p1, "c1", "ok")
	web.Close() // сети больше нет — новая копия программы берёт список с диска
	p2 := newProxy(func(string) (Server, *Result, bool) { return Server{}, nil, false })
	p2.SetConfig(cfg)
	if s := waitList(t, p2, "c1", "ok"); s.Count != 1 || s.Updated == 0 {
		t.Fatalf("%+v", s)
	}
	if !p2.listMatch("a.cached.example").src.Enabled {
		t.Fatal("список с диска не работает")
	}
	if p2.listsStale() {
		t.Fatal("свежий список не должен считаться устаревшим")
	}
	old := time.Now().Add(-10 * 24 * time.Hour)
	os.Chtimes(listFile("c1"), old, old)
	if !p2.listsStale() {
		t.Fatal("десятидневный список должен считаться устаревшим")
	}
}

func TestDownloadListErrors(t *testing.T) {
	useTempLists(t)
	os.MkdirAll(listsDir(), 0o755)
	os.WriteFile(listFile("e1"), []byte("0.0.0.0 old.example\n"), 0o644)
	ctx := context.Background()
	src := func(u string) ListSource { return ListSource{ID: "e1", Name: "E", URL: u} }

	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	if err := downloadList(ctx, src(notFound.URL)); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: %v", err)
	}
	html := hostsServer(t, "<html><body>Access denied</body></html>")
	if err := downloadList(ctx, src(html.URL)); err == nil || !strings.Contains(err.Error(), "не найдено доменов") {
		t.Fatalf("html вместо списка: %v", err)
	}
	old := maxListBytes
	maxListBytes = 1000
	defer func() { maxListBytes = old }()
	big := hostsServer(t, strings.Repeat("0.0.0.0 big.example\n", 500))
	if err := downloadList(ctx, src(big.URL)); err == nil || !strings.Contains(err.Error(), "слишком большой") {
		t.Fatalf("большой файл: %v", err)
	}
	if b, _ := os.ReadFile(listFile("e1")); !strings.Contains(string(b), "old.example") {
		t.Fatal("после неудачной загрузки старая копия должна остаться нетронутой")
	}
	if matches, _ := os.ReadDir(listsDir()); len(matches) != 1 {
		t.Fatalf("остались временные файлы: %v", matches)
	}
}

func TestNormalizeLists(t *testing.T) {
	good := ProxyConfig{BlockMode: "", Allow: []string{" *.Ok.Test ", "ok.test", ""}, Lists: []ListSource{{ID: " A1 ", URL: "https://x.example/l.txt", Enabled: true, Action: "block", Text: "игнорируется"}}}
	if err := good.normalize(); err != nil {
		t.Fatal(err)
	}
	if good.BlockMode != "nxdomain" || len(good.Allow) != 1 || good.Allow[0] != "ok.test" || good.Lists[0].ID != "a1" || good.Lists[0].Name != "a1" || good.Lists[0].Text != "" {
		t.Fatalf("%+v", good)
	}
	bad := map[string]ProxyConfig{
		"плохой id":      {Lists: []ListSource{{ID: "Bad ID!", Action: "block"}}},
		"повтор id":      {Lists: []ListSource{{ID: "a", Action: "block"}, {ID: "A", Action: "block"}}},
		"ftp":            {Lists: []ListSource{{ID: "a", URL: "ftp://x/y", Action: "block"}}},
		"без хоста":      {Lists: []ListSource{{ID: "a", URL: "https://", Action: "block"}}},
		"forward пустой": {Lists: []ListSource{{ID: "a", Action: "forward"}}},
		"действие":       {Lists: []ListSource{{ID: "a", Action: "x"}}},
		"режим":          {BlockMode: "boom"},
		"исключение":     {Allow: []string{"bad domain"}},
		"текст":          {Lists: []ListSource{{ID: "a", Action: "block", Text: strings.Repeat("a", maxCustomText+1)}}},
		"много списков":  {Lists: make([]ListSource, 21)},
		"стратегия":      {Strategy: "chaos"},
	}
	for name, c := range bad {
		if c.normalize() == nil {
			t.Errorf("%s: должно отклоняться", name)
		}
	}
}
