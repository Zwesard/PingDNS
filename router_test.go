package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
)

func srvByName(t *testing.T, name string) Server {
	t.Helper()
	for _, s := range defaultServers() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("нет сервера %q", name)
	return Server{}
}

func TestNetcrazeDNSScript(t *testing.T) {
	cf, g, y := srvByName(t, "Cloudflare"), srvByName(t, "Google Public DNS"), srvByName(t, "Яндекс.DNS Базовый")
	text, n, err := netcrazeDNSScript([]Server{cf, g, y})
	if err != nil {
		t.Fatal(err)
	}
	if n != 8 {
		t.Fatalf("n=%d, ждали 8 (лимит роутера)\n%s", n, text)
	}
	for _, want := range []string{
		"https upstream https://cloudflare-dns.com/dns-query dnsm",
		"tls upstream 1.1.1.1 853 sni one.one.one.one",
		"dns.google",
		"https upstream https://common.dot.dns.yandex.net/dns-query dnsm",
		"tls upstream 77.88.8.8 853 sni common.dot.dns.yandex.net",
		"system configuration save",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("нет %q в\n%s", want, text)
		}
	}
	if strings.Contains(text, "tls upstream 77.88.8.1") {
		t.Errorf("лишняя запись сверх лимита:\n%s", text)
	}
	// порядок: Cloudflare раньше Google раньше Яндекса
	if !(strings.Index(text, "cloudflare") < strings.Index(text, "dns.google") && strings.Index(text, "dns.google") < strings.Index(text, "yandex")) {
		t.Errorf("порядок серверов не сохранён:\n%s", text)
	}
	if c := strings.Count(text, "upstream"); c != 8 {
		t.Errorf("записей %d", c)
	}
}

func TestNetcrazeDNSScriptInjection(t *testing.T) {
	bad := Server{DoH: "https://x.com/a\nno ip", DoT: "evil.com\nsystem reboot", IPs: []string{"1.1.1.1\nexit", "1.2.3.4"}}
	text, n, err := netcrazeDNSScript([]Server{bad})
	if err == nil {
		t.Fatalf("ждали ошибку, получили n=%d\n%s", n, text)
	}
	good := Server{DoT: "ok.example.com", IPs: []string{"1.2.3.4 ; reboot", "5.6.7.8"}}
	text, n, err = netcrazeDNSScript([]Server{good})
	if err != nil || n != 1 || strings.Contains(text, "reboot") {
		t.Fatalf("n=%d err=%v\n%s", n, err, text)
	}
	if _, _, err := netcrazeDNSScript(nil); err == nil {
		t.Error("пустой список должен давать ошибку")
	}
}

func TestNetcrazeRouteScript(t *testing.T) {
	text, n, err := netcrazeRouteScript([]string{"YouTube.com", "youtube.com", "t.me."}, "Wireguard0")
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, want := range []string{"include youtube.com", "include t.me", "route object-group pingdns Wireguard0 auto"} {
		if !strings.Contains(text, want) {
			t.Errorf("нет %q\n%s", want, text)
		}
	}
	for _, iface := range []string{"", "a b", "x\nexit", strings.Repeat("a", 33)} {
		if _, _, err := netcrazeRouteScript([]string{"a.com"}, iface); err == nil {
			t.Errorf("интерфейс %q должен отклоняться", iface)
		}
	}
	if _, _, err := netcrazeRouteScript([]string{"a.com\nexit"}, "wg0"); err == nil {
		t.Error("домен с переводом строки должен отклоняться")
	}
	if _, _, err := netcrazeRouteScript(nil, "wg0"); err == nil {
		t.Error("пусто — ошибка")
	}
	var many []string
	for i := 0; i < 301; i++ {
		many = append(many, "a"+strings.Repeat("b", i%5)+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+string(rune('a'+i/676))+".com")
	}
	if _, _, err := netcrazeRouteScript(many, "wg0"); err == nil {
		t.Error("больше 300 — ошибка")
	}
}

func TestSame24(t *testing.T) {
	if !same24([]string{"1.2.3.4"}, []string{"9.9.9.9", "1.2.3.200"}) {
		t.Error("одна сеть /24")
	}
	if same24([]string{"1.2.3.4"}, []string{"1.2.4.4"}) || same24(nil, []string{"1.2.3.4"}) || same24([]string{"x"}, []string{"y"}) {
		t.Error("разные сети")
	}
}

func TestRouterCheck(t *testing.T) {
	var h atomic.Int64
	router := startFixedDNS(t, "203.0.113.10", &h)
	ref := startFixedDNS(t, "198.51.100.7", &h)
	refSame := startFixedDNS(t, "203.0.113.77", &h) // тот же /24, что у роутера
	rs := func(p int) namedServer { return namedServer{"r", "127.0.0.1:" + itoa(p)} }
	ctx := context.Background()

	rep := routerCheck(ctx, []namedServer{rs(router)}, []namedServer{{"A", rs(ref).Addr}, {"B", rs(refSame).Addr}})
	if rep.Verdict != "public" || !strings.Contains(rep.Detail, "B") {
		t.Errorf("public: %+v", rep)
	}
	rep = routerCheck(ctx, []namedServer{rs(router)}, []namedServer{{"A", rs(ref).Addr}})
	if rep.Verdict != "provider" {
		t.Errorf("provider: %+v", rep)
	}
	rep = routerCheck(ctx, nil, []namedServer{{"A", rs(ref).Addr}})
	if rep.Verdict != "none" || rep.Routers == nil {
		t.Errorf("none: %+v", rep)
	}
	rep = routerCheck(ctx, []namedServer{{"dead", "127.0.0.1:1"}}, []namedServer{{"A", rs(ref).Addr}})
	if rep.Verdict != "unknown" || rep.Routers[0].Err == "" || rep.Routers[0].IPs == nil {
		t.Errorf("unknown: %+v", rep)
	}
}
