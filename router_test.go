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

func withOwners(t *testing.T, m map[string]string) {
	old := ownerOf
	t.Cleanup(func() { ownerOf = old })
	ownerOf = func(_ context.Context, ip string) string { return m[ip] }
}

func TestOwnerOf(t *testing.T) {
	for o, list := range ownerNets {
		if len(parsedOwnerNets[o]) != len(list) {
			t.Errorf("%s: разобрано %d сетей из %d", o, len(parsedOwnerNets[o]), len(list))
		}
	}
	old := ptrLookup
	t.Cleanup(func() { ptrLookup = old })
	ptr := map[string][]string{
		"203.0.113.1": {"fra16s50-in-f3.1e100.net."}, "203.0.113.2": {"dns.quad9.net."}, "203.0.113.3": {"evilgoogle.com."},
		"203.0.113.4": {"x.google.com.evil.ru."}, "203.0.113.5": {"ns1.YANDEX.ru."},
	}
	ptrLookup = func(_ context.Context, ip string) []string { return ptr[ip] }
	cases := map[string]string{
		"172.217.37.151": "Google", "74.125.1.1": "Google", "162.158.1.1": "Cloudflare", "172.68.5.5": "Cloudflare",
		"37.140.169.114": "Яндекс", "77.88.8.8": "Яндекс",
		"193.232.231.49": "", "193.232.134.51": "", "10.0.0.1": "", "not-an-ip": "",
		"203.0.113.1": "Google", "203.0.113.2": "Quad9", "203.0.113.3": "", "203.0.113.4": "", "203.0.113.5": "Яндекс",
	}
	for ip, want := range cases {
		if got := ownerOf(context.Background(), ip); got != want {
			t.Errorf("%s → %q, ждали %q", ip, got, want)
		}
	}
}

func TestRouterCheck(t *testing.T) {
	var h atomic.Int64
	mkSrv := func(ip string) string { return "127.0.0.1:" + itoa(startFixedDNS(t, ip, &h)) }
	ctx := context.Background()
	probe := func(rep RouterReport, name string) RouterProbe {
		for _, p := range append(append([]RouterProbe{}, rep.Routers...), rep.Refs...) {
			if p.Name == name {
				return p
			}
		}
		t.Fatalf("нет %q", name)
		return RouterProbe{}
	}
	router := namedServer{"Роутер", mkSrv("203.0.113.10")}

	// 1. адрес роутера опознан (как у вас: роутер отвечает адресом Google, а «публичные» по UDP перехвачены)
	withOwners(t, map[string]string{"203.0.113.10": "Google", "198.51.100.77": "Яндекс"})
	refs := []namedServer{{"Cloudflare", mkSrv("198.51.100.7")}, {"Google", mkSrv("198.51.100.8")}, {"Яндекс", mkSrv("198.51.100.77")}, {"Quad9", mkSrv("198.51.100.9")}}
	rep := routerCheck(ctx, []namedServer{router}, refs)
	if rep.Verdict != "public" || !strings.Contains(rep.Detail, "Google") || !strings.Contains(rep.Detail, "шифруется ли") {
		t.Errorf("опознан Google: %+v", rep)
	}
	if !probe(rep, "Cloudflare").Suspect || !probe(rep, "Google").Suspect || probe(rep, "Яндекс").Suspect || probe(rep, "Quad9").Suspect {
		t.Errorf("подозрительными должны быть только Cloudflare и Google (Quad9 опознать нечем): %+v", rep.Refs)
	}
	if probe(rep, "Роутер").Owner != "Google" || probe(rep, "Роутер").Suspect {
		t.Errorf("роутер: %+v", rep.Routers)
	}

	// 2. роутер не опознан, но совпал по /24 с подлинным ответом публичного сервера
	withOwners(t, map[string]string{"203.0.113.77": "Google"})
	rep = routerCheck(ctx, []namedServer{router}, []namedServer{{"Google", mkSrv("203.0.113.77")}, {"Cloudflare", mkSrv("198.51.100.7")}})
	if rep.Verdict != "public" || !strings.Contains(rep.Detail, "Google") {
		t.Errorf("совпал с подлинным: %+v", rep)
	}

	// 3. роутер совпал по сети с «ответом» публичного сервера, который тому не принадлежит: DNS провайдера
	withOwners(t, map[string]string{})
	rep = routerCheck(ctx, []namedServer{router}, []namedServer{{"Cloudflare", mkSrv("203.0.113.55")}, {"Google", mkSrv("198.51.100.8")}})
	if rep.Verdict != "provider" || !strings.Contains(rep.Detail, "Cloudflare") || !strings.Contains(rep.Detail, "перехватывает") {
		t.Errorf("provider: %+v", rep)
	}

	// 4. не опознан и ни с чем не совпал, но есть подлинные ответы: другой сервер
	withOwners(t, map[string]string{"198.51.100.9": "Яндекс"})
	rep = routerCheck(ctx, []namedServer{router}, []namedServer{{"Яндекс", mkSrv("198.51.100.9")}, {"Google", mkSrv("198.51.100.8")}})
	if rep.Verdict != "other" {
		t.Errorf("other: %+v", rep)
	}

	// 5. сравнить не с чем: все «публичные» ответили чужими адресами
	withOwners(t, map[string]string{})
	rep = routerCheck(ctx, []namedServer{router}, []namedServer{{"Cloudflare", mkSrv("198.51.100.7")}, {"Google", mkSrv("198.51.100.8")}})
	if rep.Verdict != "unknown" || !strings.Contains(rep.Detail, "перехватывают") {
		t.Errorf("unknown: %+v", rep)
	}

	// 6. роутера нет / роутер молчит
	rep = routerCheck(ctx, nil, []namedServer{{"Google", mkSrv("198.51.100.8")}})
	if rep.Verdict != "none" || rep.Routers == nil {
		t.Errorf("none: %+v", rep)
	}
	rep = routerCheck(ctx, []namedServer{{"dead", "127.0.0.1:1"}}, []namedServer{{"Google", mkSrv("198.51.100.8")}})
	if rep.Verdict != "unknown" || rep.Routers[0].Err == "" || rep.Routers[0].IPs == nil {
		t.Errorf("dead: %+v", rep)
	}
}
