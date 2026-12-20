package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testAddr = "127.0.0.1:47931"

func apiCall(t *testing.T, a *App, method, path, body string) (int, string) {
	t.Helper()
	h := a.routes(testAddr, "tok")
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = testAddr
	req.Header.Set("X-Token", "tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func fakeDiagFactory(t *testing.T) {
	old := diagFactory
	t.Cleanup(func() { diagFactory = old })
	diagFactory = func() *Diag {
		return &Diag{Port: "443", Benign: "example.com",
			SysLookup: func(context.Context, string) ([]string, error) { return nil, errors.New("x") },
			RefLookup: func(context.Context, string) ([]string, string, error) { return nil, "", errors.New("x") },
		}
	}
}

func TestDiagAPI(t *testing.T) {
	fakeDiagFactory(t)
	a := &App{}
	code0, body0 := apiCall(t, a, "GET", "/api/diag", "")
	if code0 != 200 || !strings.Contains(body0, `"refChannels":[]`) || !strings.Contains(body0, `"results":[]`) {
		t.Fatal(code0, body0)
	}
	if code, body := apiCall(t, a, "GET", "/api/diag/start", ""); code != 405 {
		t.Fatal(code, body)
	}
	if code, _ := apiCall(t, a, "POST", "/api/diag/start", `{"domains":["bad domain!"]}`); code != 400 {
		t.Fatal("ждали 400 на плохой домен", code)
	}
	if code, _ := apiCall(t, a, "POST", "/api/diag/start", `не json`); code != 400 {
		t.Fatal("ждали 400 на мусор", code)
	}
	if code, _ := apiCall(t, a, "POST", "/api/diag/start", `{"domains":[]}`); code != 400 {
		t.Fatal("ждали 400 на пустой список", code)
	}
	code, body := apiCall(t, a, "POST", "/api/diag/start", `{"domains":["https://www.A.test/x","b.test"]}`)
	if code != 200 {
		t.Fatal(code, body)
	}
	var st DiagState
	json.Unmarshal([]byte(body), &st)
	if st.Total != 2 || st.Results[0].Domain != "a.test" {
		t.Fatalf("%+v", st)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if !a.diagState().Running {
			break
		}
	}
	_, body = apiCall(t, a, "GET", "/api/diag", "")
	st = DiagState{}
	json.Unmarshal([]byte(body), &st)
	if st.Running || st.Done != 2 || st.Results[1].Verdict != "noref" {
		t.Fatalf("%s", body)
	}
	// без токена — отказ
	h := a.routes(testAddr, "tok")
	req := httptest.NewRequest("GET", "/api/diag", nil)
	req.Host = testAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatal("без токена должно быть 403")
	}
}

func TestDiagAPIBusy(t *testing.T) {
	old := diagFactory
	defer func() { diagFactory = old }()
	release := make(chan struct{})
	diagFactory = func() *Diag {
		return &Diag{Port: "443", Benign: "example.com",
			SysLookup: func(ctx context.Context, _ string) ([]string, error) { <-release; return nil, errors.New("x") },
			RefLookup: func(context.Context, string) ([]string, string, error) { return nil, "", errors.New("x") },
		}
	}
	a := &App{}
	if code, _ := apiCall(t, a, "POST", "/api/diag/start", `{"domains":["a.test"]}`); code != 200 {
		t.Fatal(code)
	}
	if code, _ := apiCall(t, a, "POST", "/api/diag/start", `{"domains":["b.test"]}`); code != 409 {
		t.Fatal("ждали 409, пока идёт проверка", code)
	}
	close(release)
}

func TestRouterCheckAPI(t *testing.T) {
	var h atomic.Int64
	router := startFixedDNS(t, "203.0.113.10", &h)
	ref := startFixedDNS(t, "203.0.113.99", &h)
	oldL, oldR := routerListFn, routerRefsFn
	defer func() { routerListFn, routerRefsFn = oldL, oldR }()
	routerListFn = func() []namedServer { return []namedServer{{"r", "127.0.0.1:" + itoa(router)}} }
	routerRefsFn = func() []namedServer { return []namedServer{{"Google", "127.0.0.1:" + itoa(ref)}} }
	withOwners(t, map[string]string{"203.0.113.10": "Cloudflare"})
	code, body := apiCall(t, &App{}, "POST", "/api/router/check", "")
	if code != 200 {
		t.Fatal(code, body)
	}
	var rep RouterReport
	json.Unmarshal([]byte(body), &rep)
	if rep.Verdict != "public" || len(rep.Routers) != 1 || rep.Routers[0].Owner != "Cloudflare" || !rep.Refs[0].Suspect {
		t.Fatalf("%s", body)
	}
	if !strings.Contains(body, `"owner":"Cloudflare"`) || !strings.Contains(body, `"suspect":true`) {
		t.Fatalf("в JSON нет owner/suspect: %s", body)
	}
	routerListFn = func() []namedServer { return []namedServer{} }
	_, body = apiCall(t, &App{}, "POST", "/api/router/check", "")
	if !strings.Contains(body, `"routers":[]`) || !strings.Contains(body, `"none"`) {
		t.Fatalf("%s", body)
	}
}

func TestRouterScriptAPI(t *testing.T) {
	cf := srvByName(t, "Cloudflare")
	g := srvByName(t, "Google Public DNS")
	a := &App{results: []Result{
		{Server: cf, Status: "done", DoHRes: &Enc{OK: true}, DoTRes: &Enc{OK: false}},
		{Server: g, Status: "done", DoHRes: &Enc{OK: false}, DoTRes: &Enc{OK: false}},
	}}
	code, body := apiCall(t, a, "POST", "/api/router/script", `{"kind":"dns","ids":["1.1.1.1"]}`)
	if code != 200 {
		t.Fatal(code, body)
	}
	var r scriptResp
	json.Unmarshal([]byte(body), &r)
	if r.Count != 1 || !strings.Contains(r.Script, "https upstream https://cloudflare-dns.com") || strings.Contains(r.Script, "tls upstream") || len(r.Notes) == 0 {
		t.Fatalf("DoT не прошёл — его быть не должно: %+v", r)
	}
	if code, _ := apiCall(t, a, "POST", "/api/router/script", `{"kind":"dns","ids":["8.8.8.8"]}`); code != 400 {
		t.Fatal("сервер без рабочих каналов — 400", code)
	}
	if code, _ := apiCall(t, a, "POST", "/api/router/script", `{"kind":"dns","ids":["9.9.9.9"]}`); code != 404 {
		t.Fatal("неизвестный сервер — 404", code)
	}
	if code, _ := apiCall(t, a, "POST", "/api/router/script", `{"kind":"dns","ids":[]}`); code != 400 {
		t.Fatal("пустой выбор — 400", code)
	}
	if code, _ := apiCall(t, a, "POST", "/api/router/script", `{"kind":"???"}`); code != 400 {
		t.Fatal("неизвестный тип — 400", code)
	}

	// маршруты: домены из диагностики с вердиктами ip/sni/tls
	a.diag.results = []DiagResult{
		{Domain: "a.com", Verdict: "ip"}, {Domain: "b.com", Verdict: "dns"}, {Domain: "c.com", Verdict: "sni"},
		{Domain: "d.com", Verdict: "ok"}, {Domain: "e.com", Verdict: "tls"},
	}
	code, body = apiCall(t, a, "POST", "/api/router/script", `{"kind":"routes","iface":"Wireguard0"}`)
	if code != 200 {
		t.Fatal(code, body)
	}
	r = scriptResp{}
	json.Unmarshal([]byte(body), &r)
	if r.Count != 3 || strings.Contains(r.Script, "b.com") || strings.Contains(r.Script, "d.com") || !strings.Contains(r.Script, "include e.com") {
		t.Fatalf("%+v", r)
	}
	// явный список побеждает диагностику
	_, body = apiCall(t, a, "POST", "/api/router/script", `{"kind":"routes","iface":"wg0","domains":["https://X.org/p"]}`)
	if !strings.Contains(body, "include x.org") || strings.Contains(body, "a.com") {
		t.Fatalf("%s", body)
	}
	if code, _ := apiCall(t, a, "POST", "/api/router/script", `{"kind":"routes","iface":"bad iface","domains":["x.org"]}`); code != 400 {
		t.Fatal("плохой интерфейс — 400", code)
	}
	if code, _ := apiCall(t, &App{}, "POST", "/api/router/script", `{"kind":"routes","iface":"wg0"}`); code != 400 {
		t.Fatal("нет ни диагностики, ни доменов — 400", code)
	}
}

func TestNetcrazeNotesWarnAboutDomainDNS(t *testing.T) {
	has := func(notes []string, subs ...string) bool {
		for _, n := range notes {
			ok := true
			for _, s := range subs {
				ok = ok && strings.Contains(n, s)
			}
			if ok {
				return true
			}
		}
		return false
	}
	if !has(netcrazeRouteNotes, "Не проверено", "Маршруты DNS", "отдельный DNS", "форума") {
		t.Errorf("в заметках к маршрутам нет предупреждения про отдельный DNS: %v", netcrazeRouteNotes)
	}
	if !has(netcrazeDNSNotes, "без привязки к домену", "не проверено") {
		t.Errorf("в заметках к DNS нет пояснения про привязку к домену: %v", netcrazeDNSNotes)
	}
}
