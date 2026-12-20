package main

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestEncodePS(t *testing.T) {
	raw, _ := base64.StdEncoding.DecodeString(encodePS("Get-Date 'я'"))
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	if string(utf16.Decode(u)) != "Get-Date 'я'" {
		t.Fatal("кодировка")
	}
}

func TestValidIPv4sBlocksInjection(t *testing.T) {
	for _, bad := range []string{"1.1.1.1';calc;'", "1.1.1.1\n", "::1", "0.0.0.0", "abc", "$(calc)"} {
		if _, err := validIPv4s([]string{bad}); err == nil && strings.TrimSpace(bad) != "1.1.1.1" {
			t.Fatalf("пропустил %q", bad)
		}
	}
	if ok, err := validIPv4s([]string{" 8.8.8.8 "}); err != nil || ok[0] != "8.8.8.8" {
		t.Fatal(err)
	}
}

func TestScripts(t *testing.T) {
	ap := scriptApply([]int{12, 7}, []string{"1.1.1.1", "1.0.0.1"}, "https://cloudflare-dns.com/dns-query", `C:\Temp\r.txt`)
	for _, want := range []string{"@(12,7)", "@('1.1.1.1','1.0.0.1')", "Add-DnsClientDohServerAddress", "Clear-DnsClientCache", `$r='C:\Temp\r.txt'`} {
		if !strings.Contains(ap, want) {
			t.Fatalf("нет %q в\n%s", want, ap)
		}
	}
	if strings.Contains(scriptApply([]int{1}, []string{"1.1.1.1"}, "", "r"), "Doh") {
		t.Fatal("DoH не запрашивали")
	}
	rv := scriptRevert([]Adapter{{Index: 3, Static: true, Servers: []string{"192.168.0.1"}}, {Index: 5}}, nil, "r")
	if !strings.Contains(rv, "-InterfaceIndex 3 -ServerAddresses @('192.168.0.1')") || !strings.Contains(rv, "-InterfaceIndex 5 -ResetServerAddresses") {
		t.Fatal(rv)
	}
}

func TestParseAdapters(t *testing.T) {
	one, err := parseAdapters([]byte("\ufeff" + `{"alias":"Ethernet","index":4,"static":false,"servers":["192.168.1.1"]}`))
	if err != nil || len(one) != 1 || one[0].Index != 4 {
		t.Fatalf("%v %v", one, err)
	}
	two, err := parseAdapters([]byte(`[{"alias":"a","index":1,"static":true,"servers":["1.1.1.1"]},{"alias":"b","index":2,"static":false,"servers":[]}]`))
	if err != nil || len(two) != 2 || !two[0].Static {
		t.Fatalf("%v %v", two, err)
	}
}

func TestApplyRevertFlow(t *testing.T) {
	dir := t.TempDir()
	oldRun, oldPath := runPS, appliedPath
	t.Cleanup(func() { runPS, appliedPath = oldRun, oldPath })
	appliedPath = func() string { return filepath.Join(dir, "applied.json") }
	var elevatedCalls int
	runPS = func(script string, elevated bool) (string, error) {
		if !elevated {
			return `[{"alias":"Ethernet","index":4,"static":true,"servers":["192.168.1.1"]}]`, nil
		}
		elevatedCalls++
		m := regexp.MustCompile(`\$r='([^']+)'`).FindStringSubmatch(script)
		os.WriteFile(m[1], []byte("OK"), 0o644)
		return "", nil
	}
	a := &App{status: "idle"}
	ap, err := a.applyDNS(Server{ID: "1.1.1.1", Name: "Cloudflare", IPs: []string{"1.1.1.1", "1.0.0.1"}, Port: 53}, false)
	if err != nil || ap.Adapters[0].Servers[0] != "192.168.1.1" {
		t.Fatalf("%v %v", ap, err)
	}
	if loadApplied() == nil {
		t.Fatal("бэкап не сохранён")
	}
	// повторное применение не должно затирать исходные настройки
	if ap2, _ := a.applyDNS(Server{ID: "8.8.8.8", IPs: []string{"8.8.8.8"}, Port: 53}, false); ap2.Adapters[0].Servers[0] != "192.168.1.1" {
		t.Fatal("исходные настройки потеряны")
	}
	if err := a.revertDNS(); err != nil || a.applied != nil || loadApplied() != nil {
		t.Fatalf("откат: %v", err)
	}
	if elevatedCalls != 3 {
		t.Fatalf("elevated=%d", elevatedCalls)
	}
	if _, err := a.applyDNS(Server{IPs: []string{"1.1.1.1"}, Port: 5353}, false); err == nil {
		t.Fatal("нестандартный порт должен отклоняться")
	}
}

func TestElevatedDenied(t *testing.T) {
	old := runPS
	t.Cleanup(func() { runPS = old })
	runPS = func(string, bool) (string, error) { return "", os.ErrPermission }
	if _, err := runElevated("x", filepath.Join(t.TempDir(), "r")); err == nil || !strings.Contains(err.Error(), "администратора") {
		t.Fatal(err)
	}
}

func TestScriptReset(t *testing.T) {
	sc := scriptReset([]int{3, 5}, []string{"1.1.1.1"}, "r")
	for _, want := range []string{"@(3,5)", "-ResetServerAddresses", "Remove-DnsClientDohServerAddress", "@('1.1.1.1')", "Clear-DnsClientCache", "throw $err"} {
		if !strings.Contains(sc, want) {
			t.Errorf("нет %q в\n%s", want, sc)
		}
	}
	if strings.Contains(scriptReset([]int{1}, nil, "r"), "Doh") {
		t.Error("без DoH-адресов записи DoH не трогаем")
	}
	if strings.Contains(sc, "-ServerAddresses @") {
		t.Error("сброс не должен задавать адреса")
	}
}

func TestResetDNSFlow(t *testing.T) {
	dir := t.TempDir()
	oldRun, oldPath := runPS, appliedPath
	t.Cleanup(func() { runPS, appliedPath = oldRun, oldPath })
	appliedPath = func() string { return filepath.Join(dir, "applied.json") }
	var elevated []string
	deny := false
	runPS = func(script string, el bool) (string, error) {
		if !el {
			return `[{"alias":"Ethernet","index":4,"static":true,"servers":["1.1.1.1"]}]`, nil
		}
		if deny {
			return "", errors.New("uac")
		}
		elevated = append(elevated, script)
		m := regexp.MustCompile(`\$r='([^']+)'`).FindStringSubmatch(script)
		os.WriteFile(m[1], []byte("OK"), 0o644)
		return "", nil
	}
	a := &App{status: "idle"}
	if _, err := a.applyDNS(Server{ID: "1.1.1.1", Name: "CF", IPs: []string{"1.1.1.1"}, DoH: "https://cloudflare-dns.com/dns-query", Port: 53}, true); err != nil {
		t.Fatal(err)
	}
	// отказ в UAC: ничего не стирается
	deny = true
	if err := a.resetDNS(); err == nil || a.applied == nil || loadApplied() == nil {
		t.Fatalf("при отказе состояние должно сохраниться: %v", err)
	}
	deny = false
	// в applied есть адаптер 4, а сейчас активен ещё и 7 — сбрасываем оба и убираем наш DoH
	runPS = func(script string, el bool) (string, error) {
		if !el {
			return `[{"alias":"Ethernet","index":4,"static":false,"servers":[]},{"alias":"Wi-Fi","index":7,"static":false,"servers":[]}]`, nil
		}
		elevated = append(elevated, script)
		m := regexp.MustCompile(`\$r='([^']+)'`).FindStringSubmatch(script)
		os.WriteFile(m[1], []byte("OK"), 0o644)
		return "", nil
	}
	elevated = nil
	if err := a.resetDNS(); err != nil {
		t.Fatal(err)
	}
	if len(elevated) != 1 || !strings.Contains(elevated[0], "@(4,7)") || !strings.Contains(elevated[0], "Remove-DnsClientDohServerAddress") {
		t.Fatalf("%v", elevated)
	}
	if a.applied != nil || loadApplied() != nil {
		t.Fatal("после сброса запись о применении должна исчезнуть")
	}
	// без applied тоже работает (например, файл потерян)
	if err := a.resetDNS(); err != nil {
		t.Fatal(err)
	}
	// нет адаптеров вообще
	runPS = func(string, bool) (string, error) { return "", errors.New("нет") }
	if err := a.resetDNS(); err == nil {
		t.Fatal("без адаптеров должна быть ошибка")
	}
}

func TestResetAPI(t *testing.T) {
	a := &App{}
	if code, _ := apiCall(t, a, "GET", "/api/reset", ""); code != 405 {
		t.Fatal(code)
	}
	a.busy = true
	if code, _ := apiCall(t, a, "POST", "/api/reset", ""); code != 409 {
		t.Fatal("ждали 409", code)
	}
}
