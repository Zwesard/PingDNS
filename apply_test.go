package main

import (
	"encoding/base64"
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
