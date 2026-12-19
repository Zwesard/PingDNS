package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// startMockDNS поднимает локальный DNS: .invalid/.example.com/pd* → NXDOMAIN, два «заблокированных» сайта → 10.10.10.10.
func startMockDNS(t *testing.T, hijack bool) (string, int) {
	return startMock(t, "udp", "127.0.0.1:0", hijack)
}

func startMockDNS6(t *testing.T) (string, int) { return startMock(t, "udp6", "[::1]:0", false) }

func startMock(t *testing.T, network, listen string, hijack bool) (string, int) {
	pc, err := net.ListenPacket(network, listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := mockReply(append([]byte(nil), buf[:n]...), hijack)
			if resp == nil {
				continue
			}
			pc.WriteTo(resp, addr)
		}
	}()
	a := pc.LocalAddr().(*net.UDPAddr)
	return a.IP.String(), a.Port
}

func TestWire(t *testing.T) {
	id, pkt := buildQuery("example.com", TypeA, true)
	if binary.BigEndian.Uint16(pkt) != id {
		t.Fatal("id")
	}
	name, typ, _ := parseQuestion(pkt)
	if name != "example.com" || typ != TypeA {
		t.Fatalf("question: %q %d", name, typ)
	}
	if _, err := parseMsg(pkt); err == nil {
		t.Fatal("запрос не должен считаться ответом")
	}
}

func TestBenchClean(t *testing.T) {
	ip, port := startMockDNS(t, false)
	o := Options{Queries: 3, TimeoutMs: 500}
	o.norm()
	r := benchServer(context.Background(), Server{ID: ip, Name: "mock", IPs: []string{ip}, Port: port}, o)
	if r.Status != "done" || r.Loss != 0 || r.Cached == nil || r.Uncached == nil || r.RU == nil {
		t.Fatalf("%+v", r)
	}
	if r.Hijack || !r.DNSSEC {
		t.Fatalf("hijack=%v dnssec=%v", r.Hijack, r.DNSSEC)
	}
	if len(r.Dom) != len(blockProbe) {
		t.Fatalf("dom %d", len(r.Dom))
	}
}

func TestHijackAndBlock(t *testing.T) {
	var rs []Result
	for i := 0; i < 4; i++ {
		ip, port := startMockDNS(t, i == 0)
		o := Options{Queries: 2, TimeoutMs: 500}
		o.norm()
		rs = append(rs, benchServer(context.Background(), Server{ID: ip + ":" + string(rune('a'+i)), Name: "m", IPs: []string{ip}, Port: port}, o))
	}
	// «настоящий» ответ для rutracker/linkedin даёт только один сервер — подменим руками
	for _, d := range []string{"rutracker.org", "linkedin.com"} {
		for i := 1; i < 4; i++ {
			rs[i].Dom[d] = DomAns{Got: true, IPs: []string{"1.2." + string(rune('0'+len(d)%9)) + "." + string(rune('0'+i))}}
		}
	}
	rs = finalize(rs)
	var hij, blk int
	for _, r := range rs {
		if r.Hijack {
			hij++
		}
		if len(r.Blocked) > 0 {
			blk++
		}
	}
	if hij != 1 {
		t.Fatalf("hijack=%d", hij)
	}
	if blk != 1 {
		t.Fatalf("blocked=%d (ожидали 1: сервер с 10.10.10.10)", blk)
	}
}

func TestDownAndCancel(t *testing.T) {
	o := Options{Queries: 2, TimeoutMs: 300}
	o.norm()
	start := time.Now()
	r := benchServer(context.Background(), Server{ID: "127.0.0.1", IPs: []string{"127.0.0.1"}, Port: 1}, o)
	if r.Status != "down" || time.Since(start) > 4*time.Second {
		t.Fatalf("%s %v", r.Status, time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := benchServer(ctx, Server{IPs: []string{"127.0.0.1"}, Port: 1}, o); r.Status != "pending" {
		t.Fatal("отмена")
	}
}

func TestScoreAndRank(t *testing.T) {
	mkr := func(id string, c, u, ru float64, loss float64) Result {
		return Result{Server: Server{ID: id, Provider: id}, Status: "done", Cached: &Stat{Med: c, N: 3}, Uncached: &Stat{Med: u, N: 3}, RU: &Stat{Med: ru, N: 3}, Loss: loss}
	}
	rs := finalize([]Result{mkr("slow", 50, 100, 90, 0), {Server: Server{ID: "pend"}, Status: "pending"}, mkr("fast", 10, 30, 40, 0), mkr("lossy", 5, 20, 20, 50)})
	if rs[0].ID != "fast" || rs[0].Rank != 1 || rs[len(rs)-1].ID != "pend" {
		t.Fatalf("порядок: %v %v %v", rs[0].ID, rs[1].ID, rs[2].ID)
	}
	if rec := recommend(rs, nil); len(rec) == 0 || rec[0].ID != "fast" {
		t.Fatalf("reco %+v", rec)
	}
}

func TestBuildListCustom(t *testing.T) {
	l := buildList([]string{"1.2.3.4", "5.6.7.8:5353", "bad", "1.1.1.1"})
	var c int
	for _, s := range l {
		if s.Custom {
			c++
		}
	}
	if c != 2 {
		t.Fatalf("custom=%d", c)
	}
}

func TestBenchIPv6(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("нет IPv6 loopback")
	}
	pc.Close()
	// поднимаем mock на ::1 тем же обработчиком, что и для IPv4
	ip, port := startMockDNS6(t)
	o := Options{Queries: 3, TimeoutMs: 500, IPv6: true}
	o.norm()
	r := benchServer(context.Background(), Server{ID: "127.0.0.1", IPs: []string{"127.0.0.1"}, IPv6: []string{ip}, Port: port}, o)
	// IPv4-адрес в тесте недоступен (порт чужой) — важно, что IPv6-замер выполнился независимо
	if r.V6 == nil || r.V6.N != 3 {
		t.Fatalf("v6: %+v status=%s", r.V6, r.Status)
	}
}

// Логика замера IPv6 не зависит от семейства адреса, поэтому проверяем её на IPv4-mock.
func TestBenchV6Path(t *testing.T) {
	ip, port := startMockDNS(t, false)
	o := Options{Queries: 3, TimeoutMs: 500, IPv6: true}
	o.norm()
	srv := Server{ID: ip, Name: "mock", IPs: []string{ip}, IPv6: []string{ip}, Port: port}
	r := benchServer(context.Background(), srv, o)
	if r.V6 == nil || r.V6.N != 3 || r.Status != "done" {
		t.Fatalf("v6=%+v status=%s", r.V6, r.Status)
	}
	o.IPv6 = false
	if r := benchServer(context.Background(), srv, o); r.V6 != nil {
		t.Fatal("IPv6 выключен — замера быть не должно")
	}
	// свои адреса IPv6 не проверяют
	srv.Custom = true
	o.IPv6 = true
	if r := benchServer(context.Background(), srv, o); r.V6 != nil {
		t.Fatal("для своих адресов IPv6 не проверяется")
	}
}

// mockReply строит ответ тестового DNS на запрос q (общий для UDP и TLS).
func mockReply(q []byte, hijack bool) []byte { return mockReplyOpts(q, hijack, true) }

func mockReplyOpts(q []byte, hijack, spoof bool) []byte {
	name, _, end := parseQuestion(q)
	if name == "" {
		return nil
	}
	sum := 0
	for _, c := range name {
		sum += int(c)
	}
	ip := net.IPv4(93, 184, byte(len(name)), byte(sum%250))
	rcode := 0
	switch {
	case spoof && (name == "rutracker.org" || name == "linkedin.com"):
		ip = net.IPv4(10, 10, 10, 10)
	case strings.HasSuffix(name, ".invalid") || strings.HasPrefix(name, "pd"):
		if !hijack {
			rcode = 3
		}
	}
	flags := uint16(0x8180) | uint16(rcode)
	if name == "cloudflare.com" {
		flags |= 0x0020
	}
	an := uint16(1)
	if rcode == 3 {
		an = 0
	}
	resp := make([]byte, 12, 64)
	copy(resp, q[:2])
	binary.BigEndian.PutUint16(resp[2:], flags)
	binary.BigEndian.PutUint16(resp[4:], 1)
	binary.BigEndian.PutUint16(resp[6:], an)
	resp = append(resp, q[12:end]...)
	if an == 1 {
		resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		resp = append(resp, ip.To4()...)
	}
	return resp
}

// selfSigned выпускает самоподписанный сертификат для dns.test и возвращает его и пул доверия.
func selfSigned(t *testing.T) (tls.Certificate, *x509.Certificate, *x509.CertPool) {
	return selfSignedFor(t, "dns.test")
}

// selfSignedFor — то же для произвольных имён.
func selfSignedFor(t *testing.T, names ...string) (tls.Certificate, *x509.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert, pool
}

// startDoT поднимает тестовый DNS-over-TLS (порт случайный).
func startDoT(t *testing.T, c tls.Certificate) int {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{c}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					var l [2]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					r := mockReplyOpts(q, false, false)
					conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestDoTSPKIAndProbe(t *testing.T) {
	c, cert, pool := selfSigned(t)
	tlsRoots = pool
	t.Cleanup(func() { tlsRoots = nil })
	port := startDoT(t, c)
	e := testDoT(context.Background(), "127.0.0.1", "dns.test", port, 2*time.Second)
	if !e.OK {
		t.Fatalf("DoT не прошёл: %s", e.Err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if want := base64.StdEncoding.EncodeToString(sum[:]); e.SPKI != want || len(e.SPKI) != 44 {
		t.Fatalf("SPKI %q, ожидали %q", e.SPKI, want)
	}
	if len(e.Dom) != len(blockProbe) {
		t.Fatalf("ответов по проверочным сайтам: %d", len(e.Dom))
	}
	for d, a := range e.Dom {
		if len(a.IPs) == 0 || anyBogon(a.IPs) {
			t.Fatalf("%s: %+v", d, a)
		}
	}
	// неверное имя в сертификате — соединение должно отклоняться
	if bad := testDoT(context.Background(), "127.0.0.1", "other.test", port, time.Second); bad.OK {
		t.Fatal("имя TLS не проверяется")
	}
}

// Формат SPKI совпадает с командой из справки роутеров: openssl ... | sha256 | base64.
// Без оболочки (sh): пути и конвейер не зависят от ОС. На Windows тест пропускаем — там нет единого openssl.
func TestSPKIMatchesOpenSSL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("сверка с openssl — только на Linux/macOS")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("нет openssl")
	}
	_, cert, _ := selfSigned(t)
	f := filepath.Join(t.TempDir(), "c.pem")
	os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600)
	pub, err := exec.Command("openssl", "x509", "-in", f, "-pubkey", "-noout").Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("openssl", "pkey", "-pubin", "-outform", "der")
	cmd.Stdin = bytes.NewReader(pub)
	der, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	if want := base64.StdEncoding.EncodeToString(sum[:]); want != spkiPin(cert) {
		t.Fatalf("openssl %q, у нас %q", want, spkiPin(cert))
	}
}

func TestDpiVerdict(t *testing.T) {
	ok, bad := &Enc{OK: true}, &Enc{OK: false}
	cases := []struct {
		name string
		r    Result
		want string
	}{
		{"нет шифрования", Result{Status: "done"}, "none"},
		{"не проверяли", Result{Status: "done", Server: Server{DoH: "https://x/dns-query"}}, ""},
		{"канал режется", Result{Status: "done", Server: Server{DoH: "u"}, DoHRes: bad}, "blocked"},
		{"обходит: UDP подменён", Result{Status: "done", Hijack: true, Server: Server{DoH: "u"}, DoHRes: ok}, "bypass"},
		{"обходит: UDP заблокирован", Result{Status: "down", Server: Server{DoT: "h"}, DoTRes: ok}, "bypass"},
		{"обходит: заглушки по UDP", Result{Status: "done", Blocked: []string{"a"}, Server: Server{DoH: "u"}, DoHRes: ok}, "bypass"},
		{"защищён", Result{Status: "done", Server: Server{DoH: "u"}, DoHRes: ok}, "safe"},
		{"фильтрует сам", Result{Status: "done", EncBlocked: []string{"a"}, Server: Server{DoH: "u"}, DoHRes: ok}, "filtered"},
		{"ещё не проверен", Result{Status: "pending", Server: Server{DoH: "u"}, DoHRes: ok}, ""},
	}
	for _, c := range cases {
		if got, why := dpiVerdict(&c.r); got != c.want || (got != "" && why == "") {
			t.Errorf("%s: %q (%q), ожидали %q", c.name, got, why, c.want)
		}
	}
}

// В сети, где DPI подменяет весь UDP, рекомендации не должны пропадать: честный шифрованный канал — тоже «честно».
func TestSpoofedNetworkStillRecommends(t *testing.T) {
	var rs []Result
	for i := 0; i < 5; i++ {
		r := Result{Server: Server{ID: fmt.Sprint("9.9.9.", i), Provider: fmt.Sprint("p", i), DoH: "https://x/dns-query"}, Status: "done",
			Cached: &Stat{Med: float64(10 + i), N: 3}, Uncached: &Stat{Med: 30, N: 3}, RU: &Stat{Med: 40, N: 3},
			DoHRes: &Enc{OK: true, WarmMs: 20}, Dom: map[string]DomAns{}, EncDom: map[string]DomAns{}}
		for j, d := range blockProbe {
			r.Dom[d] = DomAns{Got: true, IPs: []string{"195.208.4.1"}}                           // одна «заглушка» на все сайты
			r.EncDom[d] = DomAns{Got: true, IPs: []string{fmt.Sprintf("151.101.%d.%d", j, i+1)}} // настоящие адреса
		}
		rs = append(rs, r)
	}
	rs = finalize(rs)
	for _, r := range rs {
		if len(r.Blocked) != len(blockProbe) || len(r.EncBlocked) != 0 {
			t.Fatalf("%s: UDP-подмен %d, по DoH %d", r.ID, len(r.Blocked), len(r.EncBlocked))
		}
		if r.Dpi != "bypass" || !r.Clean {
			t.Fatalf("%s: dpi=%q clean=%v", r.ID, r.Dpi, r.Clean)
		}
	}
	rec := recommend(rs, nil)
	if len(rec) != 3 || rec[0].ID != "9.9.9.0" {
		t.Fatalf("рекомендации: %+v", rec)
	}
}
