package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"2.2.4", "2.2.3", true}, {"v2.3.0", "2.2.9", true}, {"3.0.0", "2.9.9", true},
		{"2.2.3", "2.2.3", false}, {"2.2.2", "2.2.3", false}, {"2.10.0", "2.9.0", true},
		{"dev", "2.2.3", false}, {"2.2.4", "dev", false}, {"", "2.2.3", false}, {"2.x.1", "2.2.3", false},
	}
	for _, c := range cases {
		if got := newerVer(c.a, c.b); got != c.want {
			t.Errorf("newerVer(%q,%q)=%v, ожидали %v", c.a, c.b, got, c.want)
		}
	}
}

// fakeGitHub — сервер, который отдаёт «релиз» и файлы. payload — содержимое файла обновления.
func fakeGitHub(t *testing.T, tag string, payload []byte, hashMode string) *httptest.Server {
	sum := sha256.Sum256(payload)
	good := hex.EncodeToString(sum[:])
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		name := assetName()
		rel := ghRelease{Tag: tag, Body: "Что нового", HTML: srv.URL + "/rel", Assets: []ghAsset{{Name: name, Size: int64(len(payload)), URL: srv.URL + "/dl/" + name}}}
		switch hashMode {
		case "file", "badfile":
			rel.Assets = append(rel.Assets, ghAsset{Name: name + ".sha256", URL: srv.URL + "/dl/" + name + ".sha256"})
		case "digest":
			rel.Assets[0].Digest = "sha256:" + good
		}
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sha256"):
			h := good
			if hashMode == "badfile" {
				h = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  %s\n", h, assetName())
		default:
			w.Write(payload)
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	old := updateURL
	updateURL = srv.URL + "/latest"
	t.Cleanup(func() { updateURL = old })
	return srv
}

func TestCheckUpdate(t *testing.T) {
	fakeGitHub(t, "v99.0.0", []byte("x"), "file")
	a := &App{}
	if err := a.checkUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	u := a.upd
	if !u.Available || !u.Supported || u.Latest != "99.0.0" || u.Notes != "Что нового" || u.CheckedAt == 0 {
		t.Fatalf("%+v", u)
	}
	// та же версия — обновления нет
	fakeGitHub(t, "v"+Version, []byte("x"), "file")
	a.checkUpdate(context.Background())
	if a.upd.Available {
		t.Fatal("версия та же, а обновление предлагается")
	}
	// сервер недоступен — понятная ошибка, а не паника
	updateURL = "http://127.0.0.1:1/latest"
	if err := a.checkUpdate(context.Background()); err == nil || a.upd.Status != "error" {
		t.Fatalf("ожидали ошибку, получили %v / %+v", err, a.upd)
	}
}

func relFromServer(t *testing.T, srv *httptest.Server) *ghRelease {
	resp, err := http.Get(srv.URL + "/latest")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rel ghRelease
	json.NewDecoder(resp.Body).Decode(&rel)
	return &rel
}

func TestDownloadVerified(t *testing.T) {
	payload := []byte(strings.Repeat("PingDNS-binary-", 5000))
	for _, mode := range []string{"file", "digest"} {
		srv := fakeGitHub(t, "v99.0.0", payload, mode)
		dest := filepath.Join(t.TempDir(), "new")
		var last float64
		if err := downloadVerified(context.Background(), httpClient(10*time.Second), relFromServer(t, srv), assetName(), dest, func(p float64) { last = p }); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if b, _ := os.ReadFile(dest); string(b) != string(payload) || last < 99 {
			t.Fatalf("%s: файл не совпал или прогресс %v", mode, last)
		}
	}
	// подменённая контрольная сумма — файл удаляется и обновление отклоняется
	srv := fakeGitHub(t, "v99.0.0", payload, "badfile")
	dest := filepath.Join(t.TempDir(), "new")
	err := downloadVerified(context.Background(), httpClient(10*time.Second), relFromServer(t, srv), assetName(), dest, nil)
	if err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("ожидали отказ по сумме: %v", err)
	}
	if _, e := os.Stat(dest); !os.IsNotExist(e) {
		t.Fatal("повреждённый файл остался на диске")
	}
	// суммы нет совсем — отказ
	srv = fakeGitHub(t, "v99.0.0", payload, "none")
	if err := downloadVerified(context.Background(), httpClient(10*time.Second), relFromServer(t, srv), assetName(), dest, nil); err == nil || !strings.Contains(err.Error(), "контрольной суммы") {
		t.Fatalf("без суммы обновляться нельзя: %v", err)
	}
	// ссылка не на разрешённый хост — отказ
	rel := relFromServer(t, srv)
	rel.Assets[0].URL = "https://evil.example.com/x.exe"
	if err := downloadVerified(context.Background(), httpClient(10*time.Second), rel, assetName(), dest, nil); err == nil {
		t.Fatal("чужой адрес должен отклоняться")
	}
}

func TestAllowedDownloadDefault(t *testing.T) {
	old := updateURL
	updateURL = defaultUpdateURL
	t.Cleanup(func() { updateURL = old })
	ok := []string{"https://github.com/Zwesard/PingDNS/releases/download/v1/x.exe", "https://objects.githubusercontent.com/a", "https://release-assets.githubusercontent.com/b"}
	bad := []string{"http://github.com/x", "https://evilgithub.com/x", "https://github.com.evil.com/x", "https://example.com/x", "ftp://github.com/x", "https://notgithubusercontent.com/x"}
	for _, u := range ok {
		if !allowedDownload(u) {
			t.Errorf("должен быть разрешён: %s", u)
		}
	}
	for _, u := range bad {
		if allowedDownload(u) {
			t.Errorf("должен быть запрещён: %s", u)
		}
	}
}

func TestSwapExe(t *testing.T) {
	dir := t.TempDir()
	exe, newP, oldP := filepath.Join(dir, "app"), filepath.Join(dir, "app.new"), filepath.Join(dir, "app.old")
	os.WriteFile(exe, []byte("OLD"), 0o755)
	os.WriteFile(newP, []byte("NEW"), 0o755)
	os.WriteFile(oldP, []byte("STALE"), 0o755) // остаток прошлого обновления не мешает
	if err := swapExe(exe, newP, oldP); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "NEW" {
		t.Fatal("новая версия не встала на место")
	}
	if b, _ := os.ReadFile(oldP); string(b) != "OLD" {
		t.Fatal("старая версия не сохранена для отката")
	}
	// нового файла нет — старый обязан вернуться на место
	os.WriteFile(exe, []byte("KEEP"), 0o755)
	if err := swapExe(exe, filepath.Join(dir, "missing"), oldP); err == nil {
		t.Fatal("ожидали ошибку")
	}
	if b, _ := os.ReadFile(exe); string(b) != "KEEP" {
		t.Fatal("после неудачной замены программа потеряна")
	}
}

func TestSidePaths(t *testing.T) {
	n, o := sidePaths(filepath.Join("d", "PingDNS-Portable"))
	if !strings.HasPrefix(n, filepath.Join("d", "PingDNS-Portable")) || n == o {
		t.Fatal(n, o)
	}
}

// Когда API ограничил запросы (HTTP 403), обновление находится через редирект страницы релизов.
func TestCheckUpdateFallbackWhenAPILimited(t *testing.T) {
	payload := []byte(strings.Repeat("bin", 2000))
	sum := sha256.Sum256(payload)
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/api/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"API rate limit exceeded"}`, 403)
	})
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/releases/tag/v99.1.0", http.StatusFound)
	})
	mux.HandleFunc("/releases/download/v99.1.0/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), assetName())
			return
		}
		w.Write(payload)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	oldURL, oldBase := updateURL, testReleasesBase
	updateURL, testReleasesBase = srv.URL+"/api/latest", srv.URL+"/releases"
	defer func() { updateURL, testReleasesBase = oldURL, oldBase }()

	a := &App{}
	if err := a.checkUpdate(context.Background()); err != nil {
		t.Fatalf("запасной путь не сработал: %v", err)
	}
	if u := a.upd; !u.Available || !u.Supported || u.Latest != "99.1.0" || u.Status == "error" {
		t.Fatalf("%+v", u)
	}
	// и скачивание с проверкой суммы идёт по тем же адресам
	dest := filepath.Join(t.TempDir(), "new")
	if err := downloadVerified(context.Background(), httpClient(10*time.Second), a.rel, assetName(), dest, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != string(payload) {
		t.Fatal("файл не совпал")
	}
	// запасной путь тоже недоступен — вернуть исходную понятную ошибку
	testReleasesBase = ""
	if err := a.checkUpdate(context.Background()); err == nil || !strings.Contains(err.Error(), "ограничил") {
		t.Fatalf("ожидали сообщение об ограничении: %v", err)
	}
}

func TestFallbackNeedsChecksumFile(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/api/latest", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 403) })
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/releases/tag/v99.1.0", http.StatusFound)
	})
	srv = httptest.NewServer(mux) // файлов в релизе нет вообще
	defer srv.Close()
	oldURL, oldBase := updateURL, testReleasesBase
	updateURL, testReleasesBase = srv.URL+"/api/latest", srv.URL+"/releases"
	defer func() { updateURL, testReleasesBase = oldURL, oldBase }()
	a := &App{}
	a.checkUpdate(context.Background())
	if !a.upd.Available || a.upd.Supported {
		t.Fatalf("без файла и суммы автообновление предлагать нельзя: %+v", a.upd)
	}
}
