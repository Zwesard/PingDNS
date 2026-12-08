package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultUpdateURL = "https://api.github.com/repos/Zwesard/PingDNS/releases/latest"
	maxUpdateSize    = 100 << 20 // 100 МБ — защита от подмены гигантским файлом
	defaultPort      = 47931     // постоянный порт: у окна один и тот же адрес, поэтому настройки сохраняются
)

var updateURL = defaultUpdateURL // можно переопределить флагом -update-url (для проверки)

// UpdateInfo — состояние обновления для интерфейса.
type UpdateInfo struct {
	Current   string  `json:"current"`
	Latest    string  `json:"latest"`
	Available bool    `json:"available"`
	Supported bool    `json:"supported"` // можно ли поставить эту версию автоматически
	Notes     string  `json:"notes"`
	URL       string  `json:"url"`
	CheckedAt int64   `json:"checkedAt"`
	Status    string  `json:"status"` // "" | checking | downloading | verifying | installing | restarting | error
	Progress  float64 `json:"progress"`
	Error     string  `json:"error,omitempty"`
}

type ghAsset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

type ghRelease struct {
	Tag    string    `json:"tag_name"`
	Body   string    `json:"body"`
	HTML   string    `json:"html_url"`
	Assets []ghAsset `json:"assets"`
}

// parseVer разбирает «v2.2.4» / «2.2.4» в три числа.
func parseVer(s string) ([3]int, bool) {
	var v [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(s), "v"), ".")
	if len(parts) == 0 || len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// newerVer: a новее b? Версии, которые не удалось разобрать (например «dev»), новыми не считаются.
func newerVer(a, b string) bool {
	x, ok1 := parseVer(a)
	y, ok2 := parseVer(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// assetName — имя файла в релизе для этой сборки. Автоматически обновляется только Windows-версия.
func assetName() string {
	if runtime.GOOS == "windows" {
		return "PingDNS-Portable.exe"
	}
	return fmt.Sprintf("pingdns-%s-%s", runtime.GOOS, runtime.GOARCH)
}

// allowedDownload пускает только адреса GitHub (или тестовый сервер, указанный в -update-url).
func allowedDownload(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if updateURL != defaultUpdateURL {
		cu, err := url.Parse(updateURL)
		return err == nil && u.Host == cu.Host
	}
	h := u.Hostname()
	return u.Scheme == "https" && (h == "github.com" || strings.HasSuffix(h, ".githubusercontent.com"))
}

func httpClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || !allowedDownload(req.URL.String()) {
			return errors.New("перенаправление на недопустимый адрес")
		}
		return nil
	}}
}

func (a *App) setUpd(f func(u *UpdateInfo)) {
	a.mu.Lock()
	f(&a.upd)
	a.mu.Unlock()
}

const releasesBaseDefault = "https://github.com/Zwesard/PingDNS/releases"

// testReleasesBase — запасной адрес страниц релизов для тестов (для реального GitHub берётся releasesBaseDefault).
var testReleasesBase string

func fallbackBase() string {
	if updateURL == defaultUpdateURL {
		return releasesBaseDefault
	}
	return testReleasesBase
}

// fetchAPIRelease читает последний релиз через API GitHub.
func fetchAPIRelease(ctx context.Context) (*ghRelease, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", updateURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PingDNS/"+Version)
	resp, err := httpClient(15 * time.Second).Do(req)
	if err != nil {
		return nil, fmt.Errorf("нет связи с GitHub: %v", shortErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == 403 || resp.StatusCode == 429 {
		return nil, fmt.Errorf("GitHub ограничил число запросов с вашего адреса (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub ответил %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil || rel.Tag == "" {
		return nil, errors.New("не удалось прочитать данные релиза")
	}
	return &rel, nil
}

// fetchRedirectRelease — запасной путь без API (у API лимит 60 запросов в час на адрес, а за общим адресом провайдера
// он выбирается быстро): страница «releases/latest» перенаправляет на тег последнего релиза.
func fetchRedirectRelease(ctx context.Context) (*ghRelease, error) {
	base := fallbackBase()
	if base == "" {
		return nil, errors.New("запасной путь недоступен")
	}
	cl := httpClient(15 * time.Second)
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/latest", nil)
	req.Header.Set("User-Agent", "PingDNS/"+Version)
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/")
	if resp.StatusCode < 300 || resp.StatusCode > 399 || i < 0 {
		return nil, errors.New("не удалось определить последнюю версию")
	}
	tag := loc[i+len("/tag/"):]
	if _, ok := parseVer(tag); !ok {
		return nil, errors.New("непонятный номер версии")
	}
	rel := &ghRelease{Tag: tag, HTML: base + "/tag/" + tag}
	name := assetName()
	sumURL := base + "/download/" + tag + "/" + name + ".sha256"
	sreq, _ := http.NewRequestWithContext(ctx, "GET", sumURL, nil)
	if sresp, err := httpClient(15 * time.Second).Do(sreq); err == nil {
		sresp.Body.Close()
		if sresp.StatusCode == 200 { // файл и его контрольная сумма есть в релизе — обновляться можно
			rel.Assets = []ghAsset{{Name: name, URL: base + "/download/" + tag + "/" + name}, {Name: name + ".sha256", URL: sumURL}}
		}
	}
	return rel, nil
}

// checkUpdate спрашивает у GitHub последний релиз; если API недоступен или лимитирован — идёт запасным путём.
func (a *App) checkUpdate(ctx context.Context) error {
	a.setUpd(func(u *UpdateInfo) { u.Current = Version; u.Status = "checking"; u.Error = "" })
	rel, err := fetchAPIRelease(ctx)
	if err != nil {
		if r2, err2 := fetchRedirectRelease(ctx); err2 == nil {
			rel, err = r2, nil
		}
	}
	if err != nil {
		a.setUpd(func(u *UpdateInfo) { u.Status, u.Error = "error", err.Error() })
		return err
	}
	latest := strings.TrimPrefix(rel.Tag, "v")
	hasAsset := false
	for _, as := range rel.Assets {
		if as.Name == assetName() {
			hasAsset = true
		}
	}
	notes := strings.TrimSpace(rel.Body)
	if r := []rune(notes); len(r) > 1500 {
		notes = string(r[:1500]) + "…"
	}
	a.mu.Lock()
	a.rel = rel
	a.upd = UpdateInfo{Current: Version, Latest: latest, Available: newerVer(latest, Version), Supported: hasAsset,
		Notes: notes, URL: rel.HTML, CheckedAt: time.Now().Unix()}
	a.mu.Unlock()
	return nil
}

// expectedHash берёт контрольную сумму из файла «<имя>.sha256» в релизе, а если его нет — из поля digest.
func expectedHash(ctx context.Context, cl *http.Client, rel *ghRelease, name string) (string, error) {
	for _, as := range rel.Assets {
		if as.Name == name+".sha256" && allowedDownload(as.URL) {
			req, _ := http.NewRequestWithContext(ctx, "GET", as.URL, nil)
			resp, err := cl.Do(req)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if f := strings.Fields(string(b)); resp.StatusCode == 200 && len(f) > 0 && len(f[0]) == 64 {
				return strings.ToLower(f[0]), nil
			}
		}
	}
	for _, as := range rel.Assets {
		if as.Name == name && strings.HasPrefix(as.Digest, "sha256:") && len(as.Digest) == 71 {
			return strings.ToLower(strings.TrimPrefix(as.Digest, "sha256:")), nil
		}
	}
	return "", errors.New("в релизе нет контрольной суммы — обновление отменено ради безопасности")
}

// downloadVerified скачивает файл релиза в dest и сверяет SHA-256. При любой ошибке dest удаляется.
func downloadVerified(ctx context.Context, cl *http.Client, rel *ghRelease, name, dest string, progress func(float64)) (err error) {
	var as *ghAsset
	for i := range rel.Assets {
		if rel.Assets[i].Name == name {
			as = &rel.Assets[i]
		}
	}
	if as == nil {
		return fmt.Errorf("в релизе нет файла %s", name)
	}
	if !allowedDownload(as.URL) {
		return errors.New("адрес загрузки не из GitHub")
	}
	if as.Size > maxUpdateSize {
		return errors.New("файл обновления слишком большой")
	}
	want, err := expectedHash(ctx, cl, rel, name)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", as.URL, nil)
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("скачивание не удалось: %v", shortErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("сервер ответил %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("нет прав на запись в папку программы (%s): переместите программу в другую папку или скачайте обновление вручную", filepath.Dir(dest))
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(dest)
		}
	}()
	h := sha256.New()
	total := resp.ContentLength
	if total <= 0 {
		total = as.Size
	}
	var got int64
	buf := make([]byte, 64<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			got += int64(n)
			if got > maxUpdateSize {
				return errors.New("файл обновления слишком большой")
			}
			h.Write(buf[:n])
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			if total > 0 && progress != nil {
				progress(float64(got) * 100 / float64(total))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("обрыв загрузки: %v", shortErr(rerr))
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("контрольная сумма не совпала — файл повреждён или подменён, обновление отменено")
	}
	return nil
}

// sidePaths — временные файлы рядом с программой. На Windows они тоже оканчиваются на .exe.
func sidePaths(exe string) (newP, oldP string) {
	if runtime.GOOS == "windows" {
		b := strings.TrimSuffix(exe, filepath.Ext(exe))
		return b + ".new.exe", b + ".old.exe"
	}
	return exe + ".new", exe + ".old"
}

// sanityCheck: файл похож на программу для этой системы и сообщает ожидаемую версию.
func sanityCheck(path, wantVersion string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	var magic [4]byte
	io.ReadFull(f, magic[:])
	f.Close()
	switch runtime.GOOS {
	case "windows":
		if magic[0] != 'M' || magic[1] != 'Z' {
			return errors.New("это не исполняемый файл Windows")
		}
	case "linux":
		if string(magic[:]) != "\x7fELF" {
			return errors.New("это не исполняемый файл Linux")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-version").Output()
	if err != nil {
		return fmt.Errorf("новая версия не запускается: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != wantVersion {
		return fmt.Errorf("новая версия сообщает «%s», ожидали «%s»", got, wantVersion)
	}
	return nil
}

// swapExe подменяет работающий файл: старый уходит в oldP, новый занимает его место.
// Windows разрешает переименовать запущенный exe, поэтому перезаписывать его не нужно.
func swapExe(exe, newP, oldP string) error {
	os.Remove(oldP)
	if err := os.Rename(exe, oldP); err != nil {
		return fmt.Errorf("не удалось отодвинуть старый файл: %v", err)
	}
	if err := os.Rename(newP, exe); err != nil {
		os.Rename(oldP, exe)
		return fmt.Errorf("не удалось поставить новый файл: %v", err)
	}
	return nil
}

func (a *App) startChild(exe string) (*exec.Cmd, error) {
	cmd := exec.Command(exe, "-port", strconv.Itoa(a.port), "-no-browser", "-handoff")
	cmd.Env = append(os.Environ(), "PINGDNS_TOKEN="+a.token)
	detach(cmd)
	return cmd, cmd.Start()
}

func waitHealthy(port int, want string, d time.Duration, dead <-chan struct{}) bool {
	end := time.Now().Add(d)
	cl := &http.Client{Timeout: time.Second}
	for time.Now().Before(end) {
		select {
		case <-dead: // новая версия уже завершилась — ждать нечего
			return false
		default:
		}
		if resp, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port)); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 100))
			resp.Body.Close()
			if strings.TrimSpace(string(b)) == "pingdns "+want {
				return true
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

// runUpdate: скачать → проверить → заменить файл → перезапуститься на том же порту. Запускается в горутине.
func (a *App) runUpdate() {
	a.mu.Lock()
	rel, latest := a.rel, a.upd.Latest
	a.mu.Unlock()
	fail := func(err error) {
		a.logf("warn", "Обновление: %v", err)
		a.setUpd(func(u *UpdateInfo) { u.Status, u.Error = "error", err.Error() })
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		fail(err)
		return
	}
	newP, oldP := sidePaths(exe)
	a.setUpd(func(u *UpdateInfo) { u.Status, u.Progress, u.Error = "downloading", 0, "" })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := downloadVerified(ctx, httpClient(10*time.Minute), rel, assetName(), newP, func(p float64) {
		a.setUpd(func(u *UpdateInfo) { u.Progress = p })
	}); err != nil {
		fail(err)
		return
	}
	a.setUpd(func(u *UpdateInfo) { u.Status, u.Progress = "verifying", 100 })
	if err := sanityCheck(newP, latest); err != nil {
		os.Remove(newP)
		fail(err)
		return
	}
	a.setUpd(func(u *UpdateInfo) { u.Status = "installing" })
	if err := swapExe(exe, newP, oldP); err != nil {
		os.Remove(newP)
		fail(err)
		return
	}
	a.setUpd(func(u *UpdateInfo) { u.Status = "restarting" })
	a.logf("info", "Обновление до %s: перезапуск", latest)
	a.restarting.Store(true)
	a.ln.Close() // освобождаем порт для новой версии
	child, err := a.startChild(exe)
	if err == nil {
		dead := make(chan struct{})
		go func() { child.Wait(); close(dead) }()
		if waitHealthy(a.port, latest, 20*time.Second, dead) {
			os.Exit(0)
		}
		child.Process.Kill() // новая версия не поднялась — возвращаем прежнюю
		select {
		case <-dead:
		case <-time.After(5 * time.Second):
		}
	}
	for i := 0; i < 20; i++ { // на Windows файл освобождается не сразу
		if os.Remove(exe) == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if rerr := os.Rename(oldP, exe); rerr == nil {
		if _, serr := a.startChild(exe); serr == nil {
			os.Exit(0)
		}
	}
	a.logf("warn", "Обновление не удалось, прежняя версия лежит рядом: %s", oldP)
	os.Exit(1)
}

// cleanupOld удаляет файлы прошлого обновления (старый процесс может освободить их не сразу).
func cleanupOld() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return
	}
	newP, oldP := sidePaths(exe)
	for i := 0; i < 20; i++ {
		os.Remove(newP)
		if _, err := os.Stat(oldP); os.IsNotExist(err) {
			return
		}
		if os.Remove(oldP) == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func listenWithRetry(addr string, d time.Duration) (net.Listener, error) {
	end := time.Now().Add(d)
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil || time.Now().After(end) {
			return ln, err
		}
		time.Sleep(250 * time.Millisecond)
	}
}
