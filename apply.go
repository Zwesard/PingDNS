package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Adapter — сетевой адаптер и его DNS до изменения (для отката).
type Adapter struct {
	Alias   string   `json:"alias"`
	Index   int      `json:"index"`
	Static  bool     `json:"static"` // DNS был задан вручную (иначе — автоматически от DHCP)
	Servers []string `json:"servers"`
}

// Applied — что мы изменили; хранится на диске, чтобы откат работал и после перезапуска.
type Applied struct {
	ServerID string    `json:"serverId"`
	Name     string    `json:"name"`
	IPs      []string  `json:"ips"`
	DoH      bool      `json:"doh"`
	Time     int64     `json:"time"`
	Adapters []Adapter `json:"adapters"`
}

// runPS выполняет PowerShell-скрипт; elevated=true — с запросом прав администратора (UAC).
// Переменная, чтобы в тестах подменять.
var runPS = realRunPS

var appliedPath = func() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "PingDNS", "applied.json")
}

func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// validIPv4s пропускает только настоящие IPv4 — в скрипт попадают лишь они.
func validIPv4s(ips []string) ([]string, error) {
	var out []string
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
			return nil, fmt.Errorf("недопустимый адрес %q", s)
		}
		out = append(out, ip.To4().String())
	}
	if len(out) == 0 {
		return nil, errors.New("нет адресов")
	}
	return out, nil
}

func psList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = "'" + strings.ReplaceAll(x, "'", "''") + "'"
	}
	return "@(" + strings.Join(q, ",") + ")"
}

func psInts(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = strconv.Itoa(x)
	}
	return "@(" + strings.Join(s, ",") + ")"
}

func scriptBackup() string {
	return `$ErrorActionPreference='Stop'
$o=@(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface } | ForEach-Object {
  $ns=(Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $_.InterfaceGuid) -ErrorAction SilentlyContinue).NameServer
  $cur=@((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses)
  [pscustomobject]@{alias=[string]$_.Name;index=[int]$_.ifIndex;static=[bool]$ns;servers=$cur}
})
ConvertTo-Json -InputObject $o -Compress -Depth 4`
}

func wrapResult(body, resultPath string) string {
	return "$r='" + strings.ReplaceAll(resultPath, "'", "''") + "'\ntry {\n" + body + "\n 'OK' | Out-File -Encoding ascii $r\n} catch { ('ERR ' + $_.Exception.Message) | Out-File -Encoding ascii $r }"
}

func scriptApply(indexes []int, ips []string, dohURL, resultPath string) string {
	body := "foreach($i in " + psInts(indexes) + ") { Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses " + psList(ips) + " -ErrorAction Stop }\n"
	if dohURL != "" {
		body += "foreach($ip in " + psList(ips) + ") { try { Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate '" + strings.ReplaceAll(dohURL, "'", "''") + "' -AutoUpgrade $true -AllowFallbackToUdp $true -ErrorAction Stop } catch {} }\n"
	}
	body += "Clear-DnsClientCache"
	return wrapResult(body, resultPath)
}

func scriptRevert(ad []Adapter, dohIPs []string, resultPath string) string {
	var b strings.Builder
	for _, a := range ad {
		if a.Static && len(a.Servers) > 0 {
			if s, err := validIPv4s(a.Servers); err == nil {
				fmt.Fprintf(&b, "Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s -ErrorAction Stop\n", a.Index, psList(s))
				continue
			}
		}
		fmt.Fprintf(&b, "Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses -ErrorAction Stop\n", a.Index)
	}
	if len(dohIPs) > 0 {
		b.WriteString("foreach($ip in " + psList(dohIPs) + ") { try { Remove-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction Stop } catch {} }\n")
	}
	b.WriteString("Clear-DnsClientCache")
	return wrapResult(b.String(), resultPath)
}

// scriptReset ставит автоматический DNS (от DHCP) на указанные адаптеры и убирает наши записи DoH.
// Адаптер, который не удалось сбросить, пропускается; ошибка — только если не сбросился ни один.
func scriptReset(indexes []int, dohIPs []string, resultPath string) string {
	var b strings.Builder
	b.WriteString("$ok=0; $err=''\nforeach($i in " + psInts(indexes) + ") { try { Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses -ErrorAction Stop; $ok++ } catch { $err=$_.Exception.Message } }\nif($ok -eq 0){ throw $err }\n")
	if len(dohIPs) > 0 {
		b.WriteString("foreach($ip in " + psList(dohIPs) + ") { try { Remove-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction Stop } catch {} }\n")
	}
	b.WriteString("Clear-DnsClientCache")
	return wrapResult(b.String(), resultPath)
}

func parseAdapters(out []byte) ([]Adapter, error) {
	s := strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff"))
	if s == "" || s == "null" {
		return nil, nil
	}
	var list []Adapter
	if strings.HasPrefix(s, "[") {
		if err := json.Unmarshal([]byte(s), &list); err != nil {
			return nil, err
		}
	} else {
		var one Adapter
		if err := json.Unmarshal([]byte(s), &one); err != nil {
			return nil, err
		}
		list = []Adapter{one}
	}
	return list, nil
}

// runElevated запускает скрипт с правами администратора и читает файл результата.
func runElevated(script, resultPath string) (string, error) {
	defer os.Remove(resultPath)
	if _, err := runPS(script, true); err != nil {
		return "", errors.New("запрос прав администратора отклонён или не удался")
	}
	b, err := os.ReadFile(resultPath)
	if err != nil {
		return "", errors.New("не удалось получить результат от процесса администратора")
	}
	res := strings.TrimSpace(string(b))
	if !strings.HasPrefix(res, "OK") {
		return "", errors.New(strings.TrimSpace(strings.TrimPrefix(res, "ERR")))
	}
	return res, nil
}

func newResultPath() string {
	return filepath.Join(os.TempDir(), "pingdns-apply-"+randHex(6)+".txt")
}

func loadApplied() *Applied {
	b, err := os.ReadFile(appliedPath())
	if err != nil {
		return nil
	}
	var a Applied
	if json.Unmarshal(b, &a) != nil || len(a.Adapters) == 0 {
		return nil
	}
	return &a
}

func saveApplied(a *Applied) {
	p := appliedPath()
	os.MkdirAll(filepath.Dir(p), 0o755)
	b, _ := json.MarshalIndent(a, "", "  ")
	os.WriteFile(p, b, 0o644)
}

// applyDNS применяет DNS сервера srv ко всем активным физическим адаптерам.
func (a *App) applyDNS(srv Server, withDoH bool) (*Applied, error) {
	ips, err := validIPv4s(srv.IPs)
	if err != nil {
		return nil, err
	}
	if srv.Port != 0 && srv.Port != 53 {
		return nil, errors.New("Windows не умеет DNS на нестандартном порту")
	}
	a.mu.Lock()
	prev := a.applied
	a.mu.Unlock()
	var adapters []Adapter
	if prev != nil {
		adapters = prev.Adapters // откат всегда к самым первым настройкам
	} else {
		out, err := runPS(scriptBackup(), false)
		if err != nil {
			return nil, fmt.Errorf("не удалось прочитать текущие настройки: %v", err)
		}
		if adapters, err = parseAdapters([]byte(out)); err != nil || len(adapters) == 0 {
			return nil, errors.New("не найдено активных сетевых адаптеров")
		}
	}
	idx := make([]int, len(adapters))
	for i, x := range adapters {
		idx[i] = x.Index
	}
	doh := ""
	if withDoH {
		doh = srv.DoH
	}
	res := newResultPath()
	if _, err := runElevated(scriptApply(idx, ips, doh, res), res); err != nil {
		return nil, err
	}
	ap := &Applied{ServerID: srv.ID, Name: srv.Name, IPs: ips, DoH: doh != "", Time: time.Now().Unix(), Adapters: adapters}
	saveApplied(ap)
	a.mu.Lock()
	a.applied = ap
	a.mu.Unlock()
	return ap, nil
}

func (a *App) revertDNS() error {
	a.mu.Lock()
	ap := a.applied
	a.mu.Unlock()
	if ap == nil {
		return errors.New("нечего откатывать")
	}
	var dohIPs []string
	if ap.DoH {
		dohIPs = ap.IPs
	}
	res := newResultPath()
	if _, err := runElevated(scriptRevert(ap.Adapters, dohIPs, res), res); err != nil {
		return err
	}
	os.Remove(appliedPath())
	a.mu.Lock()
	a.applied = nil
	a.mu.Unlock()
	return nil
}

// resetDNS принудительно возвращает автоматический DNS на всех активных физических адаптерах
// (в отличие от revertDNS, который восстанавливает именно прежние, возможно ручные, настройки).
func (a *App) resetDNS() error {
	a.mu.Lock()
	ap := a.applied
	a.mu.Unlock()
	seen := map[int]bool{}
	var idx []int
	add := func(i int) {
		if !seen[i] {
			seen[i] = true
			idx = append(idx, i)
		}
	}
	if out, err := runPS(scriptBackup(), false); err == nil {
		if ad, err := parseAdapters([]byte(out)); err == nil {
			for _, x := range ad {
				add(x.Index)
			}
		}
	}
	var dohIPs []string
	if ap != nil {
		for _, x := range ap.Adapters {
			add(x.Index)
		}
		if ap.DoH {
			dohIPs = ap.IPs
		}
	}
	if len(idx) == 0 {
		return errors.New("не найдено активных сетевых адаптеров")
	}
	res := newResultPath()
	if _, err := runElevated(scriptReset(idx, dohIPs, res), res); err != nil {
		return err
	}
	os.Remove(appliedPath())
	a.mu.Lock()
	a.applied = nil
	a.mu.Unlock()
	return nil
}
