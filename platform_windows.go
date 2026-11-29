//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

// openWindow открывает интерфейс в «app»-окне Edge/Chrome (без адресной строки), иначе в браузере по умолчанию.
func openWindow(url string) {
	pf := []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LocalAppData")}
	rel := []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`}
	profile := filepath.Join(os.TempDir(), "PingDNS-ui")
	for _, r := range rel {
		for _, base := range pf {
			if base == "" {
				continue
			}
			p := filepath.Join(base, r)
			if _, err := os.Stat(p); err == nil {
				c := exec.Command(p, "--app="+url, "--window-size=1360,900", "--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check")
				if c.Start() == nil {
					return
				}
			}
		}
	}
	c := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	hide(c)
	c.Start()
}

// systemDNS возвращает DNS-серверы IPv4, которые сейчас использует Windows.
func systemDNS() []string {
	c := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses")
	hide(c)
	out, err := c.Output()
	if err != nil {
		return nil
	}
	return strings.Fields(string(out))
}

func realRunPS(script string, elevated bool) (string, error) {
	enc := encodePS(script)
	var c *exec.Cmd
	if elevated {
		w := "Start-Process -FilePath powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','" + enc + "'"
		c = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", w)
	} else {
		c = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
	}
	hide(c)
	out, err := c.Output()
	return string(out), err
}
