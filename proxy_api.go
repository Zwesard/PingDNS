package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

const proxyListen = "127.0.0.1:53"

var proxyCfgPath = func() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "PingDNS", "proxy.json")
}

func loadProxyConfig() ProxyConfig {
	var c ProxyConfig
	if b, err := os.ReadFile(proxyCfgPath()); err == nil {
		if json.Unmarshal(b, &c) != nil || c.normalize() != nil {
			c = ProxyConfig{}
		}
	}
	return c
}

func saveProxyConfig(c ProxyConfig) {
	p := proxyCfgPath()
	os.MkdirAll(filepath.Dir(p), 0o755)
	b, _ := json.MarshalIndent(c, "", "  ")
	os.WriteFile(p, b, 0o644)
}

// lookupServer отдаёт Proxy сведения о сервере и результаты его проверки (какие DoH/DoT у вас проходят).
func (a *App) lookupServer(id string) (Server, *Result, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.results {
		if a.results[i].ID == id {
			r := a.results[i]
			return r.Server, &r, true
		}
	}
	return Server{}, nil, false
}

func (a *App) validateProxyConfig(c *ProxyConfig) error {
	if err := c.normalize(); err != nil {
		return err
	}
	check := func(eps []Endpoint) error {
		for _, e := range eps {
			if _, _, ok := a.lookupServer(e.ID); !ok {
				return fmt.Errorf("сервер «%s» не найден в списке", e.ID)
			}
		}
		return nil
	}
	if err := check(c.Default); err != nil {
		return err
	}
	for _, r := range c.Rules {
		if err := check(r.Upstream); err != nil {
			return err
		}
	}
	for _, l := range c.Lists {
		if err := check(l.Upstream); err != nil {
			return err
		}
	}
	return nil
}

// proxyFallback — запасной DNS для системы: если прокси остановится, Windows перейдёт на него и интернет не пропадёт.
func (a *App) proxyFallback() (string, error) {
	for _, e := range a.proxy.Config().Default {
		if s, _, ok := a.lookupServer(e.ID); ok && len(s.IPs) > 0 {
			if v, err := validIPv4s(s.IPs[:1]); err == nil && v[0] != "127.0.0.1" {
				return v[0], nil
			}
		}
	}
	return "", errors.New("нужен основной сервер с обычным (не локальным) адресом: он станет запасным DNS, если прокси остановится")
}

type proxyView struct {
	ProxyState
	System   bool   `json:"system"`   // системный DNS сейчас указывает на наш прокси
	Fallback string `json:"fallback"` // запасной DNS, который будет прописан вместе с прокси
}

func (a *App) proxyView() proxyView {
	v := proxyView{ProxyState: a.proxy.State()}
	a.mu.Lock()
	v.System = a.applied != nil && a.applied.ServerID == "proxy"
	a.mu.Unlock()
	v.Fallback, _ = a.proxyFallback()
	return v
}

func (a *App) startProxy() error {
	if err := a.proxy.Start(proxyListen); err != nil {
		a.logf("warn", "DNS-прокси: %v", err)
		return err
	}
	a.logf("info", "DNS-прокси запущен на %s", proxyListen)
	return nil
}

func (a *App) proxyRoutes(api func(string, http.HandlerFunc)) {
	post := func(path string, h func(w http.ResponseWriter, r *http.Request) error) {
		api(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				http.Error(w, "POST", 405)
				return
			}
			if err := h(w, r); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(a.proxyView())
		})
	}
	api("/api/proxy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(a.proxyView())
	})
	post("/api/proxy/config", func(w http.ResponseWriter, r *http.Request) error {
		var c ProxyConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&c); err != nil {
			return errors.New("не удалось прочитать настройки")
		}
		if err := a.validateProxyConfig(&c); err != nil {
			return err
		}
		a.proxy.SetConfig(c)
		saveProxyConfig(c)
		a.logf("info", "Правила DNS-прокси сохранены: основных серверов %d, правил %d", len(c.Default), len(c.Rules))
		return nil
	})
	api("/api/proxy/catalog", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(catalog)
	})
	post("/api/proxy/lists/update", func(w http.ResponseWriter, r *http.Request) error {
		var req struct {
			IDs []string `json:"ids"`
		}
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req)
		a.proxy.UpdateLists(req.IDs)
		a.logf("info", "Обновление списков блокировки запущено")
		return nil
	})
	post("/api/proxy/start", func(w http.ResponseWriter, r *http.Request) error {
		if c := a.proxy.Config(); len(c.Default) == 0 {
			return errors.New("сначала выберите основной сервер")
		}
		return a.startProxy()
	})
	post("/api/proxy/stop", func(w http.ResponseWriter, r *http.Request) error {
		a.proxy.Stop()
		a.logf("info", "DNS-прокси остановлен")
		return nil
	})
	post("/api/proxy/system", func(w http.ResponseWriter, r *http.Request) error {
		var req struct {
			Enable bool `json:"enable"`
		}
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req)
		a.mu.Lock()
		busy := a.busy
		if !busy {
			a.busy = true
		}
		a.mu.Unlock()
		if busy {
			return errors.New("операция уже выполняется")
		}
		defer func() { a.mu.Lock(); a.busy = false; a.mu.Unlock() }()
		if !req.Enable {
			return a.revertDNS()
		}
		run, listen := a.proxy.Running()
		if _, port, _ := net.SplitHostPort(listen); !run || port != "53" {
			return errors.New("сначала запустите прокси (он должен работать на порту 53)")
		}
		fb, err := a.proxyFallback()
		if err != nil {
			return err
		}
		_, err = a.applyDNS(Server{ID: "proxy", Name: "PingDNS (локальный DNS-прокси)", IPs: []string{"127.0.0.1", fb}, Port: 53}, false)
		if err == nil {
			a.logf("info", "Системный DNS: 127.0.0.1 (прокси) и запасной %s", fb)
		}
		return err
	})
}
