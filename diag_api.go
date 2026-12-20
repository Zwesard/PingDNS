package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Точки подмены для тестов.
var (
	diagFactory     = realDiag
	routerListFn    = privateSystemDNS
	routerRefsFn    = publicRefs
	routerCheckWait = 12 * time.Second
)

// privateSystemDNS — адреса DNS системы, которые выглядят как роутер (частная сеть, не сам компьютер).
func privateSystemDNS() []namedServer {
	out := []namedServer{}
	for _, s := range systemDNS() {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && ip.IsPrivate() {
			out = append(out, namedServer{Name: "Роутер " + s, Addr: net.JoinHostPort(s, "53")})
		}
	}
	return out
}

type scriptReq struct {
	Kind    string   `json:"kind"` // dns | routes
	IDs     []string `json:"ids"`
	Domains []string `json:"domains"`
	Iface   string   `json:"iface"`
}

type scriptResp struct {
	Script string   `json:"script"`
	Count  int      `json:"count"`
	Notes  []string `json:"notes"`
}

var netcrazeDNSNotes = []string{
	"Перед изменениями сделайте резервную копию настроек: «Настройки системы → Файлы».",
	"Нужны компоненты «Прокси-сервер DNS-over-TLS» и «Прокси-сервер DNS-over-HTTPS» (Параметры системы → Изменить набор компонентов).",
	"Вставляйте команды в «Интерфейс командной строки в браузере» (компонент) или по SSH; в конце команда сохраняет настройку.",
	"В параметрах подключения к провайдеру включите «Игнорировать DNS от провайдера» (IPv4 и IPv6), иначе роутер продолжит использовать его DNS.",
	"Отключите «Частный DNS» / «Безопасный DNS» в браузерах и на телефонах: клиенты должны обращаться к DNS роутера.",
	"Скрипт добавляет серверы без привязки к домену (поле «Домен» пустое). Если у вас уже есть записи, привязанные к доменам, они продолжат действовать и для этих доменов могут перекрывать «Маршруты DNS» (не проверено, см. заметку к маршрутам).",
	"Откат: «Сетевые правила → Интернет-фильтр → Настройка DNS → Профили DNS» — удалите добавленные серверы.",
	"Если после прошивки 5.2.2 DoT/DoH не поднимаются, возможная причина — отказ от кривых X25519/secp256 (NDM-4983); проверено не на вашем роутере.",
}

var netcrazeRouteNotes = []string{
	"Эти сайты не лечатся сменой DNS (блокировка по IP/SNI/TLS): их трафик нужно пускать через VPN-подключение роутера.",
	"Команды составлены по документации сообщества и на роутере не проверялись; сначала сделайте резервную копию настроек.",
	"Клиенты должны использовать DNS роутера, иначе маршрут по доменам не сработает.",
	"Не проверено: если для этих же доменов в «Настройка DNS» задан отдельный DNS-сервер (поле «Домен»), «Маршруты DNS» для них могут не сработать. Так сообщает пользователь форума Keenetic, подтверждения нет. Если маршрут не срабатывает, уберите отдельный DNS для этих доменов.",
	"В одном списке не больше 300 доменов. Совпадает ли запись с поддоменами, проверьте на своём роутере.",
}

func (a *App) diagRoutes(api func(string, http.HandlerFunc)) {
	post := func(path string, h func(w http.ResponseWriter, r *http.Request) (any, int, error)) {
		api(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				http.Error(w, "POST", 405)
				return
			}
			v, code, err := h(w, r)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		})
	}
	api("/api/diag", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(a.diagState())
	})
	post("/api/diag/start", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var req struct {
			Domains []string `json:"domains"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
			return nil, 400, errors.New("не удалось прочитать список сайтов")
		}
		ds, err := normDiagDomains(req.Domains)
		if err != nil {
			return nil, 400, err
		}
		if err := a.RunDiag(diagFactory(), ds); err != nil {
			return nil, 409, err
		}
		a.logf("info", "Проверка блокировок: сайтов %d", len(ds))
		return a.diagState(), 200, nil
	})
	post("/api/router/check", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		ctx, cancel := context.WithTimeout(r.Context(), routerCheckWait)
		defer cancel()
		return routerCheck(ctx, routerListFn(), routerRefsFn()), 200, nil
	})
	post("/api/router/script", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var req scriptReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			return nil, 400, errors.New("не удалось прочитать запрос")
		}
		switch req.Kind {
		case "dns":
			return a.dnsScript(req.IDs)
		case "routes":
			return a.routesScript(req)
		}
		return nil, 400, errors.New("неизвестный тип скрипта")
	})
}

// dnsScript берёт выбранные серверы из результатов теста и оставляет только те каналы (DoH/DoT), что у вас прошли.
func (a *App) dnsScript(ids []string) (any, int, error) {
	if len(ids) == 0 {
		return nil, 400, errors.New("выберите хотя бы один сервер")
	}
	if len(ids) > 8 {
		ids = ids[:8]
	}
	var list []Server
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		srv, res, ok := a.lookupServer(id)
		if !ok {
			return nil, 404, fmt.Errorf("сервер «%s» не найден в результатах", id)
		}
		if res != nil && res.DoHRes != nil && !res.DoHRes.OK {
			srv.DoH = ""
		}
		if res != nil && res.DoTRes != nil && !res.DoTRes.OK {
			srv.DoT = ""
		}
		list = append(list, srv)
	}
	text, n, err := netcrazeDNSScript(list)
	if err != nil {
		return nil, 400, errors.New("у выбранных серверов нет рабочего DoT/DoH в вашей сети — выберите другие")
	}
	return scriptResp{Script: text, Count: n, Notes: netcrazeDNSNotes}, 200, nil
}

// routesScript: домены из запроса, а если их нет — те из диагностики, где смена DNS не поможет (ip/sni/tls).
func (a *App) routesScript(req scriptReq) (any, int, error) {
	in := req.Domains
	if len(in) == 0 {
		for _, r := range a.diagState().Results {
			if r.Verdict == "ip" || r.Verdict == "sni" || r.Verdict == "tls" {
				in = append(in, r.Domain)
			}
		}
	}
	if len(in) == 0 {
		return nil, 400, errors.New("нет сайтов для маршрута: запустите проверку или впишите домены")
	}
	ds, err := normDomainList(in, netcrazeMaxRoutes)
	if err != nil {
		return nil, 400, err
	}
	text, n, err := netcrazeRouteScript(ds, req.Iface)
	if err != nil {
		return nil, 400, err
	}
	return scriptResp{Script: text, Count: n, Notes: netcrazeRouteNotes}, 200, nil
}
