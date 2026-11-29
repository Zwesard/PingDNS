"use strict";
const T = window.PD.token;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ICONS = {
  gauge: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>', shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  logs: '<path d="M13 12h8M13 18h8M13 6h8M3 12h1M3 18h1M3 6h1M8 12h1M8 18h1M8 6h1"/>', gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  radar: '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M12 18h.01"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
  play: '<path d="m6 3 14 9-14 9z"/>', stop: '<rect x="5" y="5" width="14" height="14" rx="2"/>', download: '<path d="M12 15V3"/><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/>',
  copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>', x: '<path d="M18 6 6 18M6 6l12 12"/>', chev: '<path d="m9 18 6-6-6-6"/>'
};
const svg = n => `<svg class="i" viewBox="0 0 24 24">${ICONS[n] || ""}</svg>`;
const hydrate = r => $$("i[data-i]", r).forEach(e => e.replaceWith(Object.assign(document.createElement("span"), { innerHTML: svg(e.dataset.i) }).firstChild));

let applyDoh = false, S = null, view = "results", sortBy = "best", filter = "all", query = "", sel = null;

async function api(path, body) {
  const r = await fetch(path, { method: body !== undefined ? "POST" : "GET", headers: { "X-Token": T, "Content-Type": "application/json" }, body: body !== undefined ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error(await r.text());
  return r.headers.get("content-type")?.includes("json") ? r.json() : null;
}
function toast(t) { const e = $("#toast"); e.textContent = t; e.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => e.hidden = true, 1800); }
function copy(text) {
  (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).catch(() => { const a = document.createElement("textarea"); a.value = text; document.body.append(a); a.select(); document.execCommand("copy"); a.remove(); }).finally(() => toast("Скопировано"));
}
const fmt = x => x == null ? "—" : x < 10 ? x.toFixed(1) : Math.round(x);
function msCell(st) {
  if (!st) return '<td class="r ms none">—</td>';
  const c = st.med < 50 ? "" : st.med < 120 ? "m" : "b";
  return `<td class="r ms ${c}" title="мин ${fmt(st.min)} · макс ${fmt(st.max)} мс">${fmt(st.med)}<i style="width:${Math.max(4, Math.min(100, st.med / 2))}%"></i></td>`;
}
const isClean = r => r.status === "done" && !r.hijack && !(r.blocked || []).length;
const hasTag = (r, t) => (r.tags || []).includes(t);

function encBadge(label, host, res) {
  if (!host) return "";
  if (!res) return `<span class="badge">${label}</span>`;
  return res.ok ? `<span class="badge ok" title="первое соединение ${fmt(res.firstMs)} мс">${label} ${fmt(res.warmMs)}</span>` : `<span class="badge warn" title="${esc(res.err)}">${label} ✗</span>`;
}
function checks(r) {
  if (r.status !== "done") return r.status === "down" ? '<span class="badge danger">нет ответа</span>' : "";
  let h = r.dnssec ? '<span class="badge ok" title="Сервер проверяет подпись DNSSEC">DNSSEC</span>' : "";
  h += r.hijack ? `<span class="badge danger" title="На несуществующий домен возвращает адрес ${esc(r.hijackIp)}">подмена NXDOMAIN</span>` : '<span class="badge ok" title="Несуществующие домены дают NXDOMAIN">честный</span>';
  if (r.v6) h += `<span class="badge ok" title="IPv6: ${fmt(r.v6.med)} мс из кэша">v6 ${fmt(r.v6.med)}</span>`;
  if (r.blockedOf) h += (r.blocked || []).length ? `<span class="badge danger" title="Подменены/не открываются: ${esc(r.blocked.join(", "))}">РФ-блок ${r.blocked.length}/${r.blockedOf}</span>` : `<span class="badge ok" title="Сайты из реестра блокировок возвращают настоящие адреса">РФ ✓</span>`;
  return h;
}

function visibleRows() {
  let rs = (S?.results || []).slice();
  const q = query.trim().toLowerCase();
  if (q) rs = rs.filter(r => [r.name, r.id, r.provider, ...(r.ips || [])].join(" ").toLowerCase().includes(q));
  const f = { clean: isClean, ru: r => hasTag(r, "ru"), enc: r => r.dot || r.doh, filter: r => ["ads", "malware", "family"].some(t => hasTag(r, t)) }[filter];
  if (f) rs = rs.filter(f);
  const key = { cached: r => r.cached?.med, uncached: r => r.uncached?.med, ru: r => r.ru?.med, loss: r => r.status === "done" ? r.loss : null }[sortBy];
  if (key) rs.sort((a, b) => (key(a) ?? 1e9) - (key(b) ?? 1e9));
  else if (sortBy === "clean") { const g = r => r.status !== "done" ? 2 : isClean(r) ? 0 : 1; rs.sort((a, b) => g(a) - g(b)); }
  else if (sortBy === "name") rs.sort((a, b) => a.name.localeCompare(b.name, "ru"));
  return rs;
}

function renderRows() {
  const rs = visibleRows();
  $("#rows").innerHTML = rs.length ? rs.map(r => {
    const dot = r.status === "done" ? (isClean(r) ? "ok" : "") : r.status === "running" ? "run" : r.status === "down" ? "bad" : "";
    const n = r.rank && sortBy === "best" ? r.rank : "";
    return `<tr class="row ${r.system ? "me" : ""}" data-id="${esc(r.id)}">
      <td class="n">${n}</td>
      <td><div class="dns"><span class="dot ${dot}"></span><div><b>${esc(r.name)}</b>${r.system ? '<span class="badge me">ваш</span>' : ""}<small>${esc(r.id)}</small></div></div></td>
      <td><span class="chip">${esc(r.provider)} <span class="cc ${r.country === "RU" ? "ru" : ""}">${esc(r.country)}</span></span></td>
      ${msCell(r.cached)}${msCell(r.uncached)}${msCell(r.ru)}
      <td class="r ms ${r.loss > 0 ? "b" : "none"}">${r.status === "done" ? r.loss.toFixed(0) + "%" : "—"}</td>
      <td>${checks(r)}</td>
      <td>${encBadge("DoT", r.dot, r.dotRes)}${encBadge("DoH", r.doh, r.dohRes)}</td>
      <td class="r score">${r.status === "done" && r.score >= 0 ? fmt(r.score) : "—"}</td>
      <td class="r" style="color:var(--mfg)">${svg("chev")}</td></tr>`;
  }).join("") : '<tr><td colspan="11" class="empty">Ничего не найдено</td></tr>';
}

function renderCards() {
  const best = S.results.find(r => r.rank === 1), reco = (S.recos || [])[0], sys = S.results.find(r => r.id === S.sysId);
  const card = (t, b, s, hl) => `<div class="stat ${hl ? "hl" : ""}"><small>${t}</small><b>${b}</b><span>${s}</span></div>`;
  $("#cards").innerHTML =
    card("Лучший честный DNS", reco ? esc(reco.name) : "—", reco ? `${esc(reco.id)} · ${fmt(reco.score)} мс` : "запустите тест", !!reco) +
    card("Протестировано", `${S.done} / ${S.total}`, S.status === "idle" ? "ещё не запускали" : `${S.elapsed.toFixed(0)} с`) +
    card("Ваш текущий DNS", sys ? fmt(sys.score) + " мс" : "—", sys ? esc(sys.id) : "появится после теста") +
    card("Выигрыш", S.gain > 5 ? "−" + S.gain.toFixed(0) + "% задержки" : S.gain < -5 ? "уже быстро" : "—", S.gain > 5 ? "лучший честный DNS vs ваш" : S.gain < -5 ? "ваш DNS быстрее лучшего честного" : "сравнение с вашим DNS");
}

function renderApplied() {
  const b = $("#applied"), a = S.applied;
  b.hidden = !a;
  if (!a) return;
  b.innerHTML = `<div><b>DNS изменён: ${esc(a.name)}</b> <span class="mono muted">${esc((a.ips || []).join(", "))}</span>${a.doh ? ' <span class="badge ok">DoH</span>' : ""}
    <div class="muted">Адаптеров: ${(a.adapters || []).length} · прежние настройки сохранены и вернутся по кнопке</div></div>
    <button class="btn danger" data-revert>Откатить DNS</button>`;
}

function renderReco() {
  if (!(S.recos || []).length) { $("#recos").innerHTML = `<div class="card empty">Запустите тест на вкладке «Результаты» — здесь появятся лучшие серверы и объяснение, почему их стоит использовать.</div>`; return; }
  $("#recos").innerHTML = S.recos.map((c, i) => `<div class="card reco"><div class="medal">${i + 1}</div><div style="flex:1;min-width:0">
    <h3>${esc(c.name)} <span class="badge">${fmt(c.score)} мс</span></h3><div class="sub mono">${esc(c.id)}</div>
    <ul class="ok">${(c.reasons || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul>
    ${(c.warns || []).length ? `<ul class="wn">${c.warns.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
    <button class="btn" data-open="${esc(c.id)}">Как подключить</button></div></div>`).join("");
}

function renderLog() {
  const l = (S.log || []).slice().reverse();
  $("#log").innerHTML = l.map(e => `<div class="${e.level}"><span class="t">${e.t}</span> ${esc(e.msg)}</div>`).join("");
  const w = (S.log || []).filter(e => e.level === "warn").length, b = $("#warnBadge");
  b.hidden = !w; b.textContent = w;
}

function renderHead() {
  const run = S.status === "running";
  $("#pill").className = "pill" + (run ? " run" : "");
  $("#pillText").textContent = run ? `Тест ${S.done}/${S.total}` : S.status === "done" ? "Готово" : S.status === "stopped" ? "Остановлено" : "Готов";
  const b = $("#btnRun");
  b.className = "btn " + (run ? "danger" : "primary");
  b.innerHTML = svg(run ? "stop" : "play") + `<span>${run ? "Остановить" : S.status === "idle" ? "Запустить тест" : "Повторить тест"}</span>`;
  $("#progress span").style.width = (S.total ? S.done * 100 / S.total : 0) + "%";
}

function render() {
  if (!S) return;
  renderHead(); renderApplied(); renderCards(); renderRows(); renderLog();
  if (view === "reco") renderReco();
  if (sel) drawer(sel, true);
}

/* ---- панель «Подключение» ---- */
function kv(k, v) { return v ? `<div class="kv"><span>${k}</span><span class="v">${esc(v)}</span><button class="cp" data-copy="${esc(v)}" title="Копировать">${svg("copy")}</button></div>` : ""; }
function drawer(id, keep) {
  const r = S.results.find(x => x.id === id); if (!r) return;
  sel = id;
  const [p, s] = r.ips, ps = r.ips.map(x => `"${x}"`).join(",");
  const reco = (S.recos || []).find(c => c.id === id);
  const enc = (res, name, ok) => res ? (res.ok ? `работает: ${fmt(res.warmMs)} мс (первое соединение ${fmt(res.firstMs)} мс)` : "не прошло: " + res.err) : "не проверялось";
  const st = (n, x) => x ? `${n}: ${fmt(x.min)} / <b>${fmt(x.med)}</b> / ${fmt(x.max)} мс` : "";
  let h = `<button class="btn ghost x" data-close>${svg("x")}</button>
    <h2>${esc(r.name)}</h2><div class="muted">${esc(r.provider)} · ${esc(r.country)}${r.system ? " · ваш текущий DNS" : ""}</div>
    <h4>Адреса</h4>${kv("Основной IPv4", p)}${kv("Запасной IPv4", s)}${(r.ipv6 || []).map((a, i) => kv("IPv6 " + (i + 1), a)).join("")}
    <h4>Способы подключения</h4>
    <div class="kv"><span>UDP/TCP 53</span><span class="v">${esc(r.id)}:${r.port || 53}</span><span class="badge ${r.status === "done" ? "ok" : "danger"}">${r.status === "done" ? "работает" : r.status === "down" ? "нет ответа" : "—"}</span></div>
    ${r.dot ? `<div class="kv"><span>DoT :853</span><span class="v">${esc(r.dot)}</span><span class="badge ${r.dotRes?.ok ? "ok" : "warn"}">${r.dotRes?.ok ? "работает" : r.dotRes ? "✗" : "—"}</span></div><div class="muted" style="margin:-2px 0 4px 4px">${enc(r.dotRes)}</div>` : ""}
    ${r.doh ? `<div class="kv"><span>DoH :443</span><span class="v">${esc(r.doh)}</span><span class="badge ${r.dohRes?.ok ? "ok" : "warn"}">${r.dohRes?.ok ? "работает" : r.dohRes ? "✗" : "—"}</span></div><div class="muted" style="margin:-2px 0 4px 4px">${enc(r.dohRes)}</div>` : ""}
    ${r.status === "done" ? `<h4>Замеры (мин / медиана / макс)</h4><div class="muted" style="line-height:1.9">${st("Из кэша", r.cached)}<br>${st("Новые домены", r.uncached)}<br>${st("Зоны .ru", r.ru)}<br>${r.v6 ? st("IPv6, из кэша", r.v6) + "<br>" : ""}Потери: ${r.loss.toFixed(0)}% · DNSSEC: ${r.dnssec ? "да" : "нет"} · Подмена NXDOMAIN: ${r.hijack ? "ДА (" + esc(r.hijackIp) + ")" : "нет"}<br>Сайты из реестра блокировок: ${r.blockedOf ? (r.blocked.length ? "подменены " + esc(r.blocked.join(", ")) : "настоящие адреса") : "нет данных"}</div>` : ""}
    ${reco ? `<h4>Почему рекомендуем</h4><ul class="ok">${(reco.reasons || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul>${(reco.warns || []).length ? `<ul class="wn">${reco.warns.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}` : ""}
    ${S.os === "windows" && r.status === "done" ? `<h4>Применить автоматически</h4><div class="muted">Сменит DNS на всех активных физических адаптерах. Windows запросит права администратора; прежние настройки сохраняются, вернуть их можно кнопкой «Откатить DNS».</div>
    ${r.dohRes?.ok ? `<label class="check"><input id="applyDoh" type="checkbox" ${applyDoh ? "checked" : ""}> Включить ещё и DoH (Windows 11)</label>` : ""}
    <button class="btn primary" style="margin-top:8px" data-apply="${esc(r.id)}"${S.status === "running" ? " disabled" : ""}>Применить этот DNS</button>` : ""}
    <h4>Как включить вручную</h4><div class="muted">Windows (PowerShell от администратора), обычный DNS:</div>
    <pre>Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses (${ps})</pre><button class="btn" data-copy='Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses (${ps})'>${svg("copy")}Копировать</button>`;
  if (r.doh) { const c = `netsh dns add encryption server=${p} dohtemplate=${r.doh} autoupgrade=yes udpfallback=no`; h += `<div class="muted" style="margin-top:12px">Windows 11, шифрование DoH:</div><pre>${esc(c)}</pre><button class="btn" data-copy="${esc(c)}">${svg("copy")}Копировать</button>`; }
  if (r.dot) h += `<div class="muted" style="margin-top:12px">Android: Настройки → Сеть → Частный DNS → имя хоста <code>${esc(r.dot)}</code></div>`;
  if (r.doh) h += `<div class="muted" style="margin-top:6px">Браузер (Chrome / Edge / Firefox): «Безопасный DNS» → свой поставщик <code>${esc(r.doh)}</code></div>`;
  h += `<div class="muted" style="margin-top:12px">Вернуть автоматический DNS: <code>Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ResetServerAddresses</code></div>`;
  const body = $("#sheetBody"), top = $(".sheet").scrollTop;
  body.innerHTML = h; $("#drawer").hidden = false; $(".sheet").scrollTop = keep ? top : 0;
}
function closeDrawer() { sel = null; $("#drawer").hidden = true; }

/* ---- настройки ---- */
const OPT_IDS = { queries: "#oQueries", timeoutMs: "#oTimeout", workers: "#oWorkers" };
function getOpts() {
  const o = { encrypted: $("#oEnc").checked, ipv6: $("#oV6").checked, custom: $("#oCustom").value.split("\n").map(s => s.trim()).filter(Boolean) };
  for (const k in OPT_IDS) o[k] = +$(OPT_IDS[k]).value;
  return o;
}
function loadOpts() {
  try { const o = JSON.parse(localStorage.getItem("pingdns.opts")); if (!o) return;
    for (const k in OPT_IDS) if (o[k]) $(OPT_IDS[k]).value = o[k];
    $("#oEnc").checked = o.encrypted !== false; $("#oV6").checked = o.ipv6 !== false; $("#oCustom").value = (o.custom || []).join("\n"); } catch { }
}
function saveOpts() { try { localStorage.setItem("pingdns.opts", JSON.stringify(getOpts())); } catch { } }

/* ---- события ---- */
function setView(v) {
  view = v;
  $$(".tabs button").forEach(b => b.classList.toggle("on", b.dataset.view === v));
  $$(".view").forEach(s => s.hidden = s.id !== "v-" + v);
  if (S) render(); if (v === "reco" && S) renderReco();
}
document.addEventListener("click", e => {
  const t = e.target;
  let el;
  if ((el = t.closest("[data-view]"))) return setView(el.dataset.view);
  if ((el = t.closest("[data-f]"))) { filter = el.dataset.f; $$("#chips button").forEach(b => b.classList.toggle("on", b === el)); return renderRows(); }
  if ((el = t.closest("[data-copy]"))) return copy(el.dataset.copy);
  if ((el = t.closest("[data-apply]"))) return applyDns(el.dataset.apply);
  if (t.closest("[data-revert]")) return revertDns();
  if ((el = t.closest("[data-open]"))) return drawer(el.dataset.open);
  if (t.closest("[data-close]") || t.classList.contains("scrim")) return closeDrawer();
  if ((el = t.closest("tr.row"))) return drawer(el.dataset.id);
});
document.addEventListener("change", e => { if (e.target.id === "applyDoh") applyDoh = e.target.checked; });
async function applyDns(id) {
  const r = S.results.find(x => x.id === id); if (!r) return;
  if (!confirm(`Применить DNS «${r.name}» (${r.ips.join(", ")}) ко всем активным сетевым адаптерам?\n\nWindows запросит права администратора. Прежние настройки сохранятся — их можно вернуть кнопкой «Откатить DNS».`)) return;
  toast("Подтвердите запрос Windows (UAC)…");
  try { const a = await api("/api/apply", { id, doh: applyDoh }); toast("Готово: DNS изменён на " + a.name); closeDrawer(); }
  catch (err) { toast("Не удалось: " + err.message); }
  tick();
}
async function revertDns() {
  if (!confirm("Вернуть прежние настройки DNS? Windows запросит права администратора.")) return;
  toast("Подтвердите запрос Windows (UAC)…");
  try { await api("/api/revert", {}); toast("DNS возвращён"); } catch (err) { toast("Не удалось: " + err.message); }
  tick();
}
document.addEventListener("keydown", e => e.key === "Escape" && closeDrawer());
$("#search").addEventListener("input", e => { query = e.target.value; renderRows(); });
$("#sort").addEventListener("change", e => { sortBy = e.target.value; renderRows(); });
$("#btnRun").addEventListener("click", async () => {
  try {
    if (S?.status === "running") await api("/api/stop", {});
    else { saveOpts(); await api("/api/start", getOpts()); }
    await tick();
  } catch (err) { toast("Ошибка: " + err.message); }
});
$("#btnCsv").addEventListener("click", e => { e.preventDefault(); location.href = "/api/export.csv?t=" + T; });
$("#btnQuit").addEventListener("click", e => { e.preventDefault(); api("/api/quit", {}).finally(() => window.close()); });
$$("#v-settings input, #v-settings textarea").forEach(i => i.addEventListener("change", saveOpts));
addEventListener("pagehide", () => navigator.sendBeacon("/api/bye?t=" + T));

let timer;
async function tick() {
  clearTimeout(timer);
  try { S = await api("/api/state"); render(); } catch { }
  timer = setTimeout(tick, S?.status === "running" ? 600 : 1500);
}
hydrate(document); loadOpts(); tick();
