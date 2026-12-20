"use strict";
const T = window.PD.token;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ICONS = {
  gauge: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>', shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  logs: '<path d="M13 12h8M13 18h8M13 6h8M3 12h1M3 18h1M3 6h1M8 12h1M8 18h1M8 6h1"/>', gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  route: '<circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/>',
  radar: '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M12 18h.01"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
  play: '<path d="m6 3 14 9-14 9z"/>', stop: '<rect x="5" y="5" width="14" height="14" rx="2"/>', download: '<path d="M12 15V3"/><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/>',
  copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>', x: '<path d="M18 6 6 18M6 6l12 12"/>', chev: '<path d="m9 18 6-6-6-6"/>'
};
const svg = n => `<svg class="i" viewBox="0 0 24 24">${ICONS[n] || ""}</svg>`;
const hydrate = r => $$("i[data-i]", r).forEach(e => e.replaceWith(Object.assign(document.createElement("span"), { innerHTML: svg(e.dataset.i) }).firstChild));

let pageVersion = null, autoChecked = false, updLater = false, applyDoh = false, S = null, view = "results", sortBy = "best", filter = "all", query = "", sel = null;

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
const isClean = r => !!r.clean;
const DPI = { bypass: ["Обходит DPI", "strong"], safe: ["DoH/DoT ✓", "ok"], filtered: ["фильтрует", "warn"], blocked: ["канал режется", "danger"], none: ["только UDP", "muted"] };
const dpiBadge = r => DPI[r.dpi] ? `<span class="badge ${DPI[r.dpi][1]}" title="${esc(r.dpiWhy)}">${DPI[r.dpi][0]}</span>` : "";
const ipsText = r => (r.ips || []).join("\n");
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
  const f = { dpi: r => r.dpi === "bypass" || r.dpi === "safe", clean: isClean, ru: r => hasTag(r, "ru"), enc: r => r.dot || r.doh, filter: r => ["ads", "malware", "family"].some(t => hasTag(r, t)) }[filter];
  if (f) rs = rs.filter(f);
  const key = { cached: r => r.cached?.med, uncached: r => r.uncached?.med, ru: r => r.ru?.med, loss: r => r.status === "done" ? r.loss : null }[sortBy];
  if (key) rs.sort((a, b) => (key(a) ?? 1e9) - (key(b) ?? 1e9));
  else if (sortBy === "dpi") { const g = r => r.dpi === "bypass" ? 0 : r.dpi === "safe" ? 1 : 2; rs.sort((a, b) => g(a) - g(b)); }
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
      <td><div class="dns"><span class="dot ${dot}"></span><div><b>${esc(r.name)}</b>${r.system ? '<span class="badge me">ваш</span>' : ""}<small class="ipt">${esc(r.id)}<button class="cp" data-copyips="${esc(r.id)}" title="Копировать адреса: ${esc((r.ips || []).join(", "))}">${svg("copy")}</button></small></div></div></td>
      <td><span class="chip">${esc(r.provider)} <span class="cc ${r.country === "RU" ? "ru" : ""}">${esc(r.country)}</span></span></td>
      ${msCell(r.cached)}${msCell(r.uncached)}${msCell(r.ru)}
      <td class="r ms ${r.loss > 0 ? "b" : "none"}">${r.status === "done" ? r.loss.toFixed(0) + "%" : "—"}</td>
      <td>${checks(r)}</td>
      <td>${dpiBadge(r)}</td>
      <td>${encBadge("DoT", r.dot, r.dotRes)}${encBadge("DoH", r.doh, r.dohRes)}</td>
      <td class="r score">${r.status === "done" && r.score >= 0 ? fmt(r.score) : "—"}</td>
      <td class="r" style="color:var(--mfg)">${svg("chev")}</td></tr>`;
  }).join("") : '<tr><td colspan="12" class="empty">Ничего не найдено</td></tr>';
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

const UPD_STEPS = { downloading: "Скачивание", verifying: "Проверка файла", installing: "Установка", restarting: "Перезапуск" };
function renderUpdate() {
  const u = S.update || {}, b = $("#update"), busy = !!UPD_STEPS[u.status];
  $("#curVer").textContent = S.version;
  const info = $("#updInfo");
  if (u.status === "checking") info.textContent = "Проверяю…";
  else if (u.checkedAt) info.textContent = u.error && u.status === "error" && !u.latest ? "Не удалось проверить: " + u.error : u.available ? `Доступна версия ${u.latest}` : `У вас последняя версия (${S.version})`;
  const show = busy || (u.available && !updLater) || (u.status === "error" && u.latest);
  b.hidden = !show;
  if (!show) return;
  b.classList.toggle("err", u.status === "error");
  if (busy) {
    b.innerHTML = `<div class="row"><div><h3>Обновление до версии ${esc(u.latest)}</h3><div class="muted">${UPD_STEPS[u.status]}${u.status === "downloading" ? " · " + Math.round(u.progress) + "%" : "…"} Не закрывайте окно — программа перезапустится сама.</div></div></div><div class="pbar"><span style="width:${u.status === "downloading" ? u.progress : 100}%"></span></div>`;
  } else if (u.status === "error") {
    b.innerHTML = `<div class="row"><div><h3>Не удалось обновиться</h3><div class="muted">${esc(u.error)}</div></div><div><a class="btn" href="${esc(u.url)}" target="_blank" rel="noopener">Скачать вручную</a> <button class="btn primary" data-upd-apply>Повторить</button></div></div>`;
  } else {
    b.innerHTML = `<div class="row"><div><h3>Доступна новая версия ${esc(u.latest)}</h3><div class="muted">У вас ${esc(S.version)}.${u.supported ? "" : " Для этой системы автообновления нет."}</div></div>
      <div>${u.supported ? `<button class="btn primary" data-upd-apply${S.status === "running" ? " disabled title=\"Дождитесь окончания теста\"" : ""}>Обновить сейчас</button>` : `<a class="btn primary" href="${esc(u.url)}" target="_blank" rel="noopener">Скачать</a>`} <button class="btn ghost" data-upd-later>Позже</button></div></div>
      ${u.notes ? `<details><summary>Что нового</summary><pre>${esc(u.notes)}</pre></details>` : ""}`;
  }
}
async function checkUpdate(manual) {
  const info = $("#updInfo");
  if (manual) info.textContent = "Проверяю…";
  try { await api("/api/update/check", {}); updLater = false; await tick(); }
  catch (err) { if (manual) info.textContent = "Не удалось проверить: " + err.message; }
}
async function applyUpdate() {
  try { await api("/api/update/apply", {}); await tick(); } catch (err) { toast("Не удалось: " + err.message); }
}

function renderApplied() {
  $("#resetCard").hidden = S.os !== "windows";
  const b = $("#applied"), a = S.applied;
  b.hidden = !a;
  if (!a) return;
  b.innerHTML = `<div><b>DNS изменён: ${esc(a.name)}</b> <span class="mono muted">${esc((a.ips || []).join(", "))}</span>${a.doh ? ' <span class="badge ok">DoH</span>' : ""}
    <div class="muted">Адаптеров: ${(a.adapters || []).length} · прежние настройки сохранены и вернутся по кнопке</div></div>
    <button class="btn danger" data-revert>Откатить DNS</button>`;
}

function dpiGroups() {
  const rs = S.results || [], by = k => rs.filter(r => r.dpi === k);
  return { bypass: by("bypass"), safe: by("safe"), blocked: by("blocked"), tested: rs.some(r => r.dotRes || r.dohRes) };
}
const nameChips = list => `<div class="names">${list.slice(0, 8).map(r => `<span class="pillbtn"><b>${esc(r.name)}</b> <span class="mono muted">${esc(r.id)}</span><button class="cp" data-copyips="${esc(r.id)}" title="Копировать адреса">${svg("copy")}</button></span>`).join("")}${list.length > 8 ? `<span class="muted">и ещё ${list.length - 8}</span>` : ""}</div>`;
function renderDpi() {
  const b = $("#dpi"), g = dpiGroups();
  b.hidden = true;
  if (!S.results || (S.status !== "done" && S.status !== "stopped") || !g.tested) return;
  b.hidden = false;
  const link = '<a href="#" data-view="reco">Как это сделать →</a>';
  if (g.bypass.length) {
    b.className = "card dpi";
    b.innerHTML = `<h3>Обходят DPI в вашей сети: ${g.bypass.length}</h3><div class="muted">Обычный запрос (UDP) у вас подменяется или не проходит, а через DoH/DoT эти серверы отдают настоящие адреса.</div>${nameChips(g.bypass)}<div>${link}</div>`;
  } else if (g.safe.length) {
    b.className = "card dpi";
    b.innerHTML = `<h3>Подмены DNS не замечено, DoH/DoT работает: ${g.safe.length}</h3><div class="muted">Шифрованный канал проходит. Если провайдер начнёт подменять ответы, эти серверы смогут обойти DPI.</div>${nameChips(g.safe)}<div>${link}</div>`;
  } else {
    b.className = "card dpi warn";
    b.innerHTML = `<h3>DoH/DoT в вашей сети не проходит</h3><div class="muted">Шифрованный DNS не прошёл ни у одного сервера — вероятно, его режет оборудование провайдера. ${link}</div>`;
  }
}
function renderDpiBox() {
  const g = dpiGroups(), box = $("#dpiBox");
  if (!S.results || !g.tested) { box.innerHTML = '<div class="card pad dpi"><h3>Кто обходит DPI</h3><div class="muted">Запустите тест с включённой проверкой DoT/DoH (Настройки) — здесь появится список серверов, которые обходят DPI-оборудование у вас, и инструкция.</div></div>'; return; }
  const list = g.bypass.length ? `<h3>Обходят DPI в вашей сети</h3>${nameChips(g.bypass)}` : g.safe.length ? `<h3>Шифрованный DNS работает (подмены не замечено)</h3>${nameChips(g.safe)}` : '<h3>DoH/DoT у вас не проходит</h3><div class="muted">Ни один сервер не ответил по шифрованному каналу.</div>';
  box.innerHTML = `<div class="card pad dpi ${g.bypass.length || g.safe.length ? "" : "warn"}">${list}
    <h2 style="margin-top:14px">Как обойти DPI на уровне DNS</h2>
    <ol class="steps">
      <li><b>Включите шифрованный DNS</b> для сервера с отметкой «Обходит DPI»: на роутере Netcraze/Keenetic, в Windows 11, на Android или в браузере. Нажмите «Как подключить» — там готовые поля и команды.</li>
      <li><b>Предпочитайте DoH (порт 443):</b> он выглядит как обычный HTTPS, а DoT (порт 853) — выделенный порт, и его, как правило, проще отсечь. Если DoT не проходит, попробуйте DoH.</li>
      <li><b>Если шифрованный DNS режется</b> — смотрите колонку «DPI»: «канал режется» значит, что именно у вас этот канал закрыт. Выберите другой сервер с отметкой или используйте VPN.</li>
      <li><b>DNS — только часть блокировок.</b> Сайты, закрытые по IP или по имени в TLS-рукопожатии (SNI), смена DNS не откроет. Для них нужны отдельные средства обхода DPI (например, zapret, GoodbyeDPI, ByeDPI) или VPN; PingDNS их не заменяет и не устанавливает.</li>
      <li><b>Проверьте результат:</b> после настройки откройте dnsleaktest.com и нажмите «Повторить тест» здесь.</li>
    </ol></div>`;
}

function renderReco() {
  renderDpiBox();
  if (!(S.recos || []).length) { $("#recos").innerHTML = `<div class="card empty">Запустите тест на вкладке «Результаты» — здесь появятся лучшие серверы и объяснение, почему их стоит использовать.</div>`; return; }
  $("#recos").innerHTML = S.recos.map((c, i) => `<div class="card reco"><div class="medal">${i + 1}</div><div style="flex:1;min-width:0">
    <h3>${esc(c.name)} <span class="badge">${fmt(c.score)} мс</span></h3><div class="sub mono">${esc(c.id)}</div>
    <ul class="ok">${(c.reasons || []).map(x => `<li>${esc(x)}</li>`).join("")}</ul>
    ${(c.warns || []).length ? `<ul class="wn">${c.warns.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
    <button class="btn" data-open="${esc(c.id)}">Как подключить</button> <button class="btn ghost" data-copyips="${esc(c.id)}">${svg("copy")}Копировать адреса</button></div></div>`).join("");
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
  $("#pxDot").hidden = !S.proxyOn;
  renderHead(); renderUpdate(); renderApplied(); renderDpi(); renderCards(); renderRows(); renderLog();
  if (view === "reco") renderReco();
  if (sel) drawer(sel, true);
}

/* ---- Netcraze / Keenetic ---- */
const NC_DOC = "https://support.netcraze.ru/4g/nc-1213/ru/31543-dot-and-doh-proxy-servers-for-dns-requests-encryption.html";
function fld(k, v, note) {
  const real = v && !String(v).startsWith("—");
  return `<div class="kv"><span>${k}</span><span class="v">${esc(v)}</span>${real ? `<button class="cp" data-copy="${esc(v)}" title="Копировать">${svg("copy")}</button>` : ""}</div>${note ? `<div class="muted note">${note}</div>` : ""}`;
}
function netcraze(r) {
  const [p, s] = r.ips;
  const spkiOf = res => res?.spki ? res.spki : "— оставьте пустым";
  let h = `<h4>Netcraze / Keenetic (в том числе Giga)</h4>
    <div class="muted">Сетевые правила → Интернет-фильтр → вкладка «Настройка DNS» → «Профили DNS» → «Добавить сервер». Для DoT и DoH в «Общих настройках» должны быть установлены компоненты «Прокси-сервер DNS-over-TLS» и «Прокси-сервер DNS-over-HTTPS». <a href="${NC_DOC}" target="_blank" rel="noopener">Справка Netcraze</a></div>`;
  const spkiNote = res => res?.spki
    ? "Необязательно. SHA-256 от открытого ключа сертификата, Base64 — вычислено по сертификату, который сервер отдал вам при тесте. Пустое поле = проверка по встроенным корневым сертификатам. Ключ меняется при перевыпуске сертификата, тогда запись с SPKI перестанет работать, поэтому надёжнее оставить поле пустым."
    : "Необязательно. Пустое поле = проверка по встроенным корневым сертификатам. Значение появится здесь после теста, если канал прошёл.";
  const domNote = "Необязательно. Для обычной работы оставьте пустым: сервер будет использоваться для всех доменов (заполняют, чтобы запросы к конкретному домену шли через этот сервер).";
  if (r.dot) {
    h += `<div class="sub">DNS-over-TLS (порт 853)</div>
      ${fld("Тип сервера", "DNS-over-TLS")}
      ${fld("Адрес сервера DNS", p + ":853", s ? `Добавьте отдельным сервером и запасной адрес: <span class="mono">${esc(s)}:853</span> — с тем же доменным именем TLS.` : "")}
      ${s ? fld("Адрес сервера DNS (второй)", s + ":853") : ""}
      ${fld("Доменное имя TLS", r.dot, "Имя из сертификата сервера; без него проверка не пройдёт.")}
      ${fld("Сигнатура SPKI", spkiOf(r.dotRes), spkiNote(r.dotRes))}
      ${fld("Домен", "— оставьте пустым", domNote)}`;
  } else h += `<div class="muted" style="margin-top:8px">DoT: у этого сервера не опубликовано имя TLS — подключить по DNS-over-TLS не получится.</div>`;
  if (r.doh) {
    h += `<div class="sub">DNS-over-HTTPS (порт 443)</div>
      ${fld("Тип сервера", "DNS-over-HTTPS")}
      ${fld("Адрес сервера DNS (URL)", r.doh, "Формат ответов — DNS message (RFC 8484), как у адресов вида …/dns-query.")}
      ${fld("Сигнатура SPKI", spkiOf(r.dohRes), spkiNote(r.dohRes))}
      ${fld("Домен", "— оставьте пустым", domNote)}`;
  } else h += `<div class="muted" style="margin-top:8px">DoH: у этого сервера нет DNS-over-HTTPS.</div>`;
  h += `<div class="sub">Обычный DNS (без шифрования, UDP 53)</div>${fld("Адреса", r.ips.join(", "), "Подходит, если шифрованные каналы не проходят; такие запросы может подменять DPI.")}`;
  if (r.dot || r.doh) {
    const cli = ["dns-proxy", ...(r.dot ? r.ips.map(ip => `  tls upstream ${ip} 853 sni ${r.dot}`) : []), ...(r.doh ? [`  https upstream ${r.doh} dnsm`] : []), "exit", "system configuration save"].join("\n");
    h += `<div class="sub">То же из командной строки роутера (CLI)</div><pre>${esc(cli)}</pre><button class="btn" data-copy="${esc(cli)}">${svg("copy")}Копировать команды</button>`;
  }
  h += `<div class="muted" style="margin-top:10px">Советы Netcraze: добавьте несколько DoT/DoH-серверов от разных служб (всего до 8) — роутер использует тот, что отвечает быстрее. Не прописывайте чужие DNS в настройках DHCP домашней сети — иначе устройства будут обращаться к ним напрямую, мимо шифрования роутера.</div>`;
  return h;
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
    ${r.dpi ? `<div style="margin:10px 0 2px">${dpiBadge(r)} <span class="muted">${esc(r.dpiWhy)}</span></div>` : ""}
    <h4>Адреса</h4><button class="btn" data-copyips="${esc(r.id)}" style="margin-bottom:6px">${svg("copy")}Копировать все адреса</button>${kv("Основной IPv4", p)}${kv("Запасной IPv4", s)}${(r.ipv6 || []).map((a, i) => kv("IPv6 " + (i + 1), a)).join("")}
    <h4>Способы подключения</h4>
    <div class="kv"><span>UDP/TCP 53</span><span class="v">${esc(r.id)}:${r.port || 53}</span><span class="badge ${r.status === "done" ? "ok" : "danger"}">${r.status === "done" ? "работает" : r.status === "down" ? "нет ответа" : "—"}</span></div>
    ${r.dot ? `<div class="kv"><span>DoT :853</span><span class="v">${esc(r.dot)}</span><span class="badge ${r.dotRes?.ok ? "ok" : "warn"}">${r.dotRes?.ok ? "работает" : r.dotRes ? "✗" : "—"}</span></div><div class="muted" style="margin:-2px 0 4px 4px">${enc(r.dotRes)}</div>` : ""}
    ${r.doh ? `<div class="kv"><span>DoH :443</span><span class="v">${esc(r.doh)}</span><span class="badge ${r.dohRes?.ok ? "ok" : "warn"}">${r.dohRes?.ok ? "работает" : r.dohRes ? "✗" : "—"}</span></div><div class="muted" style="margin:-2px 0 4px 4px">${enc(r.dohRes)}</div>` : ""}
    ${netcraze(r)}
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
  if (S) render(); if (v === "reco" && S) renderReco(); if (v === "rules") fetchPx(); if (v === "blocks") { fetchBk(); renderBkSrv(); }
}
document.addEventListener("click", e => {
  const t = e.target;
  let el;
  if ((el = t.closest("[data-view]"))) return setView(el.dataset.view);
  if ((el = t.closest("[data-f]"))) { filter = el.dataset.f; $$("#chips button").forEach(b => b.classList.toggle("on", b === el)); return renderRows(); }
  if ((el = t.closest("button[data-px]"))) return pxAction(el.dataset.px, el);
  if (t.closest("[data-upd-apply]")) return applyUpdate();
  if (t.closest("[data-upd-later]")) { updLater = true; return renderUpdate(); }
  if ((el = t.closest("[data-copyips]"))) { const r = S.results.find(x => x.id === el.dataset.copyips); return r && copy(ipsText(r)); }
  if ((el = t.closest("[data-copy]"))) return copy(el.dataset.copy);
  if ((el = t.closest("[data-apply]"))) return applyDns(el.dataset.apply);
  if (t.closest("[data-revert]")) return revertDns();
  if ((el = t.closest("[data-open]"))) return drawer(el.dataset.open);
  if (t.closest("[data-close]") || t.classList.contains("scrim")) return closeDrawer();
  if ((el = t.closest("tr.row"))) { if (String(getSelection()).trim()) return; return drawer(el.dataset.id); }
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
async function resetDns() {
  if (!confirm("Сбросить DNS на автоматический на всех активных адаптерах?\n\nИнтернет будет использовать DNS провайдера или роутера. Windows запросит права администратора.")) return;
  const b = $("#btnReset"); b.disabled = true;
  toast("Подтвердите запрос Windows (UAC)…");
  try { await api("/api/reset", {}); toast("DNS сброшен на автоматический"); } catch (err) { toast("Не удалось: " + err.message); }
  b.disabled = false;
  tick();
}
$("#btnReset").addEventListener("click", resetDns);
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
$("#btnCheckUpd").addEventListener("click", () => checkUpdate(true));
$("#oAutoUpd").addEventListener("change", e => { try { localStorage.setItem("pingdns.autoUpdate", e.target.checked ? "1" : "0"); } catch { } });
$("#btnCsv").addEventListener("click", e => { e.preventDefault(); location.href = "/api/export.csv?t=" + T; });
$("#btnQuit").addEventListener("click", async e => {
  e.preventDefault();
  if (S?.applied?.serverId === "proxy" && confirm("Системный DNS указывает на локальный прокси, который закроется вместе с программой.\n\nОК — вернуть прежний DNS и выйти.\nОтмена — выйти, оставив DNS как есть (интернет продолжит работать через запасной DNS, но без правил).")) {
    toast("Подтвердите запрос Windows (UAC)…");
    try { await api("/api/proxy/system", { enable: false }); } catch (err) { toast("Не удалось вернуть DNS: " + err.message.trim()); return; }
  }
  api("/api/quit", {}).finally(() => window.close());
});
$$("#v-settings input, #v-settings textarea").forEach(i => i.addEventListener("change", saveOpts));
addEventListener("pagehide", () => navigator.sendBeacon("/api/bye?t=" + T));


/* ---- DNS-прокси: правила по доменам ---- */
let PX = null, draft = null, dirty = false;
const PROTOS = [["auto", "авто (лучший)"], ["doh", "DoH"], ["dot", "DoT"], ["udp", "обычный UDP"]];
const protoOpts = p => PROTOS.map(([v, l]) => `<option value="${v}"${v === p ? " selected" : ""}>${l}</option>`).join("");
const serverOpts = sel => (S?.results || []).map(r => `<option value="${esc(r.id)}"${r.id === sel ? " selected" : ""}>${esc(r.name)} · ${esc(r.id)}</option>`).join("");
const firstId = () => S?.recos?.[0]?.id || S?.results?.[0]?.id || "";
const clone = o => JSON.parse(JSON.stringify(o));
const normDraft = d => { d.default = d.default || []; d.rules = d.rules || []; d.lists = d.lists || []; d.allow = d.allow || []; d.strategy = d.strategy || "order"; d.blockMode = d.blockMode || "nxdomain"; return d; };
let CAT = null;
const STRAT_HINTS = {
  order: "Запрос идёт на первый сервер; если он не отвечает — на следующий.",
  fastest: "Запрос идёт на самый быстрый сервер по замерам; медленные и упавшие — только как запасные.",
  p2: "Запрос идёт на случайный из двух самых быстрых: нагрузка делится, медленные серверы не используются.",
  race: "Запрос уходит двум самым быстрым серверам сразу, берётся тот, кто ответил первым (трафика вдвое больше)."
};
const fmtCount = n => n >= 1000 ? Math.round(n / 1000) + " тыс." : String(n);
const ago = ts => { if (!ts) return ""; const d = Math.floor((Date.now() / 1000 - ts) / 86400); return d <= 0 ? "сегодня" : d === 1 ? "вчера" : d + " дн. назад"; };
function markDirty() { dirty = true; $("#pxDirty").textContent = "Есть несохранённые изменения"; }

function renderPxEditor() {
  if (!draft) return;
  $("#pxCache").checked = !!draft.cache; $("#pxAuto").checked = !!draft.autoStart;
  $("#pxStrategy").value = draft.strategy; $("#pxStratHint").textContent = STRAT_HINTS[draft.strategy] || "";
  $("#pxBlockMode").value = draft.blockMode; $("#pxListsAuto").checked = !!draft.listsAuto;
  if (document.activeElement !== $("#pxAllow")) $("#pxAllow").value = draft.allow.join("\n");
  renderPxLists();
  $("#pxDef").innerHTML = draft.default.length ? draft.default.map((e, i) => `<div class="def-row"><span class="n muted">${i + 1}</span>
    <select class="input" data-k="def" data-i="${i}" data-f="id">${serverOpts(e.id)}</select><select class="input" data-k="def" data-i="${i}" data-f="proto">${protoOpts(e.proto)}</select>
    <button class="xbtn" data-px="del-def" data-i="${i}" title="Убрать">${svg("x")}</button></div>`).join("")
    : '<div class="muted">Пока пусто: нажмите «Взять лучшие из теста» или «+ Сервер».</div>';
  $("#pxRules").innerHTML = draft.rules.length ? draft.rules.map((r, i) => {
    const up = (r.upstream && r.upstream[0]) || { id: firstId(), proto: "auto" };
    return `<div class="rule-row"><input class="input" data-k="rule" data-i="${i}" data-f="pattern" value="${esc(r.pattern)}" placeholder="например: ru" spellcheck="false">
      <select class="input" data-k="rule" data-i="${i}" data-f="action"><option value="forward"${r.action === "forward" ? " selected" : ""}>Через сервер</option><option value="block"${r.action === "block" ? " selected" : ""}>Блокировать</option></select>
      ${r.action === "forward" ? `<select class="input" data-k="rule" data-i="${i}" data-f="id">${serverOpts(up.id)}</select><select class="input" data-k="rule" data-i="${i}" data-f="proto">${protoOpts(up.proto)}</select>` : '<span class="muted">ответ «нет такого домена»</span><span></span>'}
      <button class="xbtn" data-px="del-rule" data-i="${i}" title="Удалить">${svg("x")}</button></div>`;
  }).join("") : '<div class="muted">Правил нет: все домены идут на основные серверы.</div>';
}

function renderPxLists() {
  $("#pxLists").innerHTML = draft.lists.length ? draft.lists.map((l, i) => {
    const up = (l.upstream && l.upstream[0]) || { id: firstId(), proto: "auto" };
    const own = !l.url;
    return `<div class="list-row">
      <input type="checkbox" data-k="list" data-i="${i}" data-f="enabled" ${l.enabled ? "checked" : ""} title="Включить">
      <div><b>${esc(l.name)}</b><div class="muted" data-ls="${esc(l.id)}">—</div></div>
      <select class="input" data-k="list" data-i="${i}" data-f="action"><option value="block"${l.action === "block" ? " selected" : ""}>Блокировать</option><option value="forward"${l.action === "forward" ? " selected" : ""}>Отправлять на сервер</option></select>
      <span class="muted" data-lb="${esc(l.id)}"></span>
      <button class="xbtn" data-px="del-list" data-i="${i}" title="Удалить список">${svg("x")}</button>
      ${l.action === "forward" ? `<div class="list-sub"><select class="input" data-k="list" data-i="${i}" data-f="id">${serverOpts(up.id)}</select><select class="input" data-k="list" data-i="${i}" data-f="proto">${protoOpts(up.proto)}</select></div>` : ""}
      ${own ? `<textarea class="input list-text" rows="3" data-k="list" data-i="${i}" data-f="text" placeholder="Домены по одному в строке (можно «*.example.com» или «0.0.0.0 example.com»)" spellcheck="false">${esc(l.text || "")}</textarea>` : `<div class="muted list-text" style="font-size:11px;word-break:break-all">${esc(l.url)}</div>`}
    </div>`;
  }).join("") : '<div class="muted">Списков нет. Выберите список в каталоге и нажмите «+ Из каталога».</div>';
  if (CAT && !$("#pxCatalog").options.length) {
    let h = "", cat = "";
    for (const c of CAT) { if (c.category !== cat) { if (cat) h += "</optgroup>"; h += `<optgroup label="${esc(c.category)}">`; cat = c.category; } h += `<option value="${esc(c.id)}">${esc(c.name)} (≈${fmtCount(c.approx)})</option>`; }
    $("#pxCatalog").innerHTML = h + "</optgroup>";
  }
  renderPxListStatus();
}

function renderPxListStatus() {
  if (!PX) return;
  for (const s of PX.lists || []) {
    const el = document.querySelector(`[data-ls="${CSS.escape(s.id)}"]`); if (!el) continue;
    const txt = { loading: "загружается…", error: "ошибка: " + (s.err || ""), empty: "не загружен — нажмите «Обновить списки»", off: "выключен", ok: `${fmtCount(s.count)} доменов${s.updated ? " · обновлён " + ago(s.updated) : ""}` }[s.status] || "";
    el.textContent = txt; el.style.color = s.status === "error" ? "var(--bad)" : s.status === "ok" ? "" : s.status === "empty" ? "var(--warn)" : "";
    const b = document.querySelector(`[data-lb="${CSS.escape(s.id)}"]`); if (b) b.textContent = s.blocked ? `сработал ${s.blocked}` : "";
  }
}

function renderPxServers() {
  const sv = (PX && PX.servers) || [];
  $("#pxServers").innerHTML = sv.length ? `<div class="srv-row head"><span>Скорость серверов</span><span class="r">ответ, мс</span><span class="r">запросов</span><span>состояние</span></div>` + sv.map(s => `<div class="srv-row"><span class="mono">${esc(s.label)}</span><span class="r ms">${s.n ? fmt(s.ms) : s.ms ? "≈" + fmt(s.ms) : "—"}</span><span class="r">${s.queries}</span><span>${s.down ? '<span class="badge danger">не отвечает — отодвинут</span>' : s.n ? '<span class="badge ok">работает</span>' : '<span class="badge muted">не измерен</span>'}</span></div>`).join("") : "";
}

function renderPxLive() {
  if (!PX) return;
  const run = PX.running, st = PX.stats;
  $("#pxStatus").innerHTML = run ? `<span class="badge ok">работает</span> ${esc(PX.listen)}${PX.system ? " · <b>системный DNS указывает на прокси</b>" : ""}` : '<span class="badge muted">остановлен</span>';
  const t = $("#pxToggle"); t.textContent = run ? "Остановить" : "Запустить"; t.className = "btn " + (run ? "danger" : "primary");
  const sys = $("#pxSys"); sys.hidden = S?.os !== "windows"; sys.textContent = PX.system ? "Вернуть прежний DNS" : "Сделать системным DNS"; sys.disabled = !run && !PX.system;
  const pct = st.total ? Math.round(st.cached * 100 / st.total) : 0;
  const c = (k, v) => `<div class="stat"><small>${k}</small><b>${v}</b></div>`;
  $("#pxStats").innerHTML = c("Запросов", st.total) + c("Из кэша", `${st.cached} (${pct}%)`) + c("Заблокировано", st.blocked) + c("Ошибок", st.errors) + c("Средний ответ", fmt(st.avgMs) + " мс");
  $("#pxHint").textContent = "Прокси принимает DNS-запросы на этом компьютере (127.0.0.1:53) и для каждого домена выбирает сервер по вашим правилам." + (PX.fallback ? ` Системным DNS будут 127.0.0.1 и запасной ${PX.fallback}: если прокси остановится, интернет продолжит работать (но без правил).` : "") + " Правила по программам невозможны: DNS-запрос не содержит сведений о программе-отправителе.";
  const cls = { ok: "ok", cache: "ok", block: "warn", error: "danger" }, lbl = { ok: "ответ", cache: "кэш", block: "блок", error: "ошибка" };
  renderPxServers(); renderPxListStatus();
  const plog = PX.log || [];
  $("#pxLog").innerHTML = plog.length ? plog.map(e => `<tr><td class="muted">${esc(e.t)}</td><td class="mono">${esc(e.name)}</td><td>${esc(e.type)}</td><td>${esc(e.rule)}</td><td class="mono muted">${esc(e.up)}</td><td class="r ms">${fmt(e.ms)}</td><td><span class="badge ${cls[e.status]}">${lbl[e.status]}</span></td></tr>`).join("")
    : '<tr><td colspan="7" class="empty">Запросов пока не было</td></tr>';
}

async function fetchPx() {
  try {
    if (!CAT) CAT = await api("/api/proxy/catalog");
    PX = await api("/api/proxy");
    if (!draft || !dirty) { draft = normDraft(clone(PX.config)); renderPxEditor(); }
    renderPxLive();
  } catch { }
}

async function pxPost(path, body) {
  try { PX = await api(path, body ?? {}); renderPxLive(); return true; }
  catch (err) { toast(err.message.trim()); return false; }
}
async function pxSave() {
  const ok = await pxPost("/api/proxy/config", draft);
  if (ok) {
    dirty = false; $("#pxDirty").textContent = "Сохранено"; draft = normDraft(clone(PX.config)); renderPxEditor();
    if ((PX.lists || []).some(l => l.status === "empty")) pxPost("/api/proxy/lists/update", {}); // новые списки скачиваем сразу
  }
  return ok;
}

async function pxAction(what, el) {
  const i = +(el?.dataset.i ?? -1);
  switch (what) {
    case "add-def": draft.default.push({ id: firstId(), proto: "auto" }); markDirty(); return renderPxEditor();
    case "del-def": draft.default.splice(i, 1); markDirty(); return renderPxEditor();
    case "add-rule": draft.rules.push({ pattern: "", action: "forward", upstream: [{ id: firstId(), proto: "auto" }] }); markDirty(); return renderPxEditor();
    case "del-rule": draft.rules.splice(i, 1); markDirty(); return renderPxEditor();
    case "best": {
      const ids = (S?.recos || []).slice(0, 2).map(c => c.id);
      if (!ids.length) return toast("Сначала запустите тест на вкладке «Результаты»");
      draft.default = ids.map(id => ({ id, proto: "auto" })); markDirty(); return renderPxEditor();
    }
    case "preset-ru": {
      const ru = (S?.results || []).find(r => r.id === "77.88.8.8");
      if (!ru) return toast("Яндекс.DNS нет в списке серверов");
      for (const p of ["ru", "su", "xn--p1ai"]) if (!draft.rules.some(r => r.pattern === p)) draft.rules.push({ pattern: p, action: "forward", upstream: [{ id: ru.id, proto: "udp" }] });
      if (!draft.default.length) { const ids = (S?.recos || []).slice(0, 2).map(c => c.id); draft.default = ids.map(id => ({ id, proto: "auto" })); }
      markDirty(); renderPxEditor(); return toast("Добавлены правила для .ru, .su и .рф; проверьте и сохраните");
    }
    case "add-catalog": {
      const c = (CAT || []).find(x => x.id === $("#pxCatalog").value); if (!c) return;
      if (draft.lists.some(l => l.id === c.id)) return toast("Этот список уже добавлен");
      draft.lists.push({ id: c.id, name: c.name, url: c.url, enabled: true, action: "block" }); markDirty(); return renderPxEditor();
    }
    case "add-own": {
      let n = 1; while (draft.lists.some(l => l.id === "own" + n)) n++;
      draft.lists.push({ id: "own" + n, name: "Свой список " + n, enabled: true, action: "block", text: "" }); markDirty(); return renderPxEditor();
    }
    case "del-list": draft.lists.splice(i, 1); markDirty(); return renderPxEditor();
    case "lists-update":
      if (dirty && !(await pxSave())) return;
      if (await pxPost("/api/proxy/lists/update", {})) toast("Загрузка списков запущена");
      return;
    case "save": return pxSave();
    case "toggle":
      if (PX?.running) {
        if (PX.system && !confirm("Системный DNS указывает на прокси. После остановки запросы пойдут на запасной DNS без ваших правил. Остановить?")) return;
        return pxPost("/api/proxy/stop");
      }
      if (dirty && !(await pxSave())) return;
      return pxPost("/api/proxy/start");
    case "system":
      if (PX?.system) { if (!confirm("Вернуть прежние настройки DNS? Windows запросит права администратора.")) return; toast("Подтвердите запрос Windows (UAC)…"); if (await pxPost("/api/proxy/system", { enable: false })) toast("DNS возвращён"); return tick(); }
      if (!confirm(`Сделать прокси системным DNS?\n\nWindows получит адреса 127.0.0.1 (прокси) и запасной ${PX?.fallback || "—"}. Windows запросит права администратора.\nЕсли прокси остановится или программа закроется, интернет продолжит работать через запасной DNS, но без ваших правил. Прежние настройки можно вернуть кнопкой «Вернуть прежний DNS».`)) return;
      toast("Подтвердите запрос Windows (UAC)…");
      if (await pxPost("/api/proxy/system", { enable: true })) toast("Системный DNS изменён");
      return tick();
  }
}

const rulesView = $("#v-rules");
rulesView.addEventListener("change", e => {
  const t = e.target;
  if (t.id === "pxCache" || t.id === "pxAuto") { draft.cache = $("#pxCache").checked; draft.autoStart = $("#pxAuto").checked; return markDirty(); }
  if (t.id === "pxStrategy") { draft.strategy = t.value; $("#pxStratHint").textContent = STRAT_HINTS[t.value] || ""; return markDirty(); }
  if (t.id === "pxBlockMode") { draft.blockMode = t.value; return markDirty(); }
  if (t.id === "pxListsAuto") { draft.listsAuto = t.checked; return markDirty(); }
  const k = t.dataset.k; if (!k) return;
  const i = +t.dataset.i, f = t.dataset.f;
  if (k === "list") {
    const l = draft.lists[i];
    if (f === "enabled") l.enabled = t.checked;
    else if (f === "text") l.text = t.value;
    else if (f === "action") { l.action = t.value; if (l.action === "forward" && !(l.upstream || []).length) l.upstream = [{ id: firstId(), proto: "auto" }]; markDirty(); return renderPxEditor(); }
    else { l.upstream = l.upstream && l.upstream.length ? l.upstream : [{ id: firstId(), proto: "auto" }]; l.upstream[0][f] = t.value; }
    return markDirty();
  }
  if (k === "def") draft.default[i][f] = t.value;
  else {
    const r = draft.rules[i];
    if (f === "pattern") r.pattern = t.value;
    else if (f === "action") { r.action = t.value; if (r.action === "forward" && !(r.upstream || []).length) r.upstream = [{ id: firstId(), proto: "auto" }]; markDirty(); return renderPxEditor(); }
    else { r.upstream = r.upstream && r.upstream.length ? r.upstream : [{ id: firstId(), proto: "auto" }]; r.upstream[0][f] = t.value; }
  }
  markDirty();
});
rulesView.addEventListener("input", e => {
  const t = e.target;
  if (t.dataset.k === "rule" && t.dataset.f === "pattern") { draft.rules[+t.dataset.i].pattern = t.value; markDirty(); }
  if (t.dataset.k === "list" && t.dataset.f === "text") { draft.lists[+t.dataset.i].text = t.value; markDirty(); }
  if (t.id === "pxAllow") { draft.allow = t.value.split("\n").map(s => s.trim()).filter(Boolean); markDirty(); }
});

/* ---- Блокировки ---- */
const BK_PRESET = "youtube.com\ninstagram.com\nfacebook.com\nx.com\nlinkedin.com\ndiscord.com\nrutracker.org\nmeduza.io\ntorproject.org\nsignal.org\nt.me\nwhatsapp.com";
const BK_V = {
  ok: ["ok", "Открывается", "Всё в порядке."],
  dns: ["warn", "Подмена DNS", "Включите шифрованный DNS (DoH/DoT): прокси на вкладке «Правила» или роутер."],
  sni: ["danger", "Блокировка по SNI", "DNS не поможет: фильтр режет соединение по имени сайта. Нужен обход DPI или VPN."],
  ip: ["danger", "Нет связи с адресом", "DNS не поможет: адрес заблокирован или сайт не работает. Нужен VPN или прокси."],
  tls: ["danger", "TLS обрывается", "DNS не поможет: соединение рвётся даже без имени сайта (фильтр или сбой)."],
  cert: ["danger", "Чужой сертификат", "Возможен перехват соединения. Проверьте дату и время на компьютере."],
  noref: ["warn", "Не определить", "Эталонные каналы не отвечают (см. ниже): различить подмену DNS и блокировку нельзя. Попробуйте из другой сети."],
  down: ["warn", "Не определить", "Нет ответа от DNS и от эталона."]
};
let BK = null, bkTimer = null, bkOut = "", bkSrvKey = "", bkRefKey = "";
try { $("#bkSites").value = localStorage.getItem("pingdns.sites") || BK_PRESET; } catch { $("#bkSites").value = BK_PRESET; }
function bkSites() { return $("#bkSites").value.split(/[\n,; ]+/).map(s => s.trim()).filter(Boolean); }
function renderBk() {
  if (!BK) return;
  const rs = BK.results || [], run = BK.running;
  $("#bkRun").disabled = run;
  $("#bkRun span").textContent = run ? "Проверяю…" : "Проверить";
  $("#bkState").textContent = BK.total ? (run ? (BK.stage === "ref" ? "Проверяю эталонные каналы…" : `${BK.done} из ${BK.total}`) : "Готово") + (BK.refInfo ? ` · эталон: ${BK.refInfo}` : "") : "";
  renderBkRef();
  $("#bkBar").style.width = BK.total ? Math.round(100 * BK.done / BK.total) + "%" : "0";
  $("#bkTable").hidden = !rs.length;
  $("#bkRows").innerHTML = rs.map(r => {
    if (r.status !== "done") return `<tr><td><b>${esc(r.domain)}</b></td><td colspan="4" class="muted">${r.status === "pending" ? "ожидает" : "проверяю…"}</td></tr>`;
    const v = BK_V[r.verdict] || ["", r.verdict, ""];
    const sys = (r.sysIps || []).slice(0, 2).join(", ") || r.sysErr || "нет ответа";
    const ref = (r.refIps || []).slice(0, 2).join(", ") || "—";
    const benign = r.tlsBenign && r.tlsBenign !== "—" ? `<div class="muted">с другим именем: ${esc(r.tlsBenign)}</div>` : "";
    const frag = r.verdict !== "sni" || !r.frag || r.frag === "—" ? "" : r.frag === "ok"
      ? `<div style="color:var(--ok,#20caaa)">Если разбить первый пакет TLS (${esc(r.fragHow)}), соединение проходит.</div>`
      : `<div>Разбиение первого пакета TLS не помогло (${esc(r.frag)}).</div>`;
    return `<tr><td><b>${esc(r.domain)}</b></td><td class="mono">${esc(sys)} → ${esc(ref)}</td><td class="mono">${esc(r.tcp)} / ${esc(r.tls)}${benign}</td><td><span class="badge ${v[0]}">${esc(v[1])}</span></td><td class="muted" title="${esc(r.detail)}">${esc(v[2])}${frag}</td></tr>`;
  }).join("");
  const done = rs.filter(r => r.status === "done");
  const cnt = f => done.filter(r => f(r.verdict)).length;
  const ok = cnt(v => v === "ok"), fix = cnt(v => v === "dns"), hard = cnt(v => v === "sni" || v === "ip" || v === "tls" || v === "cert"), unk = cnt(v => v === "noref" || v === "down");
  const sniN = done.filter(r => r.verdict === "sni").length, fragOk = done.filter(r => r.verdict === "sni" && r.frag === "ok").length;
  const box = $("#bkSummary");
  box.hidden = !done.length || run;
  if (!box.hidden) {
    box.className = "card dpi" + (hard || unk ? " warn" : "");
    box.innerHTML = `<h3>Открывается: ${ok} из ${done.length}</h3><div class="muted">` +
      [fix ? `Лечится шифрованным DNS: <b>${fix}</b>.` : "", hard ? `Смена DNS не поможет (блокировка по IP, SNI или TLS): <b>${hard}</b>. Для них нужен VPN или обход DPI.` : "", fragOk ? `Разбиение первого пакета TLS помогло для сайтов: <b>${fragOk}</b> из ${sniN} с блокировкой по SNI (это только проверка, PingDNS обход не включает).` : "", unk ? `Не удалось определить: <b>${unk}</b>.` : "", !fix && !hard && !unk ? "Блокировок не обнаружено." : ""].filter(Boolean).join(" ") + "</div>";
  }
  const bad = fix + hard;
  $("#bkBadge").hidden = !bad || run; $("#bkBadge").textContent = bad;
}
function renderBkRef() {
  const chs = (BK && BK.refChannels) || [], box = $("#bkRef");
  box.hidden = !chs.length;
  if (!chs.length) { bkRefKey = ""; return; }
  const ok = chs.filter(c => c.ok).length, key = String(chs.length) + ":" + ok;
  $("#bkRefSum").textContent = `· работает ${ok} из ${chs.length}`;
  $("#bkRefRows").innerHTML = (BK.refSummary ? `<tr><td colspan="3"><b>${esc(BK.refSummary)}</b></td></tr>` : "") + chs.map(c =>
    `<tr><td>${esc(c.label)}${c.noSni ? ' <span class="badge">без SNI</span>' : ""}</td><td class="mono"><span class="badge ${c.ok ? "ok" : "danger"}">${esc(c.tcp)} / ${esc(c.query)}</span></td><td class="muted">${esc(c.hint)}</td></tr>`).join("");
  if (key !== bkRefKey) { bkRefKey = key; box.open = ok === 0; }
}
async function fetchBk() {
  try { BK = await api("/api/diag"); renderBk(); } catch { }
  clearTimeout(bkTimer);
  if (BK && BK.running) bkTimer = setTimeout(fetchBk, 600);
}
function bkCandidates() {
  return (S?.results || []).filter(r => r.status === "done" && ((r.dotRes && r.dotRes.ok) || (r.dohRes && r.dohRes.ok))).sort((a, b) => (a.rank || 999) - (b.rank || 999)).slice(0, 6);
}
function renderBkSrv() {
  const c = bkCandidates(), key = c.map(r => r.id).join();
  if (key === bkSrvKey) return;
  bkSrvKey = key;
  $("#bkSrv").innerHTML = c.length ? c.map((r, i) => `<label class="check" style="margin:4px 0"><input type="checkbox" data-bksrv="${esc(r.id)}" ${i < 3 ? "checked" : ""}> <b>${esc(r.name)}</b> <span class="muted">${r.dotRes && r.dotRes.ok ? "DoT " : ""}${r.dohRes && r.dohRes.ok ? "DoH" : ""}</span></label>`).join("") + `<div class="muted">Роутер принимает до 8 записей. Показаны серверы, у которых DoH или DoT прошёл в вашей сети.</div>`
    : "Нет серверов с рабочим DoH/DoT: запустите тест на вкладке «Результаты» (с включённой проверкой DoT и DoH).";
}
function showScript(title, r) {
  bkOut = r.script;
  const b = $("#bkOut"); b.hidden = false;
  b.innerHTML = `<div class="row2"><h2 style="margin:0">${esc(title)} · записей: ${r.count}</h2><button class="btn" data-bk="copy-out">${svg("copy")}Копировать скрипт</button></div><pre>${esc(r.script)}</pre><h3 style="margin:10px 0 4px;font-size:13px">Прежде чем вставлять</h3><ul class="plain">${(r.notes || []).map(n => `<li>${esc(n)}</li>`).join("")}</ul>`;
  b.scrollIntoView({ behavior: "smooth", block: "nearest" });
}
const ROUTER_ADV = {
  public: "Роутер пересылает запросы на публичный DNS. Шифруется ли канал, этот тест не показывает: проверьте в «Профилях DNS» на роутере, что серверы заданы как DoH или DoT.",
  provider: "Роутер использует DNS провайдера. Включите на нём шифрованный DNS: скрипт ниже и «Игнорировать DNS от провайдера» в параметрах подключения.",
  other: "Адрес не опознан: это может быть DNS провайдера или любой другой сервер. Откройте «Профили DNS» на роутере и посмотрите, какие серверы заданы.",
  unknown: "Определить не удалось. Попробуйте ещё раз или посмотрите настройки DNS на роутере.",
  none: "Ваш компьютер обращается к DNS напрямую (не к роутеру). Проверку роутера можно пропустить."
};
async function bkAction(what) {
  try {
    if (what === "preset") { $("#bkSites").value = BK_PRESET; return; }
    if (what === "run") {
      const sites = bkSites();
      try { localStorage.setItem("pingdns.sites", $("#bkSites").value); } catch { }
      BK = await api("/api/diag/start", { domains: sites }); renderBk(); fetchBk(); return;
    }
    if (what === "router") {
      const btn = $("#bkRouterBtn"); btn.disabled = true; $("#bkRouter").textContent = "Проверяю…";
      try {
        const r = await api("/api/router/check", {});
        const sys = (S?.results || []).filter(x => x.system).map(x => x.name + " (" + x.id + ")").join(", ");
        const line = p => `<div class="kv"><span>${esc(p.name)}</span><span class="v">${esc((p.ips || []).join(", ") || p.err || "—")}${p.owner ? ` <span class="badge ok">${esc(p.owner)}</span>` : ""}${p.suspect ? ` <span class="badge warn" title="Адрес не принадлежит этому серверу">не его адрес</span>` : ""}</span></div>`;
        const sus = r.refs.filter(x => x.suspect).map(x => x.name);
        $("#bkRouter").className = "";
        $("#bkRouter").innerHTML = `<div class="muted">DNS вашей сети: ${esc(sys || "—")}</div>` + (r.routers.length ? `<h4 class="sub">Ответ роутера (адрес, с которого запрос дошёл до Akamai)</h4>${r.routers.map(line).join("")}` : "") +
          `<h4 class="sub">Для сравнения (обычный DNS по UDP с этого компьютера)</h4>${r.refs.map(line).join("")}` +
          (sus.length ? `<p class="muted">Ответили адреса, не принадлежащие серверам (${esc(sus.join(", "))}): по UDP такие запросы, похоже, перехватываются, и сравнивать с ними нельзя.</p>` : "") +
          `<p><b>${esc(r.detail)}</b></p><p class="muted">${esc(ROUTER_ADV[r.verdict] || "")}</p>`;
      } finally { btn.disabled = false; }
      return;
    }
    if (what === "script-dns") {
      const ids = $$("[data-bksrv]:checked").map(e => e.dataset.bksrv);
      return showScript("Шифрованный DNS для роутера", await api("/api/router/script", { kind: "dns", ids }));
    }
    if (what === "script-routes") {
      const doms = $("#bkDoms").value.split(/[\n,; ]+/).map(s => s.trim()).filter(Boolean);
      return showScript("Маршруты DNS через " + $("#bkIface").value.trim(), await api("/api/router/script", { kind: "routes", iface: $("#bkIface").value.trim(), domains: doms }));
    }
    if (what === "copy-out") return copy(bkOut);
  } catch (err) { toast(err.message.trim()); }
}
document.addEventListener("click", e => { const el = e.target.closest("[data-bk]"); if (el && !el.disabled) bkAction(el.dataset.bk); });

let timer;
async function tick() {
  clearTimeout(timer);
  try {
    S = await api("/api/state");
    if (pageVersion === null) {
      pageVersion = S.version;
      try {
        const upd = sessionStorage.getItem("pingdns.updated");
        if (upd) { sessionStorage.removeItem("pingdns.updated"); toast("Программа обновлена до версии " + upd); }
        $("#oAutoUpd").checked = localStorage.getItem("pingdns.autoUpdate") !== "0";
        if (!autoChecked && localStorage.getItem("pingdns.autoUpdate") !== "0") { autoChecked = true; checkUpdate(false); }
      } catch { }
    } else if (S.version !== pageVersion) { // программа перезапустилась в новой версии — подгружаем новый интерфейс
      try { sessionStorage.setItem("pingdns.updated", S.version); } catch { }
      location.reload();
      return;
    }
    render();
    if (view === "rules") fetchPx();
    if (view === "blocks") renderBkSrv();
  } catch { }
  timer = setTimeout(tick, S?.status === "running" ? 600 : 1500);
}
hydrate(document); loadOpts(); tick();
