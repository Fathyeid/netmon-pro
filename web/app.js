(() => {
"use strict";
const CFG = window.NETMON_CONFIG;
const sb = supabase.createClient(CFG.SUPABASE_URL, CFG.SUPABASE_ANON_KEY, { db: { schema: "netmon" }, auth: { persistSession: true, storageKey: "netmon-auth" } });
const S = { lang: localStorage.getItem("nm_lang") || "ar", role: null, user: null, devices: [], probes: [], alerts: [], settings: {}, stats: {}, period: "today", from: null, to: null,
  refresh: +(localStorage.getItem("nm_refresh") || 10), filter: { q: "", type: "", status: "", sort: "name" }, timer: null, lastAlertTs: null, authMode: "login" };
const t = k => (I18N[S.lang][k] ?? I18N.en[k] ?? k);
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = (v, d = 0) => v == null || isNaN(v) ? "-" : Number(v).toLocaleString(S.lang === "ar" ? "ar-EG" : "en-US", { maximumFractionDigits: d });
const dname = d => d.custom_name || d.hostname || d.ip;
const STC = { online: "#16a34a", offline: "#dc2626", unstable: "#ca8a04", unreachable: "#ea580c", unknown: "#6b7280" };
const isNew = d => d.is_new && d.status !== "offline";
const stKey = d => d.is_new && d.status !== "offline" && d.status !== "unstable" ? "new" : d.status;
const STCOL = k => k === "new" ? "#2563eb" : STC[k];
const badge = d => { const k = stKey(d); return `<span class="badge" style="--c:${STCOL(k)}">${esc(t("st_" + k))}</span>`; };
const dtype = x => t("t_" + (x || "unknown"));
const canAdmin = () => ["network_admin", "super_admin"].includes(S.role);
const canSupport = () => ["it_support", "network_admin", "super_admin"].includes(S.role);
const isSuper = () => S.role === "super_admin";
const fmtDur = s => { if (s == null) return "-"; s = Math.round(s); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60), x = s % 60; const p = []; if (d) p.push(d + t("d_short")); if (h) p.push(h + t("h_short")); if (m) p.push(m + t("m_short")); if (!d && !h) p.push(x + t("s_short")); return p.join(" "); };
const fmtT = v => v ? new Date(v).toLocaleString(S.lang === "ar" ? "ar-EG" : "en-GB", { hour12: false }) : "-";
const ago = v => v ? fmtDur((Date.now() - new Date(v)) / 1000) + " " + t("ago") : t("never_seen");
function toast(msg, kind) { const e = document.createElement("div"); e.className = "toast " + (kind || ""); e.textContent = msg; $("#toasts").appendChild(e); setTimeout(() => e.remove(), 6000); }
async function audit(a, tg, dt) { try { await sb.rpc("write_audit", { p_action: a, p_target: tg || null, p_detail: dt || null }); } catch (e) {} }
function setLang(l) { S.lang = l; localStorage.setItem("nm_lang", l); document.documentElement.lang = l; document.documentElement.dir = l === "ar" ? "rtl" : "ltr"; document.title = t("app"); }

// ---------- data
function range() {
  const now = new Date(), p = S.period;
  if (p === "custom" && S.from && S.to) return [new Date(S.from + "T00:00:00"), new Date(S.to + "T23:59:59")];
  const st = new Date(now); st.setHours(0, 0, 0, 0);
  if (p === "7") st.setDate(st.getDate() - 6); else if (p === "30") st.setDate(st.getDate() - 29); else if (p === "90") st.setDate(st.getDate() - 89);
  return [st, now];
}
async function load() {
  const [dv, pr, al, se] = await Promise.all([sb.from("devices").select("*").eq("monitored", true).limit(5000), sb.from("probes").select("id,name,last_seen,version,host,info,created_at"),
    sb.from("alerts").select("*").order("ts", { ascending: false }).limit(300), sb.from("settings").select("*")]);
  if (dv.error) throw dv.error;
  S.devices = dv.data; S.probes = pr.data || []; S.alerts = al.data || [];
  S.settings = Object.fromEntries((se.data || []).map(r => [r.key, r.value]));
  const [a, b] = range();
  const ps = await sb.rpc("period_stats", { p_from: a.toISOString(), p_to: b.toISOString() });
  S.stats = Object.fromEntries((ps.data || []).map(r => [r.device_id, r]));
  const fresh = S.alerts.filter(x => !x.ack_at && (!S.lastAlertTs || x.ts > S.lastAlertTs));
  if (S.lastAlertTs) fresh.forEach(x => toast(x.title, x.severity));
  if (S.alerts[0]) S.lastAlertTs = S.alerts[0].ts;
}
const probeAge = () => { const m = Math.max(0, ...S.probes.map(p => p.last_seen ? new Date(p.last_seen).getTime() : 0)); return m ? (Date.now() - m) / 1000 : null; };
function health() {
  const ds = S.devices; if (!ds.length) return null;
  const w = { online: 1, unstable: .6, unreachable: .3, unknown: .5, offline: 0 };
  let sum = 0, tot = 0;
  ds.forEach(d => { const wt = d.critical ? 3 : 1; sum += wt * (w[d.status] ?? .5); tot += wt; });
  return Math.round(100 * sum / tot);
}

// ---------- routing
const R = () => { const h = location.hash.replace(/^#\/?/, "") || "ipmap"; const [p, ...a] = h.split("/"); return { p, a }; };
let curDiag = null;
async function boot() {
  setLang(S.lang);
  const { data } = await sb.auth.getSession();
  if (!data.session) return renderAuth();
  S.user = data.session.user;
  const r = await sb.rpc("claim_profile");
  S.role = r.data || "pending";
  if (S.role === "pending" || S.role === "none") return renderPending();
  await refresh(true);
  clearInterval(S.timer); S.timer = setInterval(() => { if (!document.hidden && !document.querySelector("dialog[open], .modal, input:focus, textarea:focus, select:focus")) refresh(); }, S.refresh * 1000);
}
async function refresh(first) { try { await load(); render(); } catch (e) { $("#app").innerHTML = shell(`<div class="card err">${esc(t("error"))}: ${esc(e.message || e)}</div>`); } }
window.addEventListener("hashchange", () => S.user && S.role && !["pending", "none"].includes(S.role) && render());

function renderAuth() {
  const su = S.authMode === "signup";
  $("#app").innerHTML = `<div class="auth"><div class="card authcard"><div class="brand big">◉ ${t("app")}</div><p class="muted">${t("tagline")}</p>
  <form id="af"><label>${t("email")}<input type="email" id="em" required autocomplete="email"></label><label>${t("password")}<input type="password" id="pw" required minlength="6" autocomplete="${su ? "new" : "current"}-password"></label>
  <button class="btn primary" type="submit">${su ? t("signup") : t("login")}</button><div id="aerr" class="errtxt"></div></form>
  <a href="#" id="sw">${su ? t("have_account") : t("no_account")}</a><div><button class="btn ghost sm" id="lg">${t("language")}</button></div></div></div>`;
  $("#lg").onclick = () => { setLang(S.lang === "ar" ? "en" : "ar"); renderAuth(); };
  $("#sw").onclick = e => { e.preventDefault(); S.authMode = su ? "login" : "signup"; renderAuth(); };
  $("#af").onsubmit = async e => {
    e.preventDefault(); const em = $("#em").value.trim(), pw = $("#pw").value;
    let r = su ? await sb.auth.signUp({ email: em, password: pw }) : await sb.auth.signInWithPassword({ email: em, password: pw });
    if (su && !r.error && !r.data.session) r = await sb.auth.signInWithPassword({ email: em, password: pw });
    if (r.error) return $("#aerr").textContent = r.error.message;
    boot();
  };
}
function renderPending() {
  $("#app").innerHTML = `<div class="auth"><div class="card authcard"><div class="brand big">◉ ${t("app")}</div><h3>${t("pending_title")}</h3><p>${t("pending_text")}</p><p class="muted">${esc(S.user.email)}</p>
  <button class="btn" id="lo">${t("logout")}</button> <button class="btn ghost" id="rf">${t("refresh")}</button></div></div>`;
  $("#lo").onclick = async () => { await sb.auth.signOut(); boot(); }; $("#rf").onclick = boot;
}
const NAV = [["ipmap", "nav_ipmap"], ["dashboard", "nav_dashboard"], ["devices", "nav_devices"], ["aps", "nav_aps"], ["alerts", "nav_alerts"], ["topology", "nav_topology"], ["diag", "nav_diag"], ["reports", "nav_reports"], ["manage", "nav_manage"], ["settings", "nav_settings"], ["users", "nav_users"], ["audit", "nav_audit"]];
function shell(body) {
  const cur = R().p === "device" ? "devices" : R().p;
  const open = S.alerts.filter(a => !a.ack_at).length;
  return `<div class="layout"><aside><div class="brand">◉ ${t("app")}</div><nav>${NAV.filter(([k]) => (k !== "users" || isSuper()) && (k !== "audit" || canAdmin()) && (k !== "manage" || canAdmin()) && (k !== "settings" || canAdmin())).map(([k, l]) => `<a href="#/${k}" class="${cur === k ? "on" : ""}">${t(l)}${k === "alerts" && open ? `<b class="pill">${open}</b>` : ""}</a>`).join("")}</nav>
  <div class="side-foot"><div class="muted sm">${esc(S.user?.email || "")}<br>${t("r_" + S.role)}</div><button class="btn ghost sm" id="lg">${t("language")}</button> <button class="btn ghost sm" id="lo">${t("logout")}</button></div></aside><main>${body}</main></div>`;
}
function bindShell() {
  $("#lg")?.addEventListener("click", () => { setLang(S.lang === "ar" ? "en" : "ar"); render(); });
  $("#lo")?.addEventListener("click", async () => { await sb.auth.signOut(); clearInterval(S.timer); S.role = null; boot(); });
}
function probeBanner() {
  const a = probeAge();
  if (!S.probes.length || a == null) return `<div class="banner warn">${t("no_probe")}</div>`;
  if (a > 120) return `<div class="banner bad">${t("probe_stale")} (${t("probe_last")}: ${ago(new Date(Date.now() - a * 1000))})</div>`;
  return `<div class="banner ok">● ${t("probe_ok")} · ${t("probe_last")}: ${ago(new Date(Date.now() - a * 1000))}</div>`;
}
function periodBar() {
  return `<div class="pbar"><span>${t("period")}</span>${["today", "7", "30", "90", "custom"].map(p => `<button class="chip ${S.period === p ? "on" : ""}" data-p="${p}">${t(p === "today" ? "today" : p === "custom" ? "custom" : "d" + p)}</button>`).join("")}
  ${S.period === "custom" ? `<input type="date" id="pf" value="${S.from || ""}"><input type="date" id="pt" value="${S.to || ""}"><button class="btn sm" id="pa">${t("apply")}</button>` : ""}
  <span class="grow"></span><span class="muted sm">${t("refresh")}</span><select id="rfs">${[5, 10, 30, 60].map(x => `<option ${S.refresh === x ? "selected" : ""} value="${x}">${x}${t("seconds")}</option>`).join("")}</select></div>`;
}
function bindPeriod() {
  document.querySelectorAll(".pbar .chip").forEach(b => b.onclick = () => { S.period = b.dataset.p; if (S.period !== "custom") refresh(); else render(); });
  $("#pa")?.addEventListener("click", () => { S.from = $("#pf").value; S.to = $("#pt").value; if (S.from && S.to) refresh(); });
  $("#rfs")?.addEventListener("change", e => { S.refresh = +e.target.value; localStorage.setItem("nm_refresh", S.refresh); clearInterval(S.timer); S.timer = setInterval(() => { if (!document.hidden) refresh(); }, S.refresh * 1000); });
}
function render() {
  const { p, a } = R();
  const pages = { ipmap: pIpmap, dashboard: pDash, devices: pDevices, device: () => pDevice(a[0]), aps: pAps, alerts: pAlerts, topology: pTopo, diag: pDiag, reports: pReports, manage: pManage, settings: pSettings, users: pUsers, audit: pAudit };
  const f = pages[p] || pDash;
  const keep = window.scrollY;
  Promise.resolve(f()).then(html => { if (html == null) return; $("#app").innerHTML = shell(html); bindShell(); bindPeriod(); (window["bind_" + p] || (() => {}))(a[0]); window.scrollTo(0, keep); });
}

// ---------- charts
function lineChart(pts, { w = 640, h = 140, color = "#2563eb", unit = "", max: mx } = {}) {
  if (!pts.length) return `<div class="muted empty">${t("no_samples")}</div>`;
  const xs = pts.map(p => +new Date(p.x)), ys = pts.map(p => p.y);
  const x0 = Math.min(...xs), x1 = Math.max(...xs) || x0 + 1, ymax = mx ?? Math.max(1, ...ys) * 1.1;
  const X = v => 30 + (w - 40) * (x1 === x0 ? .5 : (v - x0) / (x1 - x0)), Y = v => h - 18 - (h - 30) * v / ymax;
  const d = pts.map((p, i) => `${i ? "L" : "M"}${X(+new Date(p.x)).toFixed(1)},${Y(p.y).toFixed(1)}`).join(" ");
  return `<svg viewBox="0 0 ${w} ${h}" class="chart"><line x1="30" y1="${h - 18}" x2="${w - 10}" y2="${h - 18}" class="ax"/><line x1="30" y1="6" x2="30" y2="${h - 18}" class="ax"/>
  <text x="2" y="14" class="tx">${num(ymax, 0)}${unit}</text><text x="2" y="${h - 18}" class="tx">0</text>
  <path d="${d}" fill="none" stroke="${color}" stroke-width="1.6"/><text x="30" y="${h - 4}" class="tx">${new Date(x0).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}</text><text x="${w - 50}" y="${h - 4}" class="tx">${new Date(x1).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}</text></svg>`;
}
function barChart(items, { w = 640, h = 140, color = "#dc2626" } = {}) {
  if (!items.length) return `<div class="muted empty">${t("no_data")}</div>`;
  const mx = Math.max(1, ...items.map(i => i.v)), bw = Math.min(40, (w - 40) / items.length - 4);
  return `<svg viewBox="0 0 ${w} ${h}" class="chart"><line x1="30" y1="${h - 18}" x2="${w - 10}" y2="${h - 18}" class="ax"/><text x="2" y="14" class="tx">${mx}</text>` + items.map((i, k) => { const x = 34 + k * (bw + 4), bh = (h - 34) * i.v / mx; return `<rect x="${x}" y="${h - 18 - bh}" width="${bw}" height="${bh}" fill="${color}" rx="2"><title>${esc(i.l)}: ${i.v}</title></rect><text x="${x}" y="${h - 4}" class="tx" font-size="8">${esc(i.l)}</text>`; }).join("") + `</svg>`;
}
function gauge(v) {
  const c = v == null ? "#9ca3af" : v >= 85 ? "#16a34a" : v >= 60 ? "#ca8a04" : "#dc2626", r = 52, L = Math.PI * r, off = L * (1 - (v || 0) / 100);
  return `<svg viewBox="0 0 130 80" class="gauge"><path d="M13,70 A52,52 0 0 1 117,70" fill="none" stroke="#e5e7eb" stroke-width="12" stroke-linecap="round"/><path d="M13,70 A52,52 0 0 1 117,70" fill="none" stroke="${c}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${L}" stroke-dashoffset="${off}"/><text x="65" y="66" text-anchor="middle" font-size="26" font-weight="700" fill="${c}">${v == null ? "-" : v}</text></svg>`;
}



// ---------- one-click scanner install
function wizard() {
  if (!isSuper()) return `<div class="card banner warn">${t("wz_need_super")}</div>`;
  const k = lastProbe && lastProbe.key;
  return `<div class="card wiz"><h3>${t("wz_title")}</h3><ol class="steps"><li>${t("wz_s1")}</li><li>${t("wz_s2")}</li><li>${t("wz_s3")}</li></ol>
  <button class="btn primary big" id="wzwin">⬇ ${t("wz_dl_win")}</button>
  ${k ? `<div class="muted sm" style="margin-top:10px">${t("wz_linux")}<br><code dir="ltr" id="lxcmd">curl -fsSL ${location.origin}/probe/install.sh | sudo bash -s -- ${esc(k)}</code> <button class="btn sm" id="wzcp">${t("wz_copy")}</button></div>` : `<button class="btn ghost sm" id="wzlx">${t("wz_linux_btn")}</button>`}
  <p class="muted sm">${t("wz_note")}</p></div>${androidCard()}`;
}
let andShow = false;
function androidCard() {
  const k = lastProbe && lastProbe.key;
  const cmd = k ? `curl -fsSL ${location.origin}/probe/install_termux.sh | bash -s -- ${k}` : "";
  return `<div class="card wiz"><h3>📱 ${t("an_title")}</h3><ol class="steps"><li>${t("an_s1")} <a href="https://f-droid.org/packages/com.termux/" target="_blank" rel="noopener">F-Droid: Termux</a></li><li>${t("an_s2")}</li><li>${t("an_s3")}</li></ol>
  ${andShow && k ? `<code dir="ltr" id="ancmd" class="cmd">${esc(cmd)}</code><div><button class="btn primary" id="ancp">${t("wz_copy")}</button></div>` : `<button class="btn primary big" id="wzand">${t("an_btn")}</button>`}
  <p class="muted sm">${t("an_note")}</p></div>`;
}
async function newProbe() {
  const r = await sb.rpc("register_probe", { p_name: "PC-" + Math.random().toString(36).slice(2, 6).toUpperCase() });
  if (r.error) { toast(r.error.message, "critical"); return null; }
  lastProbe = r.data; return r.data;
}
function batFor(key) {
  const cmd = `[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((irm '${location.origin}/probe/install.ps1' -UseBasicParsing))) -Key '${key}'`;
  const bat = ["@echo off", "title NetMon Pro scanner setup", "net session >nul 2>&1", "if %errorlevel% neq 0 (", "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"", "  exit /b", ")", "echo Installing NetMon scanner, please wait...", `powershell -NoProfile -ExecutionPolicy Bypass -Command "${cmd}"`, "echo.", `start "" "${location.origin}/#/ipmap"`, "echo Done. You can close this window.", "pause"].join("\r\n");
  return new Blob([bat], { type: "application/octet-stream" });
}
function bindWizard() {
  $("#wzwin")?.addEventListener("click", async () => { const p = lastProbe || await newProbe(); if (!p) return; dl(batFor(p.key), "NetMon-Scanner-Setup.bat"); audit("probe.download", "windows"); toast(t("wz_dl_ok")); });
  $("#wzand")?.addEventListener("click", async () => { const p = lastProbe || await newProbe(); if (!p) return; andShow = true; audit("probe.download", "android"); render(); });
  $("#ancp")?.addEventListener("click", async () => { const el = $("#ancmd"); try { await navigator.clipboard.writeText(el.textContent); toast(t("an_copied")); } catch (e) { const r = document.createRange(); r.selectNodeContents(el); getSelection().removeAllRanges(); getSelection().addRange(r); toast(t("an_selected")); } });
  $("#wzlx")?.addEventListener("click", async () => { if (await newProbe()) render(); });
  $("#wzcp")?.addEventListener("click", () => { navigator.clipboard?.writeText($("#lxcmd").textContent); toast(t("saved")); });
}

// ---------- problems + IP map
function probs(d) {
  const a = S.settings.alerts || {}, m = S.settings.monitoring || {}, st = S.stats[d.id] || {}, out = [];
  if (d.status === "offline") out.push({ sev: "bad", txt: t("pr_down") + (d.last_change ? " " + t("since") + " " + ago(d.last_change).replace(" " + t("ago"), "") : "") });
  else if (d.status === "unreachable") out.push({ sev: "warn", txt: t("pr_unreach") });
  else if (d.status === "unstable") out.push({ sev: "warn", txt: t("pr_unstable") });
  if (d.status !== "offline") {
    const lim = Math.min(a.loss_pct ?? 20, m.unstable_loss_pct ?? 10);
    if (d.loss_pct != null && d.loss_pct >= lim) out.push({ sev: "warn", txt: `${t("pr_loss")} ${num(d.loss_pct, 0)}%` });
    if (d.rtt_ms != null && d.rtt_ms > (m.rtt_warn_ms ?? 300)) out.push({ sev: "warn", txt: `${t("pr_slow")} ${num(d.rtt_ms, 0)} ms` });
  }
  if ((st.outage_count || 0) >= (a.flap_count ?? 4)) out.push({ sev: "warn", txt: `${t("pr_flap")} (${st.outage_count})` });
  return out;
}
const probHtml = d => { const p = probs(d); return p.length ? p.map(x => `<span class="prob ${x.sev}">⚠ ${esc(x.txt)}</span>`).join(" ") : `<span class="muted xs">-</span>`; };
let ipSel = null, lastProbe = null;
const cellInfo = (ip, devByIp, alive) => {
  const d = devByIp[ip];
  if (d) { const p = probs(d); const k = d.status === "online" && !p.length ? "up" : d.status === "offline" ? "down" : d.status === "unknown" ? "none" : d.status === "online" ? "warn" : "warn"; return { d, k, p }; }
  if (alive.has(ip)) return { d: null, k: "up", p: [] };
  return { d: null, k: "none", p: [] };
};
function pIpmap() {
  const info = S.probes.map(p => p.info && p.info.ipmap).filter(Boolean).sort((a, b) => (b.scanned_at || "").localeCompare(a.scanned_at || ""))[0];
  const m = S.settings.monitoring || {}, cur = (m.ranges || []).join(", ");
  const setBox = `<div class="card noprint"><h3>${t("ip_subnet")}</h3><form id="subf" class="toolbar"><input name="cidr" dir="ltr" placeholder="192.168.1.0/24" value="${esc(cur)}" style="min-width:220px" ${canAdmin() ? "" : "disabled"}><button class="btn primary" ${canAdmin() ? "" : "disabled"}>${t("save")}</button><button type="button" class="btn" id="subauto" ${canAdmin() ? "" : "disabled"}>${t("ip_auto")}</button></form><p class="muted sm">${t("ip_subnet_hint")}${info ? ` <b dir="ltr">${t("ip_now")}: ${esc(info.cidr)}${info.auto ? " (" + t("ip_auto_tag") + ")" : ""}</b>` : ""}</p></div>`;
  if (!info) return `${probeBanner()}<h2>${t("nav_ipmap")}</h2><div class="card empty">${S.probes.length ? t("ip_wait") : t("no_probe")}</div>${wizard()}${setBox}`;
  const base = info.cidr.split("/")[0].split(".").slice(0, 3).join("."), start = +info.cidr.split("/")[0].split(".")[3];
  const alive = new Set(info.alive || []), devByIp = {}; S.devices.forEach(d => devByIp[d.ip] = d);
  const cells = []; for (let i = 0; i < (info.span || 256) && start + i <= 254; i++) { const ip = `${base}.${start + i}`; cells.push({ ip, n: start + i, ...cellInfo(ip, devByIp, alive) }); }
  const cnt = { up: 0, down: 0, warn: 0, none: 0 }; cells.forEach(c => cnt[c.k]++);
  const withProb = cells.filter(c => c.d && (c.p.length || c.k === "down"));
  const sel = cells.find(c => c.ip === ipSel);
  const grid = cells.map(c => `<button class="cell ${c.k} ${c.ip === ipSel ? "sel" : ""}" data-ip="${c.ip}" title="${esc(c.ip + (c.d ? " " + dname(c.d) : ""))}"><span>${c.n}</span>${c.p.length || c.k === "down" ? '<i class="wm">⚠</i>' : ""}</button>`).join("");
  const detail = sel ? `<div class="card seld"><b dir="ltr">${esc(sel.ip)}</b> ${sel.d ? `${esc(dname(sel.d))} ${badge(sel.d)} <a href="#/device/${sel.d.id}">${t("details")}</a>` : sel.k === "up" ? `<span class="badge" style="--c:#16a34a">${t("st_online")}</span> <span class="muted">${t("ip_new_resp")}</span>` : `<span class="badge" style="--c:#6b7280">${t("ip_noans")}</span>`}<div>${sel.d ? probHtml(sel.d) : ""}</div>${sel.d ? `<div class="muted sm">${t("response")}: ${sel.d.rtt_ms != null && sel.d.status !== "offline" ? num(sel.d.rtt_ms, 1) + " ms" : "-"} · ${t("last_seen")}: ${ago(sel.d.last_seen)}</div>` : `<div class="muted sm">${t("ip_noans_hint")}</div>`}</div>` : `<p class="muted sm">${t("ip_click")}</p>`;
  const list = withProb.map(c => `<tr class="${c.d.status}"><td dir="ltr"><a href="#/device/${c.d.id}">${esc(c.ip)}</a></td><td>${esc(dname(c.d))}</td><td>${badge(c.d)}</td><td>${probHtml(c.d)}</td></tr>`).join("");
  return `${probeBanner()}<h2>${t("nav_ipmap")} <span class="muted sm" dir="ltr">${esc(info.cidr)}</span></h2>
  <div class="stats mini"><div class="stat sm" style="--c:#16a34a"><b>${cnt.up}</b><span>${t("ip_up")}</span></div><div class="stat sm" style="--c:#dc2626"><b>${cnt.down}</b><span>${t("ip_down")}</span></div><div class="stat sm" style="--c:#f59e0b"><b>${cnt.warn}</b><span>${t("ip_warn")}</span></div><div class="stat sm" style="--c:#9ca3af"><b>${cnt.none}</b><span>${t("ip_noans")}</span></div></div>
  <div class="card"><div class="legend"><span><i style="background:#16a34a"></i>${t("ip_up")}</span><span><i style="background:#dc2626"></i>${t("ip_down")}</span><span><i style="background:#f59e0b"></i>${t("ip_warn")}</span><span><i style="background:#d1d5db"></i>${t("ip_noans")}</span><span>⚠ = ${t("problems")}</span></div>
  <div class="ipgrid" dir="ltr">${grid}</div>${detail}<p class="muted sm">${t("ip_scan_at")}: ${fmtT(info.scanned_at)}. ${t("ip_limits")}</p></div>
  <div class="card"><h3>⚠ ${t("problems")} (${withProb.length})</h3><div class="tw"><table><thead><tr><th>IP</th><th>${t("device")}</th><th>${t("status")}</th><th>${t("problems")}</th></tr></thead><tbody>${list || `<tr><td colspan="4" class="muted">${t("ip_noprob")}</td></tr>`}</tbody></table></div></div>${setBox}`;
}
window.bind_ipmap = () => {
  bindWizard();
  document.querySelectorAll(".cell").forEach(b => b.onclick = () => { ipSel = b.dataset.ip; render(); });
  const save = async v => { const mv = { ...(S.settings.monitoring || {}), ranges: v }; const r = await sb.from("settings").upsert({ key: "monitoring", value: mv, updated_at: new Date().toISOString() }); if (r.error) return toast(r.error.message, "critical"); audit("settings.subnet", v.join(",") || "auto"); toast(t("ip_saved")); refresh(); };
  $("#subf")?.addEventListener("submit", e => { e.preventDefault(); const v = e.target.cidr.value.split(/[\s,]+/).filter(Boolean); if (v.some(x => !/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(x))) return toast("CIDR: 192.168.1.0/24", "critical"); save(v); });
  $("#subauto")?.addEventListener("click", () => save([]));
};

// ---------- pages
function counts() { const c = { online: 0, offline: 0, unstable: 0, unreachable: 0, unknown: 0, new: 0, ap: 0 }; S.devices.forEach(d => { c[d.status]++; if (isNew(d)) c.new++; if (d.dtype === "ap") c.ap++; }); return c; }
function pDash() {
  const c = counts(), h = health(), crit = S.alerts.filter(a => !a.ack_at && a.severity === "critical").length;
  const card = (l, v, col, href) => `<a class="stat" href="#/${href || "devices"}" style="--c:${col}"><b>${num(v)}</b><span>${l}</span></a>`;
  return `${probeBanner()}${periodBar()}<h2>${t("overview")}</h2>
  <div class="grid"><div class="card gcard">${gauge(h)}<div class="muted sm">${t("health")}</div><div class="hint">${t("health_hint")}</div></div>
  <div class="stats">${card(t("total"), S.devices.length, "#334155")}${card(t("online"), c.online, STC.online)}${card(t("offline"), c.offline, STC.offline)}${card(t("unstable"), c.unstable, STC.unstable)}${card(t("unreachable"), c.unreachable, STC.unreachable)}${card(t("unknown"), c.unknown, STC.unknown)}${card(t("is_new"), c.new, "#2563eb")}${card(t("aps"), c.ap, "#7c3aed", "aps")}${card(t("critical_alerts"), crit, "#dc2626", "alerts")}</div></div>
  ${S.devices.length ? deviceTable(true) : `<div class="card empty">${t("no_devices")}</div>`}<p class="muted sm">${t("demo_none")}</p>`;
}
function filtered() {
  const f = S.filter, q = f.q.toLowerCase();
  let ds = S.devices.filter(d => (!q || (dname(d) + " " + d.ip + " " + (d.mac || "")).toLowerCase().includes(q)) && (!f.type || d.dtype === f.type) && (!f.status || stKey(d) === f.status));
  const st = id => S.stats[id] || {};
  const cmp = { name: (a, b) => dname(a).localeCompare(dname(b)), ip: (a, b) => a.ip.split(".").reduce((x, y) => x * 256 + +y, 0) - b.ip.split(".").reduce((x, y) => x * 256 + +y, 0), failures: (a, b) => (st(b.id).outage_count || 0) - (st(a.id).outage_count || 0), downtime: (a, b) => (st(b.id).downtime_s || 0) - (st(a.id).downtime_s || 0) }[f.sort];
  return ds.sort(cmp);
}
function deviceTable(compact) {
  const f = S.filter, types = [...new Set(S.devices.map(d => d.dtype))];
  const rows = filtered().map(d => { const s = S.stats[d.id] || {}; return `<tr class="${d.status}"><td><a href="#/device/${d.id}">${esc(dname(d))}</a>${d.critical ? ` <span class="crit" title="${t("critical")}">★</span>` : ""}</td><td dir="ltr">${esc(d.ip)}</td><td class="hide-s" dir="ltr">${esc(d.mac || "-")}</td><td>${dtype(d.dtype)}</td><td>${badge(d)}${d.status === "unreachable" && d.parent_id ? `<div class="muted xs">${t("unreach_via")} ${esc(dname(S.devices.find(x => x.id === d.parent_id) || { ip: "?" }))}</div>` : ""}</td><td>${d.rtt_ms != null && d.status !== "offline" ? num(d.rtt_ms, 1) + " ms" : "-"}</td><td>${num(s.outage_count || 0)}</td><td class="hide-s">${fmtDur(s.downtime_s || 0)}</td><td>${probHtml(d)}</td><td class="hide-s">${ago(d.last_seen)}</td></tr>`; }).join("");
  return `<div class="card"><div class="toolbar"><h3>${t("live_table")}</h3><input id="fq" placeholder="${t("search")}" value="${esc(f.q)}"><select id="ft"><option value="">${t("all_types")}</option>${types.map(x => `<option value="${x}" ${f.type === x ? "selected" : ""}>${dtype(x)}</option>`).join("")}</select>
  <select id="fs"><option value="">${t("all_status")}</option>${["online", "offline", "unstable", "unreachable", "unknown", "new"].map(x => `<option value="${x}" ${f.status === x ? "selected" : ""}>${t("st_" + x)}</option>`).join("")}</select>
  <select id="fo">${["name", "ip", "failures", "downtime"].map(x => `<option value="${x}" ${f.sort === x ? "selected" : ""}>${t(x === "name" ? "sort_name" : x === "ip" ? "sort_ip" : x === "failures" ? "sort_failures" : "sort_downtime")}</option>`).join("")}</select></div>
  <div class="tw"><table><thead><tr><th>${t("device")}</th><th>${t("ip")}</th><th class="hide-s">${t("mac")}</th><th>${t("type")}</th><th>${t("status")}</th><th>${t("response")}</th><th>${t("failures")}</th><th class="hide-s">${t("downtime")}</th><th>${t("problems")}</th><th class="hide-s">${t("last_seen")}</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}
function bindTable() {
  const re = () => { const el = $("#fq"); const pos = el.selectionStart; render(); setTimeout(() => { const e2 = $("#fq"); if (e2) { e2.focus(); e2.setSelectionRange(pos, pos); } }, 30); };
  $("#fq")?.addEventListener("input", e => { S.filter.q = e.target.value; re(); });
  [["#ft", "type"], ["#fs", "status"], ["#fo", "sort"]].forEach(([s, k]) => $(s)?.addEventListener("change", e => { S.filter[k] = e.target.value; render(); }));
}
window.bind_dashboard = bindTable; window.bind_devices = bindTable;
function pDevices() { return `${probeBanner()}${periodBar()}<h2>${t("nav_devices")}</h2>${S.devices.length ? deviceTable() : `<div class="card empty">${t("no_devices")}</div>`}`; }

async function pDevice(id) {
  const d = S.devices.find(x => x.id === id); if (!d) return `<a href="#/devices">${t("back")}</a><div class="card empty">${t("no_data")}</div>`;
  const [a, b] = range(), s = S.stats[id] || {};
  const [oc, sm] = await Promise.all([sb.from("outages").select("*").eq("device_id", id).order("started_at", { ascending: false }).limit(200),
    sb.from("samples").select("ts,loss_pct,rtt_avg,ok,checks").eq("device_id", id).gte("ts", new Date(Math.max(+a, Date.now() - 14 * 864e5)).toISOString()).order("ts").limit(5000)]);
  const outs = (oc.data || []).filter(o => new Date(o.started_at) < b && new Date(o.ended_at || Date.now()) > a);
  const byDay = {}; outs.filter(o => o.kind === "confirmed").forEach(o => { const k = o.started_at.slice(5, 10); byDay[k] = (byDay[k] || 0) + 1; });
  const samples = sm.data || [], step = Math.max(1, Math.ceil(samples.length / 400)), sp = samples.filter((_, i) => i % step === 0);
  const edit = canSupport(), adm = canAdmin();
  const par = S.devices.filter(x => x.id !== id);
  const kv = (k, v) => `<div class="kv"><span>${k}</span><b>${v}</b></div>`;
  const snmp = d.snmp || {}, ap = d.ap;
  const ifs = (snmp.interfaces || []).map(i => `<tr><td>${esc(i.name)}</td><td>${esc(i.oper)}</td><td>${i.in_bps != null ? num(i.in_bps / 1000, 1) + " kbps" : "-"}</td><td>${i.out_bps != null ? num(i.out_bps / 1000, 1) + " kbps" : "-"}</td></tr>`).join("");
  return `<a href="#/devices">← ${t("back")}</a><div class="dhead"><h2>${esc(dname(d))} ${badge(d)}</h2></div>${periodBar()}
  <div class="grid2"><div class="card"><h3>${t("basic_info")}</h3>${kv(t("ip"), `<span dir="ltr">${esc(d.ip)}</span>`)}${kv(t("mac"), `<span dir="ltr">${esc(d.mac || "-")}</span>`)}${kv(t("hostname"), esc(d.hostname || "-"))}${kv(t("vendor"), esc(d.vendor || "-"))}${kv(t("type"), dtype(d.dtype))}${kv(t("first_seen"), fmtT(d.first_seen))}${kv(t("last_seen"), fmtT(d.last_seen))}${kv(t("current_status"), badge(d) + (d.last_change ? ` <span class="muted xs">${t("since")} ${fmtT(d.last_change)}</span>` : ""))}${kv(t("response"), d.rtt_ms != null && d.status !== "offline" ? num(d.rtt_ms, 1) + " ms" : "-")}${kv("Ports", esc((d.open_ports || []).join(", ") || "-"))}</div>
  <div class="card"><h3>${t("notes")}</h3><form id="df"><label>${t("custom_name")}<input name="custom_name" value="${esc(d.custom_name || "")}" ${adm ? "" : "disabled"}></label><label>${t("group")}<input name="group_name" value="${esc(d.group_name || "")}" ${adm ? "" : "disabled"}></label><label>${t("location")}<input name="location" value="${esc(d.location || "")}" ${adm ? "" : "disabled"}></label>
  <label>${t("type")}<select name="dtype" ${adm ? "" : "disabled"}>${["computer", "laptop", "server", "printer", "router", "switch", "ap", "camera", "nas", "iot", "phone", "network", "other", "unknown"].map(x => `<option value="${x}" ${d.dtype === x ? "selected" : ""}>${dtype(x)}</option>`).join("")}</select></label>
  <label>${t("parent")}<select name="parent_id" ${adm ? "" : "disabled"}><option value="">${t("none")}</option>${par.map(x => `<option value="${x.id}" ${d.parent_id === x.id ? "selected" : ""}>${esc(dname(x))} (${esc(x.ip)})</option>`).join("")}</select></label>
  <label class="row"><input type="checkbox" name="critical" ${d.critical ? "checked" : ""} ${adm ? "" : "disabled"}> ${t("critical")}</label>
  <label>${t("description")}<input name="description" value="${esc(d.description || "")}" ${edit ? "" : "disabled"}></label><label>${t("notes")}<textarea name="notes" rows="3" ${edit ? "" : "disabled"}>${esc(d.notes || "")}</textarea></label>
  ${edit ? `<button class="btn primary" type="submit">${t("save")}</button>` : ""}${adm ? ` <button class="btn danger" type="button" id="del">${t("remove_device")}</button>` : ""}</form></div></div>
  <div class="card"><h3>${t("stats_total_fail")} / ${t("period")}</h3><div class="stats mini">${[[t("stats_offline_events"), num(s.outage_count || 0)], [t("stats_total_down"), fmtDur(s.downtime_s || 0)], [t("stats_avg_down"), fmtDur(s.avg_downtime_s || 0)], [t("stats_last_fail"), fmtT(s.last_failure)], [t("stats_last_recovery"), fmtT(s.last_recovery)], [t("stats_availability"), s.availability_pct != null ? num(s.availability_pct, 2) + "%" : "-"], [t("stats_stability"), s.stability_pct != null ? num(s.stability_pct, 2) + "%" : "-"], [t("stats_loss"), s.loss_pct != null ? num(s.loss_pct, 2) + "%" : "-"], [t("stats_rtt_avg"), s.rtt_avg != null ? num(s.rtt_avg, 1) + " ms" : "-"], [t("stats_rtt_max"), s.rtt_max != null ? num(s.rtt_max, 1) + " ms" : "-"]].map(([k, v]) => `<div class="stat sm"><b>${v}</b><span>${k}</span></div>`).join("")}</div></div>
  <div class="grid2"><div class="card"><h3>${t("rtt_history")}</h3>${lineChart(sp.filter(x => x.rtt_avg != null).map(x => ({ x: x.ts, y: x.rtt_avg })), { unit: "ms" })}</div><div class="card"><h3>${t("loss_history")}</h3>${lineChart(sp.map(x => ({ x: x.ts, y: x.loss_pct })), { unit: "%", max: 100, color: "#dc2626" })}</div></div>
  <div class="card"><h3>${t("outages_over_time")}</h3>${barChart(Object.entries(byDay).sort().map(([l, v]) => ({ l, v })))}</div>
  ${Object.keys(snmp).length ? `<div class="card"><h3>${t("snmp_info")}</h3>${kv("sysName", esc(snmp.sysName || "-"))}${kv("sysDescr", esc(snmp.sysDescr || "-"))}${kv(t("ap_uptime"), snmp.uptime_s != null ? fmtDur(snmp.uptime_s) : "-")}${kv(t("cpu"), snmp.cpu_pct != null ? snmp.cpu_pct + "%" : t("na"))}${kv(t("memory"), snmp.mem_used_pct != null ? snmp.mem_used_pct + "%" : t("na"))}${ifs ? `<div class="tw"><table><thead><tr><th>${t("interfaces")}</th><th>${t("status")}</th><th>${t("in_bps")}</th><th>${t("out_bps")}</th></tr></thead><tbody>${ifs}</tbody></table></div>` : ""}</div>` : ""}
  ${ap ? `<div class="card"><h3>${t("ap_section")}</h3><pre>${esc(JSON.stringify(ap, null, 1))}</pre></div>` : ""}
  <div class="card"><h3>${t("failure_log")}</h3><div class="tw"><table><thead><tr><th>${t("started")}</th><th>${t("ended")}</th><th>${t("duration")}</th><th>${t("kind")}</th><th>IP</th></tr></thead><tbody>${outs.map(o => `<tr><td>${fmtT(o.started_at)}</td><td>${o.ended_at ? fmtT(o.ended_at) : `<b class="bad">${t("ongoing")}</b>`}</td><td>${fmtDur((new Date(o.ended_at || Date.now()) - new Date(o.started_at)) / 1000)}</td><td>${o.kind === "confirmed" ? t("confirmed") : t("unreach_kind")}</td><td dir="ltr">${esc(o.ip || "")}</td></tr>`).join("") || `<tr><td colspan="5" class="muted">${t("no_data")}</td></tr>`}</tbody></table></div></div>`;
}
window.bind_device = id => {
  const f = $("#df"); if (!f) return;
  f.onsubmit = async e => {
    e.preventDefault(); const fd = new FormData(f); let o = {};
    for (const [k, v] of fd.entries()) o[k] = v === "" ? null : v; o.critical = f.critical.checked; if (!canAdmin()) { o = { notes: o.notes, description: o.description }; }
    const r = await sb.from("devices").update(o).eq("id", id);
    if (r.error) return toast(r.error.message, "critical"); audit("device.update", id, o); toast(t("saved")); refresh();
  };
  $("#del")?.addEventListener("click", async () => { if (!confirm(t("confirm_delete"))) return; const r = await sb.from("devices").delete().eq("id", id); if (r.error) return toast(r.error.message, "critical"); audit("device.delete", id); location.hash = "#/devices"; });
};

function pAps() {
  const aps = S.devices.filter(d => d.dtype === "ap");
  return `${probeBanner()}${periodBar()}<h2>${t("ap_section")}</h2><div class="card"><div class="tw"><table><thead><tr><th>${t("ap_name")}</th><th>${t("ip")}</th><th>${t("status")}</th><th>${t("ap_clients")}</th><th>${t("ap_signal")}</th><th>${t("ap_uptime")}</th><th>${t("ap_outages")}</th><th>${t("ap_last_fault")}</th></tr></thead><tbody>${aps.map(d => { const s = S.stats[d.id] || {}, ap = d.ap || {}, sn = d.snmp || {}; return `<tr><td><a href="#/device/${d.id}">${esc(dname(d))}</a></td><td dir="ltr">${esc(d.ip)}</td><td>${badge(d)}</td><td>${ap.clients ?? t("na")}</td><td>${ap.signal ?? t("na")}</td><td>${sn.uptime_s != null ? fmtDur(sn.uptime_s) : t("na")}</td><td>${num(s.outage_count || 0)}</td><td>${fmtT(s.last_failure)}</td></tr>`; }).join("") || `<tr><td colspan="8" class="muted">${t("no_data")}</td></tr>`}</tbody></table></div><p class="muted sm">${t("na_hint")}</p></div>`;
}
function pAlerts() {
  const al = S.alerts;
  return `<h2>${t("alerts")}</h2><div class="card"><div class="toolbar"><span class="grow"></span>${canSupport() ? `<button class="btn" id="ackall">${t("ack_all")}</button>` : ""}</div><div class="tw"><table><thead><tr><th>${t("time")}</th><th>${t("severity")}</th><th>${t("message")}</th><th></th></tr></thead><tbody>${al.map(a => `<tr class="${a.ack_at ? "acked" : ""}"><td>${fmtT(a.ts)}</td><td><span class="badge" style="--c:${{ critical: "#dc2626", warning: "#ca8a04", info: "#2563eb" }[a.severity]}">${t(a.severity === "critical" ? "critical_sev" : a.severity)}</span></td><td><b>${esc(a.title)}</b><div class="muted xs">${esc(a.message || "")}</div></td><td>${a.ack_at ? `<span class="muted xs">${t("acked")}</span>` : canSupport() ? `<button class="btn sm" data-ack="${a.id}">${t("ack")}</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">${t("no_alerts")}</td></tr>`}</tbody></table></div></div>`;
}
window.bind_alerts = () => {
  document.querySelectorAll("[data-ack]").forEach(b => b.onclick = async () => { await sb.from("alerts").update({ ack_at: new Date().toISOString(), ack_by: S.user.email }).eq("id", b.dataset.ack); refresh(); });
  $("#ackall")?.addEventListener("click", async () => { await sb.from("alerts").update({ ack_at: new Date().toISOString(), ack_by: S.user.email }).is("ack_at", null); audit("alerts.ack_all"); refresh(); });
};

function pTopo() {
  const ds = S.devices; if (!ds.length) return `<h2>${t("topology")}</h2><div class="card empty">${t("no_devices")}</div>`;
  const kids = {}; ds.forEach(d => { const p = ds.find(x => x.id === d.parent_id) ? d.parent_id : "root"; (kids[p] = kids[p] || []).push(d); });
  const lvl = {}, pos = {}; let maxL = 0; const cols = {};
  (function walk(pid, l, seen) { (kids[pid] || []).sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true })).forEach(d => { if (seen.has(d.id)) return; seen.add(d.id); lvl[d.id] = l; maxL = Math.max(maxL, l); cols[l] = (cols[l] || 0) + 1; pos[d.id] = cols[l] - 1; walk(d.id, l + 1, seen); }); })("root", 0, new Set());
  const W = Math.max(700, Math.max(...Object.values(cols)) * 120), H = (maxL + 1) * 100 + 30;
  const xy = d => { const n = cols[lvl[d.id]]; return [(W / (n + 1)) * (pos[d.id] + 1), 40 + lvl[d.id] * 100]; };
  const vis = ds.filter(d => lvl[d.id] != null);
  const edges = vis.filter(d => ds.find(x => x.id === d.parent_id) && lvl[d.parent_id] != null).map(d => { const [x1, y1] = xy(ds.find(x => x.id === d.parent_id)), [x2, y2] = xy(d); return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${d.status === "unreachable" ? "#ea580c" : "#cbd5e1"}" stroke-width="2" ${d.status === "unreachable" ? 'stroke-dasharray="5 4"' : ""}/>`; }).join("");
  const nodes = vis.map(d => { const [x, y] = xy(d), k = stKey(d); return `<a href="#/device/${d.id}"><g><circle cx="${x}" cy="${y}" r="16" fill="${STCOL(k)}" ${d.status === "unreachable" ? 'fill-opacity=".45" stroke="#ea580c" stroke-dasharray="3 2" stroke-width="2"' : ""}/><text x="${x}" y="${y + 4}" text-anchor="middle" font-size="9" fill="#fff" font-weight="700">${esc((d.dtype || "?").slice(0, 3).toUpperCase())}</text><text x="${x}" y="${y + 30}" text-anchor="middle" font-size="10" fill="#334155">${esc(dname(d).slice(0, 16))}</text></g></a>`; }).join("");
  return `<h2>${t("topology")}</h2><div class="card"><p class="muted sm">${t("topo_hint")}</p><div class="legend">${["online", "offline", "unstable", "unreachable", "unknown", "new"].map(k => `<span><i style="background:${STCOL(k)}"></i>${t("st_" + k)}</span>`).join("")}</div><div class="tw"><svg viewBox="0 0 ${W} ${H}" style="min-width:${Math.min(W, 900)}px;width:100%">${edges}${nodes}</svg></div></div>`;
}

async function pDiag() {
  const { data } = await sb.from("commands").select("*").order("created_at", { ascending: false }).limit(15);
  const kinds = ["ping", "traceroute", "dns", "port", "tcp", "arp", "loss", "snmp"];
  return `<h2>${t("diag")}</h2><div class="card"><p class="muted sm">${t("diag_hint")}</p>${canSupport() ? `<form id="cf" class="toolbar"><select name="device" required><option value="">${t("pick_device")}</option>${S.devices.map(d => `<option value="${d.id}" ${R().a[0] === d.id ? "selected" : ""}>${esc(dname(d))} (${esc(d.ip)})</option>`).join("")}</select><select name="kind">${kinds.map(k => `<option value="${k}">${t(k)}</option>`).join("")}</select><input name="host" placeholder="${t("host")}"><input name="port" type="number" placeholder="${t("port_no")}" style="width:90px"><button class="btn primary">${t("run")}</button></form>` : ""}
  <div class="tw"><table><thead><tr><th>${t("time")}</th><th>${t("device")}</th><th>${t("diag")}</th><th>${t("status")}</th><th>${t("result")}</th></tr></thead><tbody>${(data || []).map(c => { const d = S.devices.find(x => x.id === c.device_id); return `<tr><td>${fmtT(c.created_at)}</td><td>${esc(d ? dname(d) : "-")}</td><td>${t(c.kind)}</td><td>${esc(c.status)}</td><td><pre>${esc(c.result?.text || (c.status === "pending" || c.status === "running" ? t("running") : ""))}</pre></td></tr>`; }).join("") || `<tr><td colspan="5" class="muted">${t("no_data")}</td></tr>`}</tbody></table></div></div>`;
}
window.bind_diag = () => { $("#cf")?.addEventListener("submit", async e => { e.preventDefault(); const f = e.target, p = {}; if (f.host.value) p.host = f.host.value; if (f.port.value) p.port = +f.port.value;
  const r = await sb.from("commands").insert({ device_id: f.device.value, kind: f.kind.value, params: p, created_by: S.user.email }); if (r.error) return toast(r.error.message, "critical"); audit("diag." + f.kind.value, f.device.value); toast(t("running")); refresh(); }); };

// ---------- reports
const REPORTS = ["report_all", "report_down", "report_aps", "report_top", "report_downtime", "report_stability", "report_new", "report_daily", "report_monthly", "report_avail"];
let curReport = "report_all";
function reportData() {
  const rows = S.devices.map(d => ({ d, s: S.stats[d.id] || {} }));
  const base = ({ d, s }) => ({ [t("device")]: dname(d), IP: d.ip, MAC: d.mac || "", [t("type")]: dtype(d.dtype), [t("status")]: t("st_" + stKey(d)), [t("failures")]: s.outage_count || 0, [t("downtime")]: Math.round(s.downtime_s || 0), [t("stats_availability") + " %"]: s.availability_pct != null ? +s.availability_pct.toFixed(2) : "", [t("stats_stability") + " %"]: s.stability_pct != null ? +s.stability_pct.toFixed(2) : "", [t("stats_loss") + " %"]: s.loss_pct != null ? +s.loss_pct.toFixed(2) : "", [t("stats_rtt_avg") + " ms"]: s.rtt_avg != null ? +s.rtt_avg.toFixed(1) : "" });
  let r = rows;
  if (curReport === "report_down") r = rows.filter(x => x.d.status === "offline"); else if (curReport === "report_aps") r = rows.filter(x => x.d.dtype === "ap"); else if (curReport === "report_new") r = rows.filter(x => isNew(x.d));
  else if (curReport === "report_top") r = [...rows].sort((a, b) => (b.s.outage_count || 0) - (a.s.outage_count || 0)).slice(0, 20);
  else if (curReport === "report_downtime") r = [...rows].sort((a, b) => (b.s.downtime_s || 0) - (a.s.downtime_s || 0));
  else if (curReport === "report_stability") r = [...rows].sort((a, b) => (a.s.stability_pct ?? 101) - (b.s.stability_pct ?? 101));
  return r.map(base);
}
async function pReports() {
  const sc = await sb.from("report_schedules").select("*").order("name");
  const rows = reportData(), cols = rows[0] ? Object.keys(rows[0]) : [];
  let extra = "";
  if (curReport === "report_daily" || curReport === "report_monthly" || curReport === "report_avail") {
    const [a, b] = range(); const days = curReport === "report_monthly" ? 365 : 90; const from = new Date(Math.max(+a, Date.now() - days * 864e5));
    const o = await sb.from("outages").select("started_at,kind").eq("kind", "confirmed").gte("started_at", from.toISOString()).limit(10000);
    const m = {}; (o.data || []).forEach(x => { const k = x.started_at.slice(0, curReport === "report_monthly" ? 7 : 10); m[k] = (m[k] || 0) + 1; });
    if (curReport === "report_avail") { const tot = S.devices.map(d => S.stats[d.id]).filter(s => s && s.checks > 0); const c = tot.reduce((x, s) => x + +s.checks, 0), k = tot.reduce((x, s) => x + +s.ok, 0); extra = `<div class="stat"><b>${c ? num(100 * k / c, 2) + "%" : "-"}</b><span>${t("report_avail")}</span></div>`; }
    else extra = barChart(Object.entries(m).sort().map(([l, v]) => ({ l: l.slice(-5), v })));
    window._extraRows = Object.entries(m).sort().map(([k, v]) => ({ [t("time")]: k, [t("failures")]: v }));
  } else window._extraRows = null;
  return `${periodBar()}<h2>${t("reports")}</h2><div class="card"><div class="toolbar"><select id="rsel">${REPORTS.map(r => `<option value="${r}" ${curReport === r ? "selected" : ""}>${t(r)}</option>`).join("")}</select><span class="grow"></span><button class="btn" id="xcsv">${t("export_csv")}</button><button class="btn" id="xxls">${t("export_xlsx")}</button><button class="btn" id="xpdf">${t("export_pdf")}</button></div>
  <div id="rbody">${extra}${!window._extraRows || curReport === "report_avail" ? `<div class="tw"><table><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${rows.map(r => `<tr>${cols.map(c => `<td>${esc(r[c])}</td>`).join("")}</tr>`).join("") || `<tr><td class="muted">${t("no_data")}</td></tr>`}</tbody></table></div>` : ""}</div></div>
  <div class="card noprint"><h3>${t("schedule")}</h3><p class="muted sm">${t("sched_hint")}</p><div class="tw"><table><thead><tr><th>${t("reports")}</th><th>${t("frequency")}</th><th>${t("recipients")}</th><th>${t("last_sent")}</th><th></th></tr></thead><tbody>${(sc.data || []).map(x => `<tr><td>${esc(t(x.report))}</td><td>${t(x.frequency)}</td><td dir="ltr">${esc(x.recipients)}</td><td>${x.last_sent ? fmtT(x.last_sent) : t("never")}</td><td>${canAdmin() ? `<button class="btn sm danger" data-rs="${x.id}">${t("delete")}</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="5" class="muted">${t("no_data")}</td></tr>`}</tbody></table></div>
  ${canAdmin() ? `<form id="sf" class="toolbar"><select name="report">${REPORTS.slice(0, 7).map(r => `<option value="${r}">${t(r)}</option>`).join("")}</select><select name="frequency">${["daily", "weekly", "monthly"].map(f => `<option value="${f}">${t(f)}</option>`).join("")}</select><input name="recipients" type="text" placeholder="${t("recipients")}" required><button class="btn primary">${t("sched_add")}</button></form>` : ""}</div>`;
}
function exportRows() { return (window._extraRows && curReport !== "report_avail") ? window._extraRows : reportData(); }
window.bind_reports = () => {
  $("#rsel").onchange = e => { curReport = e.target.value; render(); };
  $("#xcsv").onclick = () => { const r = exportRows(); if (!r.length) return toast(t("no_data")); const ws = XLSX.utils.json_to_sheet(r); const blob = new Blob(["\ufeff" + XLSX.utils.sheet_to_csv(ws)], { type: "text/csv;charset=utf-8" }); dl(blob, curReport + ".csv"); audit("report.export", curReport, { fmt: "csv" }); };
  $("#xxls").onclick = () => { const r = exportRows(); if (!r.length) return toast(t("no_data")); const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(r), "report"); XLSX.writeFile(wb, curReport + ".xlsx"); audit("report.export", curReport, { fmt: "xlsx" }); };
  $("#xpdf").onclick = () => { audit("report.export", curReport, { fmt: "pdf" }); window.print(); };
  document.querySelectorAll("[data-rs]").forEach(b => b.onclick = async () => { await sb.from("report_schedules").delete().eq("id", b.dataset.rs); audit("schedule.delete", b.dataset.rs); render(); });
  $("#sf")?.addEventListener("submit", async e => { e.preventDefault(); const f = e.target; const r = await sb.from("report_schedules").insert({ name: t(f.report.value), report: f.report.value, frequency: f.frequency.value, recipients: f.recipients.value, created_by: S.user.email }); if (r.error) return toast(r.error.message, "critical"); audit("schedule.add", f.report.value); render(); });
};
function dl(blob, name) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }

// ---------- management
function pManage() {
  const groups = [...new Set(S.devices.map(d => d.group_name).filter(Boolean))];
  const nw = S.devices.filter(isNew);
  return `<h2>${t("manage")}</h2><div class="grid2"><div class="card"><h3>${t("add_device")}</h3><form id="mf"><label>${t("ip")}<input name="ip" required pattern="^(\\d{1,3}\\.){3}\\d{1,3}$" dir="ltr"></label><label>${t("custom_name")}<input name="custom_name"></label><label>${t("mac")}<input name="mac" dir="ltr"></label><label>${t("type")}<select name="dtype">${["computer", "laptop", "server", "printer", "router", "switch", "ap", "camera", "nas", "iot", "phone", "network", "other"].map(x => `<option value="${x}">${dtype(x)}</option>`).join("")}</select></label><label>${t("group")}<input name="group_name" list="gl"></label><datalist id="gl">${groups.map(g => `<option value="${esc(g)}">`).join("")}</datalist><label>${t("location")}<input name="location"></label><label class="row"><input type="checkbox" name="critical"> ${t("critical")}</label><button class="btn primary">${t("add")}</button></form></div>
  <div class="card"><h3>${t("import_xlsx")}</h3><p class="muted sm">${t("import_hint")}</p><input type="file" id="imp" accept=".xlsx,.xls,.csv"><div id="impres"></div><hr><button class="btn" id="expl">${t("export_list")}</button></div></div>
  ${nw.length ? `<div class="card"><h3>${t("new_devices")} (${nw.length})</h3><div class="tw"><table><tbody>${nw.map(d => `<tr><td><a href="#/device/${d.id}">${esc(dname(d))}</a></td><td dir="ltr">${esc(d.ip)}</td><td>${esc(d.vendor || "")}</td><td><button class="btn sm" data-rev="${d.id}">${t("ack_new")}</button></td></tr>`).join("")}</tbody></table></div></div>` : ""}
  <div class="card"><h3>${t("groups")}</h3>${groups.map(g => `<span class="chip">${esc(g)} (${S.devices.filter(d => d.group_name === g).length})</span>`).join(" ") || `<span class="muted">${t("no_data")}</span>`}</div>`;
}
window.bind_manage = () => {
  $("#mf").onsubmit = async e => { e.preventDefault(); const f = e.target, o = { id: crypto.randomUUID(), origin: "manual", ip: f.ip.value.trim(), custom_name: f.custom_name.value || null, mac: f.mac.value || null, dtype: f.dtype.value, group_name: f.group_name.value || null, location: f.location.value || null, critical: f.critical.checked, status: "unknown", is_new: false };
    const r = await sb.from("devices").insert(o); if (r.error) return toast(r.error.message, "critical"); audit("device.add", o.ip); toast(t("saved")); f.reset(); refresh(); };
  $("#imp").onchange = async e => { const file = e.target.files[0]; if (!file) return; const wb = XLSX.read(await file.arrayBuffer()), rows = XLSX.utils.sheet_to_json(wb.Sheets[wb.SheetNames[0]]); let ok = 0, bad = 0;
    for (const r0 of rows) { const r = Object.fromEntries(Object.entries(r0).map(([k, v]) => [k.toLowerCase().trim(), v])); const ip = String(r.ip || "").trim(); if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) { bad++; continue; }
      const ex = S.devices.find(d => d.ip === ip); const o = { custom_name: r.name || null, mac: r.mac || null, group_name: r.group || null, location: r.location || null, critical: /^(yes|true|1|y|نعم)$/i.test(String(r.critical || "")) };
      if (r.type) o.dtype = String(r.type).toLowerCase();
      const q = ex ? await sb.from("devices").update(o).eq("id", ex.id) : await sb.from("devices").insert({ id: crypto.randomUUID(), origin: "import", ip, status: "unknown", is_new: false, dtype: "unknown", ...o });
      q.error ? bad++ : ok++; }
    $("#impres").innerHTML = `<p>${t("imported")}: ${ok} / ${rows.length}${bad ? ` (${bad} ✗)` : ""}</p>`; audit("device.import", file.name, { ok, bad }); refresh(); };
  $("#expl").onclick = () => { const r = S.devices.map(d => ({ ip: d.ip, name: d.custom_name || d.hostname || "", mac: d.mac || "", type: d.dtype, group: d.group_name || "", location: d.location || "", critical: d.critical ? "yes" : "no" })); const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(r), "devices"); XLSX.writeFile(wb, "devices.xlsx"); audit("device.export"); };
  document.querySelectorAll("[data-rev]").forEach(b => b.onclick = async () => { await sb.from("devices").update({ is_new: false }).eq("id", b.dataset.rev); audit("device.review", b.dataset.rev); refresh(); });
};

// ---------- settings / users / audit
function pSettings() {
  const m = S.settings.monitoring || {}, a = S.settings.alerts || {};
  const n = (k, v, l) => `<label>${l}<input type="number" name="${k}" value="${v ?? ""}"></label>`;
  const ck = (k, v, l) => `<label class="row"><input type="checkbox" name="${k}" ${v ? "checked" : ""}> ${l}</label>`;
  return `<h2>${t("settings")}</h2>${wizard()}<div class="card"><h3>${t("probes")}</h3><div class="tw"><table><thead><tr><th>${t("probe_name")}</th><th>${t("host_l")}</th><th>${t("version")}</th><th>${t("last_report")}</th></tr></thead><tbody>${S.probes.map(p => `<tr><td>${esc(p.name)}</td><td>${esc(p.host || "-")}</td><td>${esc(p.version || "-")}</td><td>${p.last_seen ? ago(p.last_seen) : t("never_seen")}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">${t("no_probe")}</td></tr>`}</tbody></table></div>
  ${lastProbe ? `<div class="banner ok">${t("probe_created")}<br><code dir="ltr">${esc(lastProbe.key)}</code><br><button class="btn primary" id="dlcfg">${t("download_cfg")}</button></div>` : ""}
  ${isSuper() ? `<form id="pf2" class="toolbar"><input name="name" placeholder="${t("probe_name")}" required><button class="btn primary">${t("add_probe")}</button></form>` : ""}<p class="muted sm">${t("install_steps")}</p></div>
  <form id="setf"><div class="grid2"><div class="card"><h3>${t("monitoring")}</h3>${n("interval_s", m.interval_s, t("interval"))}${n("timeout_ms", m.timeout_ms, t("timeout"))}${n("retries", m.retries, t("retries"))}${n("confirm_fails", m.confirm_fails, t("confirm_fails"))}${n("unstable_loss_pct", m.unstable_loss_pct, t("unstable_loss"))}${n("rtt_warn_ms", m.rtt_warn_ms, t("rtt_warn"))}${ck("auto_discover", m.auto_discover, t("auto_disc"))}${n("discovery_interval_min", m.discovery_interval_min, t("disc_every"))}<label>${t("ranges")}<textarea name="ranges" rows="3" dir="ltr">${esc((m.ranges || []).join("\n"))}</textarea></label></div>
  <div class="card"><h3>${t("alert_rules")}</h3>${ck("on_down", a.on_down, t("on_down"))}${ck("on_up", a.on_up, t("on_up"))}${ck("on_new", a.on_new, t("on_new"))}${ck("on_ap_down", a.on_ap_down, t("on_ap_down"))}${n("loss_pct", a.loss_pct, t("loss_thr"))}${n("rtt_ms", a.rtt_ms, t("rtt_thr"))}${n("flap_count", a.flap_count, t("flap_cnt"))}${n("flap_window_min", a.flap_window_min, t("flap_win"))}${n("group_down", a.group_down, t("group_down"))}${ck("only_critical_external", a.only_critical_external, t("only_crit_ext"))}<label>${t("telegram_chat")}<input name="telegram_chat_id" value="${esc(a.telegram_chat_id || "")}" dir="ltr"></label><label>${t("email_to")}<input name="email_to" value="${esc(a.email_to || "")}" dir="ltr"></label><p class="muted sm">${t("secrets_hint")}</p></div></div><button class="btn primary">${t("save")}</button></form>`;
}
window.bind_settings = () => {
  bindWizard();
  $("#pf2")?.addEventListener("submit", async e => { e.preventDefault(); const r = await sb.rpc("register_probe", { p_name: e.target.name.value }); if (r.error) return toast(r.error.message, "critical"); lastProbe = r.data; render(); });
  $("#dlcfg")?.addEventListener("click", () => { const cfg = { supabase_url: CFG.SUPABASE_URL, supabase_anon_key: CFG.SUPABASE_ANON_KEY, probe_key: lastProbe.key, schema: "netmon" }; dl(new Blob([JSON.stringify(cfg, null, 2)], { type: "application/json" }), "config.json"); });
  $("#setf").onsubmit = async e => { e.preventDefault(); const f = e.target, g = (k, c) => c ? f[k].checked : (f[k].value === "" ? null : +f[k].value);
    const m = { interval_s: g("interval_s"), timeout_ms: g("timeout_ms"), retries: g("retries"), confirm_fails: g("confirm_fails"), unstable_loss_pct: g("unstable_loss_pct"), rtt_warn_ms: g("rtt_warn_ms"), auto_discover: g("auto_discover", 1), discovery_interval_min: g("discovery_interval_min"), ranges: f.ranges.value.split(/\s+/).filter(Boolean) };
    const a = { on_down: g("on_down", 1), on_up: g("on_up", 1), on_new: g("on_new", 1), on_ap_down: g("on_ap_down", 1), loss_pct: g("loss_pct"), rtt_ms: g("rtt_ms"), flap_count: g("flap_count"), flap_window_min: g("flap_window_min"), group_down: g("group_down"), only_critical_external: g("only_critical_external", 1), telegram_chat_id: f.telegram_chat_id.value, email_to: f.email_to.value };
    if (m.confirm_fails < 2) return toast("confirm_fails >= 2", "critical");
    const r = await sb.from("settings").upsert([{ key: "monitoring", value: m, updated_at: new Date().toISOString() }, { key: "alerts", value: a, updated_at: new Date().toISOString() }]);
    if (r.error) return toast(r.error.message, "critical"); audit("settings.update", "monitoring+alerts"); toast(t("saved")); refresh(); };
};
async function pUsers() {
  const { data } = await sb.from("profiles").select("*").order("created_at");
  return `<h2>${t("users")}</h2><div class="card"><p class="muted sm">${t("users_hint")}</p><div class="tw"><table><thead><tr><th>${t("email")}</th><th>${t("role")}</th><th></th></tr></thead><tbody>${(data || []).map(u => `<tr><td dir="ltr">${esc(u.email)}</td><td><select data-u="${u.user_id}" ${u.user_id === S.user.id ? "disabled" : ""}>${["pending", "viewer", "it_support", "network_admin", "super_admin"].map(r => `<option value="${r}" ${u.role === r ? "selected" : ""}>${t("r_" + r)}</option>`).join("")}</select></td><td>${u.user_id !== S.user.id ? `<button class="btn sm danger" data-du="${u.user_id}">${t("delete")}</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`;
}
window.bind_users = () => {
  document.querySelectorAll("[data-u]").forEach(s => s.onchange = async () => { const r = await sb.from("profiles").update({ role: s.value }).eq("user_id", s.dataset.u); if (r.error) return toast(r.error.message, "critical"); audit("user.role", s.dataset.u, { role: s.value }); toast(t("saved")); });
  document.querySelectorAll("[data-du]").forEach(b => b.onclick = async () => { if (!confirm(t("confirm_delete"))) return; await sb.from("profiles").delete().eq("user_id", b.dataset.du); audit("user.delete", b.dataset.du); render(); });
};
async function pAudit() {
  const { data } = await sb.from("audit_log").select("*").order("ts", { ascending: false }).limit(300);
  return `<h2>${t("audit")}</h2><div class="card"><div class="tw"><table><thead><tr><th>${t("time")}</th><th>${t("user")}</th><th>${t("action")}</th><th>${t("target")}</th></tr></thead><tbody>${(data || []).map(a => `<tr><td>${fmtT(a.ts)}</td><td dir="ltr">${esc(a.email)}</td><td>${esc(a.action)}</td><td class="muted xs" dir="ltr">${esc(a.target || "")}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">${t("no_data")}</td></tr>`}</tbody></table></div></div>`;
}
sb.auth.onAuthStateChange(() => {});
boot();
})();
