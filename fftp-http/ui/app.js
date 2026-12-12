/* fftp-http Web 管理界面逻辑（原生 JS，无外部依赖） */
"use strict";

// ---------- 工具 ----------

const $ = (id) => document.getElementById(id);
const t = (key, params) => window.I18N.t(key, params);

const state = { user: null, shuttingDown: false, page: "file-service" };
let lastStatus = null;
let lastSysStatus = null;
let lastOffline = false;
let lastOfflineNote = "";

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function fmtSize(n) {
  if (!Number.isFinite(n)) return t("common.na");
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
}

function fmtTime(ts) {
  // "2026-10-21T23:20:27.559+08:00" → "23:20:27"
  const m = /T(\d{2}:\d{2}:\d{2})/.exec(ts || "");
  return m ? m[1] : (ts || "");
}

function fmtDateTime(ts) {
  // RFC3339 → "2026-10-21 23:20"；空值（如 last_login=null）→ "—"
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(ts || "");
  return m ? `${m[1]} ${m[2]}` : t("common.na");
}

let toastTimer = null;
function toast(msg, isErr) {
  const el = $("toast");
  el.textContent = msg;
  el.className = "toast" + (isErr ? " err" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), isErr ? 6000 : 3000);
}

function errMsg(e) {
  return e && e.message ? String(e.message) : String(e);
}

// ---------- API 封装 ----------

async function api(path, opts = {}) {
  const init = {
    method: opts.method || "GET",
    headers: {},
    credentials: "same-origin",
  };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    const msg = t("offline.network", { error: e.message });
    setOffline(true, msg);
    throw { message: msg };
  }
  if (res.status === 401) {
    showLogin(false);
    throw { message: t("auth.sessionExpired") };
  }
  if (res.status === 502 || res.status === 503) {
    setOffline(true);
    let msg = t("offline.daemonNotConnected");
    try { msg = (await res.json()).error.message; } catch (_) { /* 忽略 */ }
    throw { message: msg };
  }
  setOffline(false);
  let data = null;
  try { data = await res.json(); } catch (_) { /* 空响应 */ }
  if (!res.ok) {
    throw { message: data && data.error ? data.error.message : "HTTP " + res.status };
  }
  return data;
}

function setOffline(off, note) {
  lastOffline = !!off;
  lastOfflineNote = note || "";
  $("offline").classList.toggle("hidden", !off);
  $("offline").textContent = note || t("offline.daemon");
  const dot = $("conn-dot"), text = $("conn-text");
  if (off) { dot.className = "dot bad"; text.textContent = t("common.disconnected"); }
  else { dot.className = "dot ok"; text.textContent = t("common.connected"); }
}

// ---------- 登录 / 登出 ----------

function showLogin(clearForm) {
  $("login").classList.remove("hidden");
  if (clearForm !== false) { $("login-user").value = ""; $("login-pass").value = ""; }
  $("login-user").focus();
}

async function boot() {
  $("login").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  $("whoami").textContent = state.user || "";
  try {
    const st = await api("/api/status");
    lastStatus = st;
    fillIdentity(st);
    updateServiceBadges(st.ftp_running, st.sftp_running);
  } catch (_) { /* 离线横幅已展示 */ }
  await loadHealth();
  const initial = PAGES.includes(location.hash.slice(1)) ? location.hash.slice(1) : "file-service";
  switchPage(initial);
  startConnPoll();
  startPresence();
  loadIdleStatus();
  loadSystemService();
  startIdlePoll();
  startStatusStream();
  startStatusPoll();
}

function fillIdentity(st) {
  $("whoami").textContent = state.user || "";
  $("st-version").textContent = st.version;
  $("st-config").textContent = st.config_path;
  $("st-ftp-config").textContent = st.ftp_config_path;
  $("st-sftp-config").textContent = st.sftp_config_path;
  $("st-ftp-users").textContent = st.ftp_users_path;
  $("st-sftp-users").textContent = st.sftp_users_path;
  $("st-endpoint").textContent = st.endpoint;
  $("foot-version").textContent = "fftps " + st.version;
}

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const errEl = $("login-err");
  errEl.classList.add("hidden");
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ username: $("login-user").value.trim(), password: $("login-pass").value }),
    });
    if (res.ok) {
      state.user = $("login-user").value.trim();
      await boot();
    } else {
      let msg = t("auth.loginFailed");
      try { msg = (await res.json()).error.message; } catch (_) { /* 忽略 */ }
      if (res.status === 401) msg = t("auth.badCredentials");
      errEl.textContent = msg;
      errEl.classList.remove("hidden");
    }
  } catch (e) {
    errEl.textContent = t("auth.networkError", { error: e.message });
    errEl.classList.remove("hidden");
  }
});

function stopAllStreams() {
  stopConnPoll();
  stopLogStream();
  stopHttpLogStream();
  stopFopStream();
  stopPresence();
  stopIdlePoll();
  stopStatusStream();
  stopStatusPoll();
}

$("btn-logout").addEventListener("click", async () => {
  stopAllStreams();
  try { await fetch("/api/logout", { method: "POST", credentials: "same-origin" }); } catch (_) { /* 忽略 */ }
  state.user = null;
  $("app-shell").classList.add("hidden");
  $("offline").classList.add("hidden");
  showLogin();
});

// ---------- 页面切换 ----------

const PAGES = [
  "file-service", "fftpd-service", "http-service",
  "config-ftp", "config-sftp", "config-http",
  "users-ftp", "users-sftp", "users-http",
  "log-fftpd", "log-http", "filelog", "about",
];

const PAGE_META = {
  "file-service": { title: "page.fileService.title", desc: "page.fileService.desc" },
  "fftpd-service": { title: "page.fftpdService.title", desc: "page.fftpdService.desc" },
  "http-service": { title: "page.httpService.title", desc: "page.httpService.desc" },
  "config-ftp": { title: "page.configFtp.title", desc: "page.configFtp.desc" },
  "config-sftp": { title: "page.configSftp.title", desc: "page.configSftp.desc" },
  "config-http": { title: "page.configHttp.title", desc: "page.configHttp.desc" },
  "users-ftp": { title: "page.usersFtp.title", desc: "page.usersFtp.desc" },
  "users-sftp": { title: "page.usersSftp.title", desc: "page.usersSftp.desc" },
  "users-http": { title: "page.usersHttp.title", desc: "page.usersHttp.desc" },
  "log-fftpd": { title: "page.logFftpd.title", desc: "page.logFftpd.desc" },
  "log-http": { title: "page.logHttp.title", desc: "page.logHttp.desc" },
  "filelog": { title: "page.filelog.title", desc: "page.filelog.desc" },
  "about": { title: "page.about.title", desc: "page.about.desc" },
};

const WIDE_PAGES = new Set(["log-fftpd", "log-http", "filelog"]);

function switchPage(name) {
  if (!PAGES.includes(name)) name = "file-service";
  state.page = name;

  for (const p of PAGES) $("page-" + p).classList.toggle("hidden", p !== name);
  document.querySelectorAll("#nav [data-page]").forEach((a) => {
    a.classList.toggle("active", a.dataset.page === name);
  });

  const meta = PAGE_META[name];
  $("page-title").textContent = t(meta.title);
  $("page-desc").textContent = t(meta.desc);
  document.querySelector("main").classList.toggle("wide", WIDE_PAGES.has(name));
  if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name);

  // 离开日志页时停止对应实时流，进入时再启动
  if (name !== "log-fftpd") stopLogStream();
  if (name !== "log-http") stopHttpLogStream();
  if (name !== "filelog") stopFopStream();

  if (name === "file-service") {
    refreshStatus();
  } else if (name === "fftpd-service") {
    loadSystemService();
  } else if (name === "http-service") {
    loadHttpServiceInfo();
    loadIdleStatus(false);
  } else if (name === "config-ftp") {
    loadConfigPage("ftp");
  } else if (name === "config-sftp") {
    loadConfigPage("sftp");
  } else if (name === "config-http") {
    loadIdleStatus();
    loadHttpServiceInfo();
  } else if (name === "users-ftp") {
    loadUsers("ftp");
  } else if (name === "users-sftp") {
    loadUsers("sftp");
  } else if (name === "users-http") {
    loadAdmins();
  } else if (name === "log-fftpd") {
    loadLogSettings();
    startLogStream();
    loadLogFileList();
  } else if (name === "log-http") {
    startHttpLogStream();
    loadHttpLogFileList();
  } else if (name === "filelog") {
    startFopStream();
    loadFileOpList();
  } else if (name === "about") {
    loadAboutInfo();
  }
}

document.querySelectorAll("#nav [data-page]").forEach((a) => {
  a.addEventListener("click", (ev) => {
    ev.preventDefault();
    switchPage(a.dataset.page);
  });
});

window.addEventListener("hashchange", () => {
  const p = location.hash.slice(1);
  if (PAGES.includes(p) && p !== state.page) switchPage(p);
});

// 日志页内「实时 / 历史」按钮切换（同一时间只显示一个视图）
function setupLogViews(pageId) {
  const root = $("page-" + pageId);
  if (!root) return;
  const buttons = Array.from(root.querySelectorAll("[data-logview]"));
  const panels = Array.from(root.querySelectorAll("[data-logpanel]"));
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const view = btn.dataset.logview;
      for (const b of buttons) {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", on ? "true" : "false");
      }
      for (const p of panels) {
        const on = p.dataset.logpanel === view;
        p.classList.toggle("hidden", !on);
        if (on) {
          const wrap = p.querySelector(".table-wrap");
          if (wrap) wrap.scrollTop = wrap.scrollHeight;
        }
      }
    });
  });
}
setupLogViews("log-fftpd");
setupLogViews("log-http");
setupLogViews("filelog");

// ---------- 语言切换 ----------

function onLocaleChange() {
  $("lang-select").value = window.I18N.getLocale();
  $("login-lang-select").value = window.I18N.getLocale();
  if (state.page && PAGE_META[state.page]) {
    $("page-title").textContent = t(PAGE_META[state.page].title);
    $("page-desc").textContent = t(PAGE_META[state.page].desc);
  }
  if (state.user) setOffline(lastOffline, lastOfflineNote);
  if (lastStatus) {
    fillIdentity(lastStatus);
    updateServiceBadges(lastStatus.ftp_running, lastStatus.sftp_running);
  } else {
    updateServiceToggle("ftp", false);
    updateServiceToggle("sftp", false);
  }
  if (lastSysStatus) renderSystemService(lastSysStatus);
  if (usersCache) renderUsers();
  if (adminLoaded) renderAdmins();

  if (editingAdmin) {
    $("admin-form-title").textContent = t("usersHttp.update");
    $("ad-submit").textContent = t("usersHttp.update");
    $("ad-pass").placeholder = t("usersHttp.passwordKeep");
  } else {
    $("admin-form-title").textContent = t("usersHttp.add");
    $("ad-submit").textContent = t("usersHttp.add");
    $("ad-pass").placeholder = t("usersHttp.passwordPlaceholder");
  }
  if (editingUser) {
    $("user-dlg-title").textContent = t("userDialog.editTitle", { name: editingUser });
    $("ud-pass").placeholder = t("userDialog.passwordKeep");
  } else {
    $("user-dlg-title").textContent = t("userDialog.addTitle");
    $("ud-pass").placeholder = t("userDialog.passwordNew");
  }

  window.I18N.apply(document);
}

$("lang-select").addEventListener("change", (ev) => {
  window.I18N.setLocale(ev.target.value);
});
$("login-lang-select").addEventListener("change", (ev) => {
  window.I18N.setLocale(ev.target.value);
});
window.addEventListener("fftps:localechange", onLocaleChange);

// ---------- 连接状态轮询（侧栏圆点） ----------

let connTimer = null;
function startConnPoll() {
  stopConnPoll();
  connTimer = setInterval(async () => {
    try {
      const r = await fetch("/api/daemon", { credentials: "same-origin" });
      if (r.status === 401) { showLogin(false); return; }
      const d = await r.json();
      setOffline(!d.connected);
    } catch (_) { /* 网络错误保持现状 */ }
  }, 5000);
}
function stopConnPoll() { clearInterval(connTimer); connTimer = null; }

// ---------- 页面心跳与用户活动（空闲自动关闭判定） ----------

const PAGE_ID = (crypto.randomUUID ? crypto.randomUUID()
  : String(Date.now()) + "-" + Math.random().toString(16).slice(2));
const HEARTBEAT_MS = 15000;
let presenceTimer = null;
let lastActivityPing = 0;

function sendHeartbeat(visible, keepalive) {
  if (!state.user || state.shuttingDown) return;
  fetch("/api/heartbeat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    keepalive: !!keepalive,
    body: JSON.stringify({ page_id: PAGE_ID, visible: !!visible }),
  }).catch(() => { /* 服务关闭/网络抖动时忽略 */ });
}

function startPresence() {
  stopPresence();
  sendHeartbeat(document.visibilityState === "visible");
  presenceTimer = setInterval(() => {
    sendHeartbeat(document.visibilityState === "visible");
  }, HEARTBEAT_MS);
}

function stopPresence() {
  if (presenceTimer) {
    clearInterval(presenceTimer);
    presenceTimer = null;
    sendHeartbeat(false, true);
  }
}

function pingActivity() {
  if (!state.user || state.shuttingDown) return;
  const now = Date.now();
  if (now - lastActivityPing < 15000) return;
  lastActivityPing = now;
  fetch("/api/activity", { method: "POST", credentials: "same-origin" }).catch(() => {});
}
for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) {
  window.addEventListener(ev, pingActivity, { passive: true });
}

document.addEventListener("visibilitychange", () => {
  if (!state.user || state.shuttingDown) return;
  sendHeartbeat(document.visibilityState === "visible");
  if (document.visibilityState === "visible") loadIdleStatus(false);
});

window.addEventListener("pagehide", () => {
  if (state.user && !state.shuttingDown) sendHeartbeat(false, true);
});

// ---------- 空闲自动关闭配置 ----------

let idleTimer = null;
let idleWarned = false;

function startIdlePoll() {
  stopIdlePoll();
  idleTimer = setInterval(() => {
    if (!state.shuttingDown) loadIdleStatus(false);
  }, 10000);
}

function stopIdlePoll() {
  if (idleTimer) { clearInterval(idleTimer); idleTimer = null; }
}

function fillIdleForm(s) {
  $("idle-enabled").checked = !!s.enabled;
  $("idle-mode").value = s.mode === "no_activity" ? "no_activity" : "no_page";
  $("idle-timeout").value = s.timeout_secs;
  $("idle-warn").value = s.warn_secs;
}

function checkIdleWarn(s) {
  if (!s.enabled) { idleWarned = false; return; }
  if (s.warn_secs > 0 && s.remaining_secs <= s.warn_secs) {
    if (!idleWarned) {
      idleWarned = true;
      toast(t("misc.idleWarn", { seconds: s.remaining_secs }), true);
    }
  } else if (s.remaining_secs > s.warn_secs + 5) {
    idleWarned = false;
  }
}

async function loadIdleStatus(fillForm = true) {
  try {
    const s = await api("/api/idle");
    if (fillForm) fillIdleForm(s);
    checkIdleWarn(s);
  } catch (_) { /* 离线/未登录已由统一处理 */ }
}

$("idle-reload").addEventListener("click", () => loadIdleStatus());

$("idle-save").addEventListener("click", async () => {
  const timeout = parseInt($("idle-timeout").value, 10);
  const warn = parseInt($("idle-warn").value, 10);
  if (!Number.isFinite(timeout) || timeout < 30) {
    toast(t("configHttp.timeoutInvalid"), true);
    return;
  }
  const warnSecs = Number.isFinite(warn) && warn > 0 ? warn : 0;
  if (warnSecs > timeout) { toast(t("configHttp.warnTooLong"), true); return; }
  try {
    const s = await api("/api/idle", {
      method: "PUT",
      body: {
        enabled: $("idle-enabled").checked,
        timeout_secs: timeout,
        mode: $("idle-mode").value,
        warn_secs: warnSecs,
      },
    });
    fillIdleForm(s);
    checkIdleWarn(s);
    toast(t("configHttp.idleSaved"));
  } catch (e) { toast(errMsg(e), true); }
});

$("web-shutdown").addEventListener("click", async () => {
  if (!confirm(t("httpService.confirmShutdown"))) return;
  try {
    await api("/api/self-shutdown", { method: "POST" });
    showShutdownNotice();
  } catch (e) { toast(errMsg(e), true); }
});

function showShutdownNotice() {
  state.shuttingDown = true;
  state.user = null;
  stopAllStreams();
  $("app-shell").classList.add("hidden");
  $("offline").classList.add("hidden");
  $("login").classList.add("hidden");
  $("user-dialog").classList.add("hidden");
  $("shutdown-notice").classList.remove("hidden");
}

// ---------- 系统服务（fftpd） ----------

const SYS_ACT_KEYS = {
  start: "fftpdService.start",
  stop: "fftpdService.stop",
  restart: "fftpdService.restart",
  install: "fftpdService.install",
  uninstall: "fftpdService.uninstall",
  "autostart-on": "fftpdService.autostartOn",
  "autostart-off": "fftpdService.autostartOff",
};

function setSysToggle(btn, act, key) {
  btn.dataset.sysAct = act;
  btn.dataset.i18n = key;
  btn.textContent = t(key);
  // 启动/开启自启用主色；停止/关闭自启用普通样式
  btn.classList.toggle("primary", act === "start" || act === "autostart-on");
}

function renderSystemService(s) {
  lastSysStatus = s;
  $("sys-svc-platform").textContent = s.platform || t("common.na");
  $("sys-svc-detail").textContent = s.detail || t("common.na");
  const power = $("sys-power");
  const autostart = $("sys-autostart");
  if (s.running) {
    setSysToggle(power, "stop", "fftpdService.stop");
  } else {
    setSysToggle(power, "start", "fftpdService.start");
  }
  if (s.autostart) {
    setSysToggle(autostart, "autostart-off", "fftpdService.autostartOff");
  } else {
    setSysToggle(autostart, "autostart-on", "fftpdService.autostartOn");
  }
  const badge = $("sys-svc-badge");
  if (!s.installed) {
    badge.textContent = t("common.notInstalled");
    badge.className = "badge off";
  } else if (s.running) {
    badge.textContent = s.autostart ? t("fftpdService.runningAutostart") : t("common.running");
    badge.className = "badge on";
  } else {
    badge.textContent = s.autostart ? t("fftpdService.installedNotRunningAutostart") : t("fftpdService.installedNotRunning");
    badge.className = "badge off";
  }
}

async function loadSystemService() {
  try {
    const s = await api("/api/system-service/status");
    renderSystemService(s);
  } catch (e) {
    lastSysStatus = null;
    $("sys-svc-badge").textContent = t("fftpdService.checkFailed");
    $("sys-svc-badge").className = "badge off";
    $("sys-svc-detail").textContent = errMsg(e);
  }
}

$("sys-refresh").addEventListener("click", loadSystemService);

document.querySelectorAll("[data-sys-act]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const act = btn.dataset.sysAct;
    const label = t(SYS_ACT_KEYS[act] || act);
    const needsConfirm = ["uninstall", "autostart-off", "stop", "restart"].includes(act);
    if (needsConfirm && !confirm(t("misc.confirmSysAction", { action: label }))) return;
    btn.disabled = true;
    btn.classList.add("busy");
    try {
      const r = await api("/api/system-service/" + act, { method: "POST" });
      toast((r.message || t("misc.sysActionDone", { action: label })) + (r.output ? "：" + r.output : ""));
      setTimeout(() => { loadSystemService(); refreshStatus(); }, 800);
    } catch (e) {
      toast(t("misc.sysActionFailed", { action: label }) + "：" + errMsg(e), true);
    } finally {
      btn.disabled = false;
      btn.classList.remove("busy");
    }
  });
});

// ---------- 服务状态流 ----------

let statusStreamEs = null;
let statusStreamTimer = null;
let statusStreamBackoff = 1500;

function startStatusStream() {
  stopStatusStream();
  if (!state.user || state.shuttingDown) return;
  statusStreamBackoff = 1500;
  connectStatusStream();
}

function connectStatusStream() {
  const es = new EventSource("/api/status/stream");
  statusStreamEs = es;

  es.addEventListener("service_state", (ev) => {
    let payload;
    try { payload = JSON.parse(ev.data); } catch (_) { return; }
    updateServiceBadges(payload.ftp_running, payload.sftp_running);
    if (!document.querySelector("#page-config-ftp").classList.contains("hidden")) {
      api("/api/config/ftp").then((r) => {
        if (r && typeof r.content === "string") fillConfigForm("ftp", r.content);
      }).catch(() => {});
    }
    if (!document.querySelector("#page-config-sftp").classList.contains("hidden")) {
      api("/api/config/sftp").then((r) => {
        if (r && typeof r.content === "string") fillConfigForm("sftp", r.content);
      }).catch(() => {});
    }
    if (state.page === "fftpd-service" || (!payload.ftp_running && !payload.sftp_running)) loadSystemService();
  });

  es.addEventListener("notice", (ev) => {
    console.warn("[status] " + String(ev.data));
  });

  es.onopen = () => {
    statusStreamBackoff = 1500;
  };

  es.onerror = () => {
    es.close();
    statusStreamEs = null;
    if (state.shuttingDown) return;
    const delay = Math.min(15000, statusStreamBackoff);
    statusStreamBackoff = Math.min(15000, statusStreamBackoff * 2);
    statusStreamTimer = setTimeout(connectStatusStream, delay);
  };
}

function stopStatusStream() {
  if (statusStreamTimer) { clearTimeout(statusStreamTimer); statusStreamTimer = null; }
  if (statusStreamEs) { statusStreamEs.close(); statusStreamEs = null; }
}

function updateServiceBadges(ftpRunning, sftpRunning) {
  $("ftp-badge").textContent = ftpRunning ? t("common.running") : t("common.stopped");
  $("ftp-badge").className = "badge " + (ftpRunning ? "on" : "off");
  $("sftp-badge").textContent = sftpRunning ? t("common.running") : t("common.stopped");
  $("sftp-badge").className = "badge " + (sftpRunning ? "on" : "off");
  updateServiceToggle("ftp", ftpRunning);
  updateServiceToggle("sftp", sftpRunning);
}

// 启停按钮按当前运行状态显示：运行中 → 停止，已停止 → 启动
function updateServiceToggle(svc, running) {
  const btn = document.querySelector(`[data-svc-toggle="${svc}"]`);
  if (!btn) return;
  const action = running ? "stop" : "start";
  btn.dataset.act = action;
  btn.textContent = t(running ? "common.stop" : "common.start");
  btn.title = t("fileService.toggleTitle", {
    action: t(running ? "common.stop" : "common.start"),
    service: svc.toUpperCase(),
  });
}

// ---------- 服务状态与操作 ----------

async function refreshStatus() {
  try {
    const st = await api("/api/status");
    lastStatus = st;
    updateServiceBadges(st.ftp_running, st.sftp_running);
    fillIdentity(st);
    setOffline(false);
  } catch (_) { /* 离线横幅已处理 */ }
}

let statusPollTimer = null;
function startStatusPoll() {
  stopStatusPoll();
  statusPollTimer = setInterval(() => {
    if (state.page === "file-service") refreshStatus();
    else if (state.page === "fftpd-service") loadSystemService();
  }, 5000);
}
function stopStatusPoll() {
  if (statusPollTimer) { clearInterval(statusPollTimer); statusPollTimer = null; }
}

document.querySelectorAll("[data-svc-toggle]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const svc = btn.dataset.svcToggle;
    const act = btn.dataset.act === "stop" ? "stop" : "start";
    const label = svc.toUpperCase();
    if (act === "stop" && !confirm(t("fileService.stopConfirm", { service: label }))) return;
    btn.disabled = true;
    try {
      await api("/api/service/" + act, { method: "POST", body: { which: svc } });
      toast(t("misc.serviceCommandSent", {
        service: label,
        action: act === "stop" ? t("common.stop") : t("common.start"),
      }));
      setTimeout(refreshStatus, 1500);
    } catch (e) {
      toast(errMsg(e), true);
    } finally {
      btn.disabled = false;
    }
  });
});

document.querySelectorAll("[data-svc]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const { svc, act } = btn.dataset;
    const serviceName = svc === "all" ? t("common.all") : svc.toUpperCase();
    if (act !== "start" && !confirm(t("fileService.actionConfirm", {
      action: act === "stop" ? t("common.stop") : t("common.restart"),
      service: serviceName,
    }))) return;
    try {
      await api("/api/service/" + act, { method: "POST", body: { which: svc } });
      toast(t("misc.serviceCommandSent", {
        service: serviceName,
        action: act === "stop" ? t("common.stop") : act === "restart" ? t("common.restart") : t("common.start"),
      }));
      setTimeout(refreshStatus, 1500);
    } catch (e) { toast(errMsg(e), true); }
  });
});

// ---------- fftp-http 服务信息 / 关于 ----------

let healthCache = null;

async function loadHealth() {
  try {
    const res = await fetch("/api/health", { credentials: "same-origin" });
    if (res.ok) healthCache = await res.json();
  } catch (_) { /* 忽略 */ }
}

function renderHttpServiceInfo() {
  $("http-url").textContent = location.origin;
  $("http-user").textContent = state.user || t("common.na");
  $("http-version").textContent = healthCache && healthCache.version ? healthCache.version : t("common.na");
}

async function loadHttpServiceInfo() {
  if (!healthCache) await loadHealth();
  renderHttpServiceInfo();
}

async function loadAboutInfo() {
  if (!healthCache) await loadHealth();
  if (!lastSysStatus) await loadSystemService();
  const httpVersion = healthCache && healthCache.version ? healthCache.version : t("common.na");
  $("about-version").textContent = httpVersion;
  $("about-http-version").textContent = healthCache && healthCache.version ? "v" + healthCache.version : t("common.na");
  $("about-platform").textContent =
    (lastSysStatus && lastSysStatus.platform) || navigator.platform || t("common.unknown");
  if (!lastStatus) {
    try {
      const st = await api("/api/status");
      lastStatus = st;
      fillIdentity(st);
    } catch (_) { /* 忽略 */ }
  }
  $("about-fftpd-version").textContent = lastStatus && lastStatus.version
    ? "v" + lastStatus.version
    : t("common.na");
}

// ---------- SSE 实时流（程序日志 / 文件操作共用骨架） ----------

function createStream(cfg) {
  const st = { es: null, paused: false, timer: null };
  const active = () => !$("page-" + cfg.pageId).classList.contains("hidden");

  function connect() {
    const es = new EventSource(cfg.url);
    st.es = es;
    es.addEventListener(cfg.eventName, (ev) => {
      try {
        const entry = JSON.parse(ev.data);
        if (cfg.filterEntry && !cfg.filterEntry(entry)) return;
        cfg.onEntry(entry);
      } catch (_) { /* 忽略坏帧 */ }
    });
    es.addEventListener("notice", (ev) => cfg.onNotice(String(ev.data)));
    es.onopen = () => { cfg.stateEl.textContent = t("common.connected"); };
    es.onerror = () => {
      es.close();
      st.es = null;
      if (st.paused || !active()) {
        cfg.stateEl.textContent = t("logs.disconnected");
        return;
      }
      cfg.stateEl.textContent = t("logs.reconnectIn");
      st.timer = setTimeout(connect, 2000);
    };
  }

  function start() {
    if (st.es || !state.user) return;
    st.paused = false;
    cfg.pauseBtn.textContent = t("common.pause");
    cfg.stateEl.textContent = t("common.connecting");
    cfg.onReset();
    connect();
  }

  function stop() {
    clearTimeout(st.timer);
    if (st.es) { st.es.close(); st.es = null; }
    st.paused = false;
    cfg.stateEl.textContent = "";
  }

  cfg.pauseBtn.addEventListener("click", () => {
    if (st.paused) {
      cfg.onReset();
      connect();
      st.paused = false;
      cfg.pauseBtn.textContent = t("common.pause");
    } else {
      st.paused = true;
      clearTimeout(st.timer);
      if (st.es) { st.es.close(); st.es = null; }
      cfg.pauseBtn.textContent = t("common.resume");
      cfg.stateEl.textContent = t("logs.paused");
    }
  });
  cfg.clearBtn.addEventListener("click", cfg.onReset);

  return { start, stop };
}

// ---------- 程序日志表格 ----------

function buildLogTable() {
  const table = document.createElement("table");
  table.className = "optable";
  table.innerHTML =
    "<thead><tr><th data-i18n=\"logs.colTime\"></th><th data-i18n=\"logs.colLevel\"></th>" +
    "<th data-i18n=\"logs.colSource\"></th><th data-i18n=\"logs.colUser\"></th>" +
    "<th data-i18n=\"logs.colClient\"></th><th data-i18n=\"logs.colAction\"></th>" +
    "<th data-i18n=\"logs.colMessage\"></th></tr></thead><tbody></tbody>";
  window.I18N.apply(table);
  return table;
}

function logRow(entry) {
  const tr = document.createElement("tr");
  const raw = [entry.timestamp, entry.level, entry.source, entry.message,
    entry.client_ip, entry.username, entry.action].filter(Boolean).join(" ");
  tr.dataset.filter = raw;
  tr.innerHTML =
    `<td>${escapeHtml(fmtTime(entry.timestamp))}</td>` +
    `<td class="lvl-${escapeHtml(entry.level)}">${escapeHtml(entry.level)}</td>` +
    `<td>${escapeHtml(entry.source)}</td>` +
    `<td>${escapeHtml(entry.username || t("common.na"))}</td>` +
    `<td>${escapeHtml(entry.client_ip || t("common.na"))}</td>` +
    `<td>${escapeHtml(entry.action || t("common.na"))}</td>` +
    `<td class="path">${escapeHtml(entry.message)}</td>`;
  return tr;
}

function matchesFilter(raw, query) {
  const q = String(query || "").trim().toLowerCase();
  return !q || String(raw || "").toLowerCase().includes(q);
}

function applyTableFilter(wrap, query) {
  for (const tr of wrap.querySelectorAll("tbody tr")) {
    tr.classList.toggle("filtered", !matchesFilter(tr.dataset.filter || tr.textContent, query));
  }
}

$("log-filter").addEventListener("input", () => applyTableFilter($("log-view"), $("log-filter").value));
$("logfile-filter").addEventListener("input", () => applyTableFilter($("logfile-view"), $("logfile-filter").value));
$("hlog-filter").addEventListener("input", () => applyTableFilter($("hlog-view"), $("hlog-filter").value));
$("hlogfile-filter").addEventListener("input", () => applyTableFilter($("hlogfile-view"), $("hlogfile-filter").value));
$("fop-filter").addEventListener("input", () => applyTableFilter($("fop-live"), $("fop-filter").value));
$("fileop-filter").addEventListener("input", () => applyTableFilter($("fileop-view"), $("fileop-filter").value));

function appendLogTo(wrapId, entry, autoscrollId) {
  const wrap = $(wrapId);
  let table = wrap.querySelector("table");
  if (!table) {
    wrap.textContent = "";
    table = buildLogTable();
    wrap.appendChild(table);
  }
  const tbody = table.tBodies[0];
  tbody.appendChild(logRow(entry));
  while (tbody.rows.length > 5000) tbody.deleteRow(0);
  if ($(autoscrollId).checked) wrap.scrollTop = wrap.scrollHeight;
}

function appendSysLineTo(wrapId, text) {
  const wrap = $(wrapId);
  const p = document.createElement("p");
  p.className = "hint";
  p.textContent = "— " + text + " —";
  wrap.appendChild(p);
  wrap.scrollTop = wrap.scrollHeight;
}

function appendLog(entry) { appendLogTo("log-view", entry, "log-autoscroll"); }
function appendHttpLog(entry) { appendLogTo("hlog-view", entry, "hlog-autoscroll"); }

const logStream = createStream({
  url: "/api/logs/stream?tail=200",
  eventName: "log",
  pageId: "log-fftpd",
  stateEl: $("log-state"),
  pauseBtn: $("log-pause"),
  clearBtn: $("log-clear"),
  onEntry: appendLog,
  onNotice: (text) => appendSysLineTo("log-view", text),
  onReset: () => { $("log-view").textContent = ""; },
});
const startLogStream = logStream.start;
const stopLogStream = logStream.stop;

const httpLogStream = createStream({
  url: "/api/logs/stream?tail=200",
  eventName: "log",
  pageId: "log-http",
  stateEl: $("hlog-state"),
  pauseBtn: $("hlog-pause"),
  clearBtn: $("hlog-clear"),
  filterEntry: (entry) => String(entry.source || "").toLowerCase().includes("gui_audit"),
  onEntry: appendHttpLog,
  onNotice: (text) => appendSysLineTo("hlog-view", text),
  onReset: () => { $("hlog-view").textContent = ""; },
});
const startHttpLogStream = httpLogStream.start;
const stopHttpLogStream = httpLogStream.stop;

// ---------- 日志历史文件（程序日志 / fftp-http 审计 / 文件操作） ----------

async function loadLogFiles(cfg) {
  const sel = $(cfg.selectId);
  const view = $(cfg.viewId);
  try {
    const { files } = await api(cfg.filesApi);
    sel.textContent = "";
    if (!files.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = t(cfg.emptyFilesKey);
      sel.appendChild(opt);
      view.textContent = t(cfg.emptyFilesKey);
      return;
    }
    for (const f of files) {
      const opt = document.createElement("option");
      opt.value = f.path;
      opt.textContent = f.name;
      opt.title = f.path;
      sel.appendChild(opt);
    }
    await loadLogContent(cfg);
  } catch (e) {
    sel.textContent = "";
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = t("common.loading");
    sel.appendChild(opt);
    view.textContent = t("logs.loadFailed", { error: errMsg(e) });
  }
}

async function loadLogContent(cfg) {
  const sel = $(cfg.selectId);
  const path = sel.value;
  if (!path) return;
  const view = $(cfg.viewId);
  view.textContent = t("common.loading");
  try {
    const { entries } = await api(cfg.contentApi, {
      method: "POST",
      body: { path, count: parseInt($(cfg.countId).value, 10) },
    });
    const rows = cfg.filterEntry ? entries.filter(cfg.filterEntry) : entries;
    view.textContent = "";
    if (!rows.length) { view.textContent = t(cfg.emptyContentKey); return; }
    const table = cfg.tableBuilder();
    const tbody = table.tBodies[0];
    for (const e of rows) tbody.appendChild(cfg.rowBuilder(e));
    view.appendChild(table);
    applyTableFilter(view, $(cfg.filterId).value);
    view.scrollTop = view.scrollHeight;
  } catch (e) {
    view.textContent = t("logs.loadFailed", { error: errMsg(e) });
  }
}

const PROGRAM_LOG_CFG = {
  selectId: "logfile-select",
  viewId: "logfile-view",
  countId: "logfile-count",
  filterId: "logfile-filter",
  filesApi: "/api/logs/files",
  contentApi: "/api/logs/content",
  emptyFilesKey: "logs.noFiles",
  emptyContentKey: "logs.noRecords",
  tableBuilder: buildLogTable,
  rowBuilder: logRow,
};

const HTTP_LOG_CFG = {
  selectId: "hlogfile-select",
  viewId: "hlogfile-view",
  countId: "hlogfile-count",
  filterId: "hlogfile-filter",
  filesApi: "/api/logs/files",
  contentApi: "/api/logs/content",
  emptyFilesKey: "logs.noFiles",
  emptyContentKey: "logs.httpEmpty",
  filterEntry: (entry) => String(entry.source || "").toLowerCase().includes("gui_audit"),
  tableBuilder: buildLogTable,
  rowBuilder: logRow,
};

const FILEOP_LOG_CFG = {
  selectId: "fileop-select",
  viewId: "fileop-view",
  countId: "fileop-count",
  filterId: "fileop-filter",
  filesApi: "/api/fileop/files",
  contentApi: "/api/fileop/content",
  emptyFilesKey: "logs.noFileOps",
  emptyContentKey: "logs.noRecords",
  tableBuilder: buildOpTable,
  rowBuilder: opRow,
};

function loadLogFileList() { return loadLogFiles(PROGRAM_LOG_CFG); }
function loadHttpLogFileList() { return loadLogFiles(HTTP_LOG_CFG); }
function loadFileOpList() { return loadLogFiles(FILEOP_LOG_CFG); }
function loadLogFileContent() { return loadLogContent(PROGRAM_LOG_CFG); }
function loadHttpLogContent() { return loadLogContent(HTTP_LOG_CFG); }
function loadFileOpContent() { return loadLogContent(FILEOP_LOG_CFG); }

$("logfile-refresh").addEventListener("click", loadLogFileContent);
$("logfile-count").addEventListener("change", loadLogFileContent);
$("logfile-select").addEventListener("change", loadLogFileContent);
$("hlogfile-refresh").addEventListener("click", loadHttpLogContent);
$("hlogfile-count").addEventListener("change", loadHttpLogContent);
$("hlogfile-select").addEventListener("change", loadHttpLogContent);
$("fileop-refresh").addEventListener("click", loadFileOpContent);
$("fileop-count").addEventListener("change", loadFileOpContent);
$("fileop-select").addEventListener("change", loadFileOpContent);

// ---------- 文件操作日志表格 ----------

const FOP_LIVE_MAX = 500;

function buildOpTable() {
  const table = document.createElement("table");
  table.className = "optable";
  table.innerHTML =
    "<thead><tr><th data-i18n=\"logs.colTime\"></th><th data-i18n=\"logs.colUser\"></th>" +
    "<th data-i18n=\"logs.colClient\"></th><th data-i18n=\"logs.colOperation\"></th>" +
    "<th data-i18n=\"logs.colPath\"></th><th data-i18n=\"logs.colSize\"></th>" +
    "<th data-i18n=\"logs.colProtocol\"></th><th data-i18n=\"logs.colResult\"></th>" +
    "<th data-i18n=\"logs.colMessage\"></th></tr></thead><tbody></tbody>";
  window.I18N.apply(table);
  return table;
}

function opRow(e) {
  const tr = document.createElement("tr");
  tr.dataset.filter = [
    e.timestamp, e.username, e.client_ip, e.operation, e.file_path,
    e.file_size, e.protocol, e.success ? t("common.success") : t("common.failed"), e.message,
  ].filter((v) => v != null).join(" ");
  tr.innerHTML =
    `<td>${escapeHtml(fmtTime(e.timestamp))}</td>` +
    `<td>${escapeHtml(e.username)}</td>` +
    `<td>${escapeHtml(e.client_ip)}</td>` +
    `<td>${escapeHtml(e.operation)}</td>` +
    `<td class="path">${escapeHtml(e.file_path)}</td>` +
    `<td>${escapeHtml(fmtSize(e.file_size))}</td>` +
    `<td>${escapeHtml(e.protocol)}</td>` +
    `<td class="${e.success ? "op-ok" : "op-fail"}"><span data-i18n="${e.success ? "common.success" : "common.failed"}"></span></td>` +
    `<td class="path">${escapeHtml(e.message)}</td>`;
  window.I18N.apply(tr);
  return tr;
}

function appendFopEntry(entry) {
  const wrap = $("fop-live");
  let table = wrap.querySelector("table");
  if (!table) {
    wrap.textContent = "";
    table = buildOpTable();
    wrap.appendChild(table);
  }
  const tbody = table.tBodies[0];
  tbody.appendChild(opRow(entry));
  while (tbody.rows.length > FOP_LIVE_MAX) tbody.deleteRow(0);
  if ($("fop-autoscroll").checked) wrap.scrollTop = wrap.scrollHeight;
}

function appendFopNotice(text) { appendSysLineTo("fop-live", text); }

const fopStream = createStream({
  url: "/api/fileop/stream?tail=100",
  eventName: "fileop",
  pageId: "filelog",
  stateEl: $("fop-state"),
  pauseBtn: $("fop-pause"),
  clearBtn: $("fop-clear"),
  onEntry: appendFopEntry,
  onNotice: appendFopNotice,
  onReset: () => { $("fop-live").textContent = ""; },
});
const startFopStream = fopStream.start;
const stopFopStream = fopStream.stop;

// ---------- 配置页（ftp.toml / sftp.toml 表单化 + 共享日志设置） ----------

const LOG_LEVELS = ["error", "warn", "info", "debug", "trace"];
let logToml = "";

// 轻量解析 config.toml：段名（如 "ftp"、"ftp.ftps"）→ { 键: 值 }
function parseTomlSections(toml) {
  const secs = { "": {} };
  let cur = "";
  for (const rawLine of String(toml).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const head = /^\[([A-Za-z0-9_.]+)\]$/.exec(line);
    if (head) { cur = head[1]; if (!secs[cur]) secs[cur] = {}; continue; }
    const m = /^([A-Za-z0-9_]+)\s*=\s*(.+?)(\s+#.*)?$/.exec(line);
    if (!m) continue;
    if (!secs[cur]) secs[cur] = {};
    secs[cur][m[1]] = parseTomlValue(m[2].trim());
  }
  return secs;
}

function parseTomlValue(v) {
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
    return v.slice(1, -1);
  }
  if (v === "true") return true;
  if (v === "false") return false;
  if (/^-?\d+$/.test(v)) return parseInt(v, 10);
  if (v.startsWith("[") && v.endsWith("]")) {
    const inner = v.slice(1, -1).trim();
    if (!inner) return [];
    const strs = [...inner.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
    if (strs.length) return strs;
    return inner.split(",").map((s) => s.trim()).filter(Boolean).map(Number);
  }
  return v;
}

async function loadConfigPage(which) {
  try {
    const content = (await api("/api/config/" + which)).content;
    fillConfigForm(which, content);
  } catch (_) { /* 离线横幅已处理 */ }
}

async function loadLogSettings() {
  try {
    const content = (await api("/api/config/logging")).content;
    fillLogForm(content);
  } catch (_) { /* 离线横幅已处理 */ }
}

// 日志设置卡片（共享 config.toml 的 [logging]；独立保存走 /api/log-config）
function fillLogForm(content) {
  logToml = content;
  const lg = parseTomlSections(content)["logging"] || {};
  $("lc-dir").value = typeof lg.log_dir === "string" ? lg.log_dir : "";
  $("lc-level").value = LOG_LEVELS.includes(lg.log_level) ? lg.log_level : "info";
  $("lc-size").value = lg.max_log_size ? Math.max(1, Math.round(lg.max_log_size / 1048576)) : "";
  $("lc-files").value = Number.isFinite(lg.max_log_files) ? lg.max_log_files : "";
  $("lc-gui").checked = lg.enable_gui_logging !== false;
}

$("lc-reload").addEventListener("click", loadLogSettings);

$("lc-save").addEventListener("click", async () => {
  const mb = parseInt($("lc-size").value, 10);
  const files = parseInt($("lc-files").value, 10);
  if (!Number.isFinite(mb) || mb < 1) { toast(t("logs.maxSizeInvalid"), true); return; }
  if (!Number.isFinite(files) || files < 1) { toast(t("logs.maxFilesInvalid"), true); return; }
  try {
    await api("/api/log-config", {
      method: "PUT",
      body: {
        log_dir: $("lc-dir").value.trim(),
        log_level: $("lc-level").value,
        max_log_size: mb * 1048576,
        max_log_files: files,
        enable_gui_logging: $("lc-gui").checked,
      },
    });
    toast(t("logs.settingsSaved"));
    loadLogSettings();
  } catch (e) { toast(errMsg(e), true); }
});

// FTP / SFTP 各自独立配置：表单 → TOML → SaveConfig(which)
function fillConfigForm(which, content) {
  const s = parseTomlSections(content);
  const num = (v, d) => (Number.isFinite(v) ? v : d);
  const txt = (v, d = "") => (typeof v === "string" ? v : d);
  const bool = (v, d = false) => (typeof v === "boolean" ? v : d);
  const arr = (v) => (Array.isArray(v) ? v : []);
  const sec = s["security"] || {};

  if (which === "ftp") {
    const ftp = s["ftp"] || {}, ftps = s["ftp.ftps"] || {};
    $("cf-enabled").checked = bool(ftp.enabled, true);
    $("cf-bind-ip").value = txt(ftp.bind_ip, "0.0.0.0");
    $("cf-port").value = num(ftp.port, 2121);
    $("cf-welcome").value = txt(ftp.welcome_message, "Welcome to fftps");
    $("cf-anonymous").checked = bool(ftp.allow_anonymous);
    $("cf-anon-home").value = txt(ftp.anonymous_home);
    $("cf-passive-lo").value = num(arr(ftp.passive_ports)[0], 50000);
    $("cf-passive-hi").value = num(arr(ftp.passive_ports)[1], 51000);
    $("cf-speed").value = num(ftp.max_speed_kbps, 0);
    $("cf-masquerade").value = txt(ftp.masquerade_address);
    $("cf-idle-timeout").value = num(ftp.idle_timeout, 15);
    $("cf-max-sessions").value = num(ftp.max_sessions_per_user, 5);
    $("cf-symlinks").checked = bool(ftp.allow_symlinks);
    $("cf-allowed").value = arr(ftp.allowed_ips).join(", ");
    $("cf-denied").value = arr(ftp.denied_ips).join(", ");
    $("cf-root").value = txt(ftp.ftp_root);

    $("cf-ftps-enabled").checked = bool(ftps.enabled);
    $("cf-ftps-cert").value = txt(ftps.cert_path);
    $("cf-ftps-key").value = txt(ftps.key_path);

    $("cf-sec-max-conn").value = num(sec.max_connections, 100);
    $("cf-sec-max-conn-ip").value = num(sec.max_connections_per_ip, 10);
    $("cf-sec-f2b").checked = bool(sec.fail2ban_enabled);
    $("cf-sec-f2b-threshold").value = num(sec.fail2ban_threshold, 5);
    $("cf-sec-f2b-time").value = num(sec.fail2ban_ban_time, 3600);
    $("cf-sec-f2b-find").value = num(sec.fail2ban_find_time, 600);
    $("cf-sec-max-login").value = num(sec.max_login_attempts, 5);
    return;
  }

  const sftp = s["sftp"] || {};
  $("cf-sftp-enabled").checked = bool(sftp.enabled, true);
  $("cf-sftp-bind-ip").value = txt(sftp.bind_ip, "0.0.0.0");
  $("cf-sftp-port").value = num(sftp.port, 2222);
  $("cf-sftp-host-key").value = txt(sftp.host_key_path);
  $("cf-sftp-password").checked = bool(sftp.password_auth, true);
  $("cf-sftp-pubkey").checked = bool(sftp.public_key_auth, true);
  $("cf-sftp-max-auth").value = num(sftp.max_auth_attempts, 3);
  $("cf-sftp-login-grace").value = num(sftp.login_grace_time, 60);
  $("cf-sftp-idle").value = num(sftp.idle_timeout, 3600);
  $("cf-sftp-keepalive").value = num(sftp.keepalive_interval, 30);
  $("cf-sftp-keepalive-max").value = num(sftp.keepalive_max, 3);
  $("cf-sftp-sessions").value = num(sftp.max_sessions_per_user, 5);
  $("cf-sftp-speed").value = num(sftp.max_speed_kbps, 0);
  $("cf-sftp-symlinks").checked = bool(sftp.allow_symlinks);
  $("cf-sftp-allowed").value = arr(sftp.allowed_ips).join(", ");
  $("cf-sftp-denied").value = arr(sftp.denied_ips).join(", ");

  $("cf-sftp-sec-max-conn").value = num(sec.max_connections, 100);
  $("cf-sftp-sec-max-conn-ip").value = num(sec.max_connections_per_ip, 10);
  $("cf-sftp-sec-f2b").checked = bool(sec.fail2ban_enabled);
  $("cf-sftp-sec-f2b-threshold").value = num(sec.fail2ban_threshold, 5);
  $("cf-sftp-sec-f2b-time").value = num(sec.fail2ban_ban_time, 3600);
  $("cf-sftp-sec-f2b-find").value = num(sec.fail2ban_find_time, 600);
  $("cf-sftp-sec-max-login").value = num(sec.max_login_attempts, 5);
}

function buildConfigToml(which) {
  const errs = [];
  const str = (id) => $(id).value.trim();
  const q = (s) => '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  const cidrs = (id) => str(id).split(/[\s,、]+/).filter(Boolean);
  const reqInt = (id, labelKey, min, max) => {
    const v = parseInt($(id).value, 10);
    if (!Number.isFinite(v) || v < min || (max !== undefined && v > max)) {
      errs.push(t(labelKey));
      return min;
    }
    return v;
  };
  const port = (id, labelKey) => reqInt(id, labelKey, 1, 65535);
  const lines = [];

  const addSecurity = (prefix, labelPrefix) => {
    lines.push("[security]");
    lines.push(`max_connections = ${reqInt(prefix + "max-conn", labelPrefix + ".secMaxConn", 1)}`);
    lines.push(`max_connections_per_ip = ${reqInt(prefix + "max-conn-ip", labelPrefix + ".secMaxConnIp", 1)}`);
    lines.push(`fail2ban_enabled = ${$(prefix + "f2b").checked}`);
    lines.push(`fail2ban_threshold = ${reqInt(prefix + "f2b-threshold", labelPrefix + ".secF2bThreshold", 1)}`);
    lines.push(`fail2ban_ban_time = ${reqInt(prefix + "f2b-time", labelPrefix + ".secF2bTime", 1)}`);
    lines.push(`fail2ban_find_time = ${reqInt(prefix + "f2b-find", labelPrefix + ".secF2bFind", 1)}`);
    lines.push(`max_login_attempts = ${reqInt(prefix + "max-login", labelPrefix + ".secMaxLogin", 1)}`);
  };

  if (which === "ftp") {
    const lo = port("cf-passive-lo", "configFtp.passiveLo");
    const hi = port("cf-passive-hi", "configFtp.passiveHi");
    if (!errs.includes(t("configFtp.passiveLo")) && !errs.includes(t("configFtp.passiveHi")) && lo >= hi) {
      errs.push(t("configFtp.passiveRange"));
    }
    if ($("cf-anonymous").checked && str("cf-root")) {
      errs.push(t("configFtp.anonymousRootConflict"));
    }

    lines.push("[ftp]");
    lines.push(`enabled = ${$("cf-enabled").checked}`);
    lines.push(`bind_ip = ${q(str("cf-bind-ip") || "0.0.0.0")}`);
    lines.push(`port = ${port("cf-port", "configFtp.port")}`);
    lines.push(`welcome_message = ${q(str("cf-welcome"))}`);
    lines.push(`allow_anonymous = ${$("cf-anonymous").checked}`);
    lines.push(`anonymous_home = ${q(str("cf-anon-home"))}`);
    lines.push(`passive_ports = [${lo}, ${hi}]`);
    lines.push(`max_speed_kbps = ${reqInt("cf-speed", "configFtp.speed", 0)}`);
    lines.push(`masquerade_address = ${q(str("cf-masquerade"))}`);
    lines.push(`idle_timeout = ${reqInt("cf-idle-timeout", "configFtp.idleTimeout", 1)}`);
    lines.push(`ftp_root = ${q(str("cf-root"))}`);
    lines.push(`max_sessions_per_user = ${reqInt("cf-max-sessions", "configFtp.maxSessions", 0)}`);
    lines.push(`allow_symlinks = ${$("cf-symlinks").checked}`);
    lines.push(`allowed_ips = [${cidrs("cf-allowed").map(q).join(", ")}]`);
    lines.push(`denied_ips = [${cidrs("cf-denied").map(q).join(", ")}]`);
    lines.push("");
    lines.push("[ftp.ftps]");
    lines.push(`enabled = ${$("cf-ftps-enabled").checked}`);
    lines.push(`cert_path = ${q(str("cf-ftps-cert"))}`);
    lines.push(`key_path = ${q(str("cf-ftps-key"))}`);
    lines.push("");
    addSecurity("cf-sec-", "configFtp");
    return { toml: lines.join("\n") + "\n", errs };
  }

  if (!$("cf-sftp-password").checked && !$("cf-sftp-pubkey").checked) {
    errs.push(t("configSftp.authRequired"));
  }

  lines.push("[sftp]");
  lines.push(`enabled = ${$("cf-sftp-enabled").checked}`);
  lines.push(`bind_ip = ${q(str("cf-sftp-bind-ip") || "0.0.0.0")}`);
  lines.push(`port = ${port("cf-sftp-port", "configSftp.port")}`);
  lines.push(`host_key_path = ${q(str("cf-sftp-host-key"))}`);
  lines.push(`max_auth_attempts = ${reqInt("cf-sftp-max-auth", "configSftp.maxAuth", 1)}`);
  lines.push(`password_auth = ${$("cf-sftp-password").checked}`);
  lines.push(`public_key_auth = ${$("cf-sftp-pubkey").checked}`);
  lines.push(`login_grace_time = ${reqInt("cf-sftp-login-grace", "configSftp.loginGrace", 1)}`);
  lines.push(`idle_timeout = ${reqInt("cf-sftp-idle", "configSftp.idle", 1)}`);
  lines.push(`keepalive_interval = ${reqInt("cf-sftp-keepalive", "configSftp.keepalive", 0)}`);
  lines.push(`keepalive_max = ${reqInt("cf-sftp-keepalive-max", "configSftp.keepaliveMax", 1)}`);
  lines.push(`max_sessions_per_user = ${reqInt("cf-sftp-sessions", "configSftp.sessions", 0)}`);
  lines.push(`max_speed_kbps = ${reqInt("cf-sftp-speed", "configSftp.speed", 0)}`);
  lines.push(`allow_symlinks = ${$("cf-sftp-symlinks").checked}`);
  lines.push(`allowed_ips = [${cidrs("cf-sftp-allowed").map(q).join(", ")}]`);
  lines.push(`denied_ips = [${cidrs("cf-sftp-denied").map(q).join(", ")}]`);
  lines.push("");
  addSecurity("cf-sftp-sec-", "configSftp");
  return { toml: lines.join("\n") + "\n", errs };
}

async function saveConfig(which) {
  const { toml, errs } = buildConfigToml(which);
  if (errs.length) { toast(t("config.fixErrors", { errors: errs.join(t("common.listSep")) }), true); return; }
  try {
    const res = await api("/api/config/" + which, { method: "PUT", body: { content: toml } });
    if (res && typeof res.content === "string") {
      fillConfigForm(which, res.content);
    }
    toast(t("config.saved"));
  } catch (e) { toast(t("config.saveFailed", { error: errMsg(e) }), true); }
}

$("config-reload").addEventListener("click", () => loadConfigPage("ftp"));
$("sftp-config-reload").addEventListener("click", () => loadConfigPage("sftp"));
$("config-save").addEventListener("click", () => saveConfig("ftp"));
$("sftp-config-save").addEventListener("click", () => saveConfig("sftp"));

// ---------- 用户（FTP/SFTP 独立用户库，列表 + 弹窗编辑） ----------

let usersCache = null;
let editingUser = null;
let usersProtocol = "ftp";

const PERM_KEYS = ["can_read", "can_list", "can_write", "can_append",
  "can_mkdir", "can_rmdir", "can_delete", "can_rename"];

function usersNs(proto) {
  return proto === "ftp" ? "usersFtp" : "usersSftp";
}

function usersEls(proto) {
  return {
    table: $("users-table-" + proto),
    text: $("users-text-" + proto),
  };
}

async function loadUsers(proto) {
  usersProtocol = proto;
  const ns = usersNs(proto);
  try {
    const { content } = await api("/api/users/" + proto);
    usersCache = JSON.parse(content);
    if (!usersCache || typeof usersCache !== "object" || !usersCache.users ||
        typeof usersCache.users !== "object") {
      usersCache = { users: {} };
    }
    renderUsers();
    usersEls(proto).text.value = content;
  } catch (e) { toast(t(ns + ".loadFailed", { error: errMsg(e) }), true); }
}

function renderUsers() {
  const ns = usersNs(usersProtocol);
  const wrap = usersEls(usersProtocol).table;
  if (!wrap || !usersCache) return;
  const users = usersCache.users;
  const names = Object.keys(users).sort((a, b) => a.localeCompare(b));
  if (!names.length) {
    wrap.innerHTML = `<p class="hint">${escapeHtml(t(ns + ".empty"))}</p>`;
    return;
  }
  const table = document.createElement("table");
  table.className = "optable";
  table.innerHTML =
    `<thead><tr><th data-i18n="${ns}.colName"></th><th data-i18n="${ns}.colHome"></th>` +
    `<th data-i18n="${ns}.colPerms"></th><th data-i18n="${ns}.colQuota"></th>` +
    `<th data-i18n="${ns}.colSpeed"></th><th data-i18n="${ns}.colStatus"></th>` +
    `<th data-i18n="${ns}.colLastLogin"></th><th data-i18n="${ns}.colActions"></th></tr></thead>`;
  const tbody = document.createElement("tbody");
  for (const name of names) {
    const u = users[name];
    const p = u.permissions || {};
    const perms = PERM_KEYS.filter((k) => p[k]).map((k) => t("perm." + k)).join(t("common.listSep")) || t("common.na");
    const quota = p.quota_mb != null ? escapeHtml(String(p.quota_mb)) + " MB" : t("common.unlimited");
    const speed = p.speed_limit_kbps != null ? escapeHtml(String(p.speed_limit_kbps)) + " KB/s" : t("common.unlimited");
    const status = u.enabled
      ? '<span class="badge on"><span data-i18n="common.enabled"></span></span>'
      : '<span class="badge off"><span data-i18n="common.disabled"></span></span>';
    const admin = u.is_admin ? '<span class="badge role"><span data-i18n="common.admin"></span></span>' : "";
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td class="uname">${escapeHtml(name)}${admin}</td>` +
      `<td class="path">${escapeHtml(u.home_dir || "")}</td>` +
      `<td class="perm">${escapeHtml(perms)}</td>` +
      `<td>${quota}</td><td>${speed}</td>` +
      `<td>${status}</td>` +
      `<td>${escapeHtml(fmtDateTime(u.last_login))}</td>` +
      `<td class="row-actions">` +
      `<button type="button" class="btn" data-edit="${escapeHtml(name)}" data-i18n="common.edit"></button>` +
      `<button type="button" class="btn ghost danger-link" data-del="${escapeHtml(name)}" data-i18n="common.delete"></button></td>`;
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.textContent = "";
  wrap.appendChild(table);
  window.I18N.apply(table);
  wrap.querySelectorAll("[data-edit]").forEach((b) =>
    b.addEventListener("click", () => openUserDialog(b.dataset.edit)));
  wrap.querySelectorAll("[data-del]").forEach((b) =>
    b.addEventListener("click", () => deleteUser(b.dataset.del)));
}

async function saveUsersCache() {
  const proto = usersProtocol;
  const content = JSON.stringify(usersCache, null, 2) + "\n";
  const res = await api("/api/users/" + proto, { method: "PUT", body: { content } });
  usersEls(proto).text.value = res && typeof res.content === "string" ? res.content : content;
}

function openUserDialog(name) {
  editingUser = name || null;
  const u = name && usersCache ? usersCache.users[name] : null;
  $("user-dlg-title").textContent = name
    ? t("userDialog.editTitle", { name })
    : t("userDialog.addTitle");
  $("user-dlg-err").classList.add("hidden");
  $("ud-name").value = name || "";
  $("ud-name").disabled = !!name;
  $("ud-pass").value = "";
  $("ud-pass").placeholder = name ? t("userDialog.passwordKeep") : t("userDialog.passwordNew");
  $("ud-home").value = u ? u.home_dir : "";
  $("ud-enabled").checked = u ? u.enabled !== false : true;
  $("ud-admin").checked = u ? !!u.is_admin : false;
  const p = (u && u.permissions) || {};
  for (const k of PERM_KEYS) $("ud-" + k).checked = p[k] !== false;
  $("ud-quota").value = p.quota_mb != null ? p.quota_mb : "";
  $("ud-speed").value = p.speed_limit_kbps != null ? p.speed_limit_kbps : "";
  $("user-dialog").classList.remove("hidden");
  refreshHomeSuggestions();
  $("ud-name").focus();
}

function closeUserDialog() {
  $("user-dialog").classList.add("hidden");
  editingUser = null;
}

let homeSuggestTimer = null;
async function refreshHomeSuggestions() {
  const name = $("ud-name").value.trim();
  const list = $("ud-home-list");
  if (!name) { list.innerHTML = ""; return; }
  try {
    const res = await api("/api/user-directories/suggest", {
      method: "POST",
      body: { username: name },
    });
    const dirs = res.directories || [];
    list.innerHTML = dirs
      .map((d) => `<option value="${escapeHtml(d)}"></option>`)
      .join("");
    if (!editingUser && !$("ud-home").value.trim() && dirs.length) {
      $("ud-home").value = dirs[0];
    }
  } catch (_) { /* 建议失败不影响手工填写 */ }
}

$("ud-name").addEventListener("input", () => {
  clearTimeout(homeSuggestTimer);
  homeSuggestTimer = setTimeout(refreshHomeSuggestions, 300);
});

function showDlgErr(msg) {
  const el = $("user-dlg-err");
  el.textContent = msg;
  el.classList.remove("hidden");
}

$("ud-cancel").addEventListener("click", closeUserDialog);

$("user-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!usersCache) usersCache = { users: {} };
  const ns = usersNs(usersProtocol);
  const name = $("ud-name").value.trim();
  const pass = $("ud-pass").value;
  const home = $("ud-home").value.trim();
  if (!name || /[\s/\\]/.test(name)) { showDlgErr(t("userDialog.errName")); return; }
  if (!home) { showDlgErr(t("userDialog.errHome")); return; }
  if (!editingUser && !pass) { showDlgErr(t("userDialog.errPass")); return; }
  try {
    const prev = editingUser ? usersCache.users[editingUser] : null;
    let password_hash;
    if (pass) {
      password_hash = (await api("/api/user-hash", { method: "POST", body: { password: pass } })).hash;
    } else {
      password_hash = prev.password_hash;
    }
    const perms = {};
    for (const k of PERM_KEYS) perms[k] = $("ud-" + k).checked;
    const quota = parseInt($("ud-quota").value, 10);
    const speed = parseInt($("ud-speed").value, 10);
    perms.quota_mb = Number.isFinite(quota) ? quota : null;
    perms.speed_limit_kbps = Number.isFinite(speed) ? speed : null;
    const user = {
      username: name,
      password_hash,
      home_dir: home,
      permissions: perms,
      created_at: prev ? prev.created_at : new Date().toISOString(),
      last_login: prev ? prev.last_login : null,
      enabled: $("ud-enabled").checked,
      is_admin: $("ud-admin").checked,
    };
    const backup = JSON.stringify(usersCache);
    if (editingUser) delete usersCache.users[editingUser];
    usersCache.users[name] = user;
    try {
      await saveUsersCache();
      toast(editingUser
        ? t(ns + ".updated", { name })
        : t(ns + ".added", { name }));
      closeUserDialog();
      renderUsers();
    } catch (e) {
      usersCache = JSON.parse(backup);
      showDlgErr(errMsg(e));
    }
  } catch (e) { showDlgErr(errMsg(e)); }
});

async function deleteUser(name) {
  const ns = usersNs(usersProtocol);
  if (!confirm(t(ns + ".deleteConfirm", { name }))) return;
  const backup = JSON.stringify(usersCache);
  delete usersCache.users[name];
  try {
    await saveUsersCache();
    toast(t(ns + ".deleted", { name }));
    renderUsers();
  } catch (e) {
    usersCache = JSON.parse(backup);
    toast(t(ns + ".deleteFailed", { error: errMsg(e) }), true);
  }
}

async function saveUsersRaw(proto) {
  const ns = usersNs(proto);
  try {
    await api("/api/users/" + proto, { method: "PUT", body: { content: usersEls(proto).text.value } });
    toast(t(ns + ".saved"));
    await loadUsers(proto);
  } catch (e) { toast(t(ns + ".saveFailed", { error: errMsg(e) }), true); }
}

// ---------- 目录辅助（两个协议共用同一套目录准备逻辑） ----------

for (const proto of ["ftp", "sftp"]) {
  const ns = usersNs(proto);
  $("user-add-" + proto).addEventListener("click", () => { usersProtocol = proto; openUserDialog(null); });
  $("users-reload-" + proto).addEventListener("click", () => loadUsers(proto));
  $("users-save-" + proto).addEventListener("click", () => saveUsersRaw(proto));

  $("dirs-ensure-" + proto).addEventListener("click", async () => {
    try {
      await api("/api/user-directories/ensure", { method: "POST" });
      toast(t(ns + ".ensureDone"));
    } catch (e) { toast(errMsg(e), true); }
  });

  $("dirs-create-" + proto).addEventListener("click", async () => {
    const path = $("dirs-path-" + proto).value.trim();
    if (!path) { toast(t(ns + ".pathRequired"), true); return; }
    try {
      await api("/api/user-directory", { method: "POST", body: { path } });
      toast(t(ns + ".dirCreated", { path }));
    } catch (e) { toast(errMsg(e), true); }
  });

  $("dirs-perms-" + proto).addEventListener("click", async () => {
    const path = $("dirs-path-" + proto).value.trim();
    if (!path) { toast(t(ns + ".pathRequired"), true); return; }
    try {
      await api("/api/directory-permissions", { method: "POST", body: { path } });
      toast(t(ns + ".dirPermsDone", { path }));
    } catch (e) { toast(errMsg(e), true); }
  });
}

// ---------- Web 管理员账户（fftp-http 自身登录账户） ----------

let adminsCache = [];
let adminLoaded = false;
let editingAdmin = null;

function resetAdminForm() {
  editingAdmin = null;
  $("ad-name").value = "";
  $("ad-name").disabled = false;
  $("ad-pass").value = "";
  $("ad-pass").placeholder = t("usersHttp.passwordPlaceholder");
  $("admin-form-title").textContent = t("usersHttp.add");
  $("ad-submit").textContent = t("usersHttp.add");
  $("ad-cancel-edit").classList.add("hidden");
  $("admin-dlg-err").classList.add("hidden");
}

async function loadAdmins() {
  try {
    const res = await api("/api/admin-users");
    adminsCache = (res.users || []).map((u) => u.username);
    adminLoaded = true;
    renderAdmins();
  } catch (e) {
    $("admin-table").textContent = t("usersHttp.loadFailed", { error: errMsg(e) });
  }
}

function renderAdmins() {
  const wrap = $("admin-table");
  if (!adminsCache.length) {
    wrap.innerHTML = `<p class="hint">${escapeHtml(t("usersHttp.empty"))}</p>`;
    return;
  }
  const table = document.createElement("table");
  table.className = "optable";
  table.innerHTML =
    "<thead><tr><th data-i18n=\"usersHttp.colName\"></th>" +
    "<th data-i18n=\"usersHttp.colActions\"></th></tr></thead>";
  const tbody = document.createElement("tbody");
  for (const name of adminsCache) {
    const tr = document.createElement("tr");
    const isSelf = name === state.user;
    tr.innerHTML =
      `<td class="uname">${escapeHtml(name)}` +
      (isSelf ? '<span class="badge role"><span data-i18n="common.current"></span></span>' : "") +
      `</td>` +
      `<td class="row-actions">` +
      `<button type="button" class="btn" data-aedit="${escapeHtml(name)}" data-i18n="common.edit"></button>` +
      (isSelf ? "" : `<button type="button" class="btn ghost danger-link" data-adel="${escapeHtml(name)}" data-i18n="common.delete"></button>`) +
      `</td>`;
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.textContent = "";
  wrap.appendChild(table);
  window.I18N.apply(table);
  wrap.querySelectorAll("[data-aedit]").forEach((b) =>
    b.addEventListener("click", () => startEditAdmin(b.dataset.aedit)));
  wrap.querySelectorAll("[data-adel]").forEach((b) =>
    b.addEventListener("click", () => deleteAdmin(b.dataset.adel)));
}

function startEditAdmin(name) {
  editingAdmin = name;
  $("ad-name").value = name;
  $("ad-name").disabled = true;
  $("ad-pass").value = "";
  $("ad-pass").placeholder = t("usersHttp.passwordKeep");
  $("admin-form-title").textContent = t("usersHttp.update");
  $("ad-submit").textContent = t("usersHttp.update");
  $("ad-cancel-edit").classList.remove("hidden");
  $("admin-dlg-err").classList.add("hidden");
  $("ad-pass").focus();
}

function showAdminErr(msg) {
  const el = $("admin-dlg-err");
  el.textContent = msg;
  el.classList.remove("hidden");
}

async function saveAdmins(list) {
  const res = await api("/api/admin-users", { method: "PUT", body: { users: list } });
  adminsCache = (res.users || []).map((u) => u.username);
  adminLoaded = true;
  renderAdmins();
}

$("whoami").addEventListener("click", () => switchPage("users-http"));
$("ad-cancel-edit").addEventListener("click", resetAdminForm);

$("admin-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = $("ad-name").value.trim();
  const pass = $("ad-pass").value;
  if (!name) { showAdminErr(t("usersHttp.errName")); return; }
  const list = adminsCache.map((u) => ({ username: u }));
  if (editingAdmin) {
    if (pass) {
      const entry = list.find((u) => u.username === editingAdmin);
      if (entry) entry.password = pass;
    }
  } else {
    if (!pass) { showAdminErr(t("usersHttp.errPass")); return; }
    if (list.some((u) => u.username === name)) { showAdminErr(t("usersHttp.errExists")); return; }
    list.push({ username: name, password: pass });
  }
  try {
    await saveAdmins(list);
    toast(editingAdmin
      ? t("usersHttp.updated", { name: editingAdmin })
      : t("usersHttp.added", { name }));
    resetAdminForm();
  } catch (e) { showAdminErr(errMsg(e)); }
});

async function deleteAdmin(name) {
  if (!confirm(t("usersHttp.deleteConfirm", { name }))) return;
  try {
    await saveAdmins(adminsCache.filter((u) => u !== name).map((u) => ({ username: u })));
    toast(t("usersHttp.deleted", { name }));
  } catch (e) { toast(t("usersHttp.deleteFailed", { error: errMsg(e) }), true); }
}

// ---------- 弹窗 Esc ----------

document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && !$("user-dialog").classList.contains("hidden")) {
    closeUserDialog();
  }
});

// ---------- 启动 ----------

$("lang-select").value = window.I18N.getLocale();
$("login-lang-select").value = window.I18N.getLocale();
onLocaleChange();

(async function start() {
  try {
    const me = await api("/api/me");
    state.user = me.username;
    await boot();
  } catch (_) {
    showLogin(false);
  }
})();
