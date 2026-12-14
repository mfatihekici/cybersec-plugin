/* PhishGuard AI - ayarlar sayfası */
"use strict";

const $ = (id) => document.getElementById(id);
const BOOL_KEYS = ["protection_enabled", "auto_block", "warn_on_suspicious", "analyze_pages",
  "history_enabled", "warn_only_on_sensitive_pages", "domain_age_lookup"];
const ORIGINS = { origins: ["http://*/*", "https://*/*"] };

function fill(s) {
  BOOL_KEYS.forEach((k) => { $(k).checked = !!s[k]; });
  $("block_level").value = s.block_level || "high";
  $("allowlist").value = (s.allowlist || []).join("\n");
}

function readForm() {
  const s = {};
  BOOL_KEYS.forEach((k) => { s[k] = $(k).checked; });
  s.block_level = $("block_level").value;
  s.allowlist = $("allowlist").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  return s;
}

function isLocalApi(u) {
  try {
    const x = new URL(u);
    return x.protocol === "http:" && ["127.0.0.1", "localhost"].includes(x.hostname);
  } catch (_) { return false; }
}

async function checkPermissions() {
  const ok = await browser.permissions.contains(ORIGINS);
  $("setupBox").hidden = ok;
}

async function load() {
  await PG.applyTheme();
  await checkPermissions();
  $("theme").value = await PG.getLocal("theme", "auto");
  $("apiBase").value = await PG.apiBase();
  const box = $("backendBox");
  try {
    const s = await PG.api("/settings");
    await browser.storage.local.set({ settingsCache: s });
    fill(s);
    box.className = "notice info";
    box.textContent = "Backend bağlı. Ayarlar backend veri tabanında saklanır.";
  } catch (e) {
    fill(Object.assign({}, PG.DEFAULT_SETTINGS, await PG.getLocal("settingsCache", {})));
    box.className = "notice error";
    box.textContent = "Backend'e ulaşılamadı (" + e.message + "). Önbellekteki ayarlar gösteriliyor; kaydetmek için backend'i başlatın.";
  }
}

$("grantBtn").addEventListener("click", async () => {
  // permissions.request yalnızca kullanıcı etkileşimiyle çağrılabilir
  await browser.permissions.request(ORIGINS);
  checkPermissions();
});

$("theme").addEventListener("change", async () => {
  await browser.storage.local.set({ theme: $("theme").value });
  PG.applyTheme();
});

$("saveBtn").addEventListener("click", async () => {
  const msg = $("saveMsg");
  const api = $("apiBase").value.trim().replace(/\/+$/, "");
  if (!isLocalApi(api)) {
    msg.textContent = "Backend adresi yalnızca http://127.0.0.1 veya http://localhost olabilir.";
    return;
  }
  await browser.storage.local.set({ apiBase: api });
  try {
    const saved = await PG.api("/settings", { method: "PUT", body: readForm() });
    await browser.storage.local.set({ settingsCache: saved });
    await browser.runtime.sendMessage({ type: "settings_updated" });
    fill(saved);
    msg.textContent = "Kaydedildi ✓";
  } catch (e) {
    msg.textContent = "Kaydedilemedi: " + e.message;
  }
  setTimeout(() => { msg.textContent = ""; }, 4000);
});

load();
