/*
 * PhishGuard AI - arka plan betiği (Firefox MV3 "event page")
 *
 * Akış:
 *  1) webRequest.onBeforeRequest (main_frame, blocking): sayfa yüklenmeden ÖNCE
 *     URL backend'e gönderilir. Karar "block" ise istek iptal edilir ve sekme
 *     uyarı sayfasına yönlendirilir. Firefox MV3, Chrome'dan farklı olarak
 *     engelleyici webRequest'i desteklemeye devam etmektedir.
 *  2) content.js DOM hazır olduğunda sayısal sayfa özelliklerini gönderir ->
 *     /analyze/page -> gerekirse uyarı bandı veya uyarı sayfası.
 *
 * Kurallar:
 *  - Backend'e ulaşılamazsa site GÜVENLİ İŞARETLENMEZ; durum "Analiz edilemedi"
 *    (gri rozet) olur ve gezinmeye izin verilir (tarayıcıyı kilitlememek için).
 *  - Dinleyiciler üst seviyede ve senkron kaydedilir (event page yeniden
 *    uyandığında olayları kaçırmamak için).
 */
"use strict";

const SESSION = EXT.storage.session || null; // Firefox 115+ / Chromium MV3
const memState = new Map();       // tabId -> durum (bellek)
const redirects = new Map();      // tabId -> { target, count }
const CAN_BLOCK_WEBREQUEST = typeof browser !== "undefined" &&
  !!(EXT.runtime.getManifest().permissions || []).includes("webRequestBlocking");

// ---------------------------------------------------------------- durum
async function getTabState(tabId) {
  if (memState.has(tabId)) return memState.get(tabId);
  if (SESSION) {
    const r = await SESSION.get("tab_" + tabId);
    if (r["tab_" + tabId]) {
      memState.set(tabId, r["tab_" + tabId]);
      return r["tab_" + tabId];
    }
  }
  return null;
}

async function setTabState(tabId, st) {
  st.updatedAt = Date.now();
  memState.set(tabId, st);
  if (SESSION) {
    try { await SESSION.set({ ["tab_" + tabId]: st }); } catch (_) { /* kota vb. */ }
  }
  updateBadge(tabId, st);
}

EXT.tabs.onRemoved.addListener((tabId) => {
  memState.delete(tabId);
  redirects.delete(tabId);
  if (SESSION) SESSION.remove("tab_" + tabId).catch(() => {});
});

function updateBadge(tabId, st) {
  let text = "", color = PG.LEVELS.unknown.color;
  if (st.status === "pending") {
    text = "…";
  } else if (st.status === "error") {
    text = "!";
  } else if (st.status === "skipped") {
    text = "";
  } else if (st.result) {
    text = String(Math.round(st.result.risk_score));
    color = PG.levelInfo(st.result.risk_level).color;
  }
  EXT.action.setBadgeText({ tabId, text }).catch(() => {});
  EXT.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  const title = st.status === "error"
    ? "PhishGuard AI: analiz yapılamadı (" + (st.error || "backend") + ")"
    : st.result ? `PhishGuard AI: ${PG.levelInfo(st.result.risk_level).label} (${Math.round(st.result.risk_score)}/100)`
      : "PhishGuard AI";
  EXT.action.setTitle({ tabId, title }).catch(() => {});
}

// ---------------------------------------------------------------- ayarlar
async function getSettings() {
  return Object.assign({}, PG.DEFAULT_SETTINGS, await PG.getLocal("settingsCache", {}));
}

async function syncSettingsFromBackend() {
  try {
    const s = await PG.api("/settings", { timeoutMs: 2000 });
    await EXT.storage.local.set({ settingsCache: s });
    return s;
  } catch (_) {
    return null;
  }
}

// "Riski anlıyorum, devam et" -> host oturum boyunca 30 dk atlanır
async function isBypassed(host) {
  if (!SESSION) return false;
  const r = await SESSION.get("bypass");
  const map = r.bypass || {};
  return !!(map[host] && map[host] > Date.now());
}

async function addBypass(host) {
  if (!SESSION) return;
  const r = await SESSION.get("bypass");
  const map = r.bypass || {};
  map[host] = Date.now() + 30 * 60 * 1000;
  await SESSION.set({ bypass: map });
}

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch (_) { return ""; }
}

function newVisitId() {
  const a = new Uint8Array(12);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function isBackendUrl(url) {
  const base = await PG.apiBase();
  return url.startsWith(base);
}

function openWarning(tabId, url, result) {
  const params = new URLSearchParams({ tab: String(tabId), url });
  const target = EXT.runtime.getURL("warning.html") + "?" + params.toString();
  // Sonucu oturum deposunda tut: uyarı sayfası bulguları buradan okur
  const save = SESSION
    ? SESSION.set({ ["warn_" + tabId]: { url, result } }).catch(() => {})
    : Promise.resolve();
  save.finally(() => {
    setTimeout(() => EXT.tabs.update(tabId, { url: target }).catch(() => {}), 0);
  });
}

// ---------------------------------------------------------------- 1) URL analizi
async function onBeforeRequest(details) {
  if (details.tabId < 0) return {};
  const url = details.url;
  if (await isBackendUrl(url)) return {};

  // Yönlendirme zinciri sayacı
  const rd = redirects.get(details.tabId);
  const redirectCount = rd && rd.target === url ? rd.count : 0;
  if (!rd || rd.target !== url) redirects.delete(details.tabId);

  const settings = await getSettings();
  const visitId = newVisitId();
  if (!settings.protection_enabled) {
    await setTabState(details.tabId, { url, visitId, status: "skipped", reason: "Koruma kapalı" });
    return {};
  }
  if (await isBypassed(hostOf(url))) {
    await setTabState(details.tabId, { url, visitId, status: "skipped",
      reason: "Kullanıcı bu site için uyarıyı geçti (30 dk)" });
    return {};
  }

  await setTabState(details.tabId, { url, visitId, status: "pending", redirectCount });
  try {
    const result = await PG.api("/analyze/url", {
      method: "POST", body: { url, visit_id: visitId }, timeoutMs: PG.URL_TIMEOUT_MS
    });
    const cur = await getTabState(details.tabId);
    if (!cur || cur.visitId !== visitId) return {}; // kullanıcı hızla başka sayfaya geçti
    await setTabState(details.tabId, { url, visitId, status: "ok", stage: "url", result, redirectCount });
    if (result.action === "block") {
      openWarning(details.tabId, url, result);
      return { cancel: true };
    }
  } catch (err) {
    const cur = await getTabState(details.tabId);
    if (cur && cur.visitId === visitId) {
      await setTabState(details.tabId, { url, visitId, status: "error", error: err.message, redirectCount });
    }
  }
  return {};
}

if (CAN_BLOCK_WEBREQUEST) {
  EXT.webRequest.onBeforeRequest.addListener(
    onBeforeRequest,
    { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] },
    ["blocking"]
  );
} else {
  // Chromium (Brave/Chrome/Edge) MV3 engelleyici webRequest'i desteklemez;
  // karar "block" olursa openWarning sekmeyi anında uyarı sayfasına yönlendirir.
  EXT.webRequest.onBeforeRequest.addListener(
    (details) => { onBeforeRequest(details); },
    { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] }
  );
}

EXT.webRequest.onBeforeRedirect.addListener((d) => {
  if (d.tabId < 0) return;
  const prev = redirects.get(d.tabId);
  redirects.set(d.tabId, { target: d.redirectUrl, count: (prev ? prev.count : 0) + 1 });
}, { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] });

// ---------------------------------------------------------------- 2) sayfa analizi
async function analyzePage(tabId, url, page) {
  const settings = await getSettings();
  let st = await getTabState(tabId);
  if (!settings.protection_enabled || !settings.analyze_pages) return { state: st };
  if (st && st.status === "skipped") return { state: st };
  if (await isBypassed(hostOf(url))) return { state: st };

  // SPA / yönlendirme sonrası URL değiştiyse yeni ziyaret kimliği
  const sameVisit = st && st.url && hostOf(st.url) === hostOf(url);
  const visitId = sameVisit ? st.visitId : newVisitId();
  const redirectCount = sameVisit ? (st.redirectCount || 0) : 0;
  try {
    const result = await PG.api("/analyze/page", {
      method: "POST",
      body: { url, visit_id: visitId, redirect_count: redirectCount, page },
      timeoutMs: PG.PAGE_TIMEOUT_MS
    });
    st = { url, visitId, status: "ok", stage: "page", result, redirectCount };
    await setTabState(tabId, st);
    if (result.action === "block") {
      openWarning(tabId, url, result);
      return { state: st, blocked: true };
    }
    return { state: st, banner: result.action === "warn" ? result : null };
  } catch (err) {
    // URL aşamasında sonuç varsa koru; yoksa hata durumuna geç
    if (!st || st.status !== "ok") {
      st = { url, visitId, status: "error", error: err.message, redirectCount };
      await setTabState(tabId, st);
    } else {
      st.pageError = err.message;
      await setTabState(tabId, st);
    }
    return { state: st, banner: st.result && st.result.action === "warn" ? st.result : null };
  }
}

// ---------------------------------------------------------------- mesajlar
EXT.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== "string") return false;
  const reply = (promise) => {
    Promise.resolve(promise).then(
      (res) => sendResponse(res),
      (err) => sendResponse({ error: err && err.message ? err.message : String(err) })
    );
    return true;
  };
  switch (msg.type) {
    case "page_features":
      if (!sender.tab || sender.tab.id === undefined) return false;
      return reply(analyzePage(sender.tab.id, msg.url, msg.page));

    case "get_state":
      return reply(getTabState(msg.tabId));

    case "rescan":
      return reply((async () => {
        const tab = await EXT.tabs.get(msg.tabId);
        if (!tab.url || !/^https?:/.test(tab.url)) return { error: "Bu sayfa analiz edilemez" };
        const visitId = newVisitId();
        try {
          const result = await PG.api("/analyze/url", {
            method: "POST", body: { url: tab.url, visit_id: visitId }, timeoutMs: PG.PAGE_TIMEOUT_MS
          });
          await setTabState(msg.tabId, { url: tab.url, visitId, status: "ok", stage: "url", result });
          // DOM özelliklerini yeniden topla (content script yanıt verirse sayfa analizi yapılır)
          try { await EXT.tabs.sendMessage(msg.tabId, { type: "collect" }); } catch (_) {}
          return await getTabState(msg.tabId);
        } catch (err) {
          const st = { url: tab.url, visitId, status: "error", error: err.message };
          await setTabState(msg.tabId, st);
          return st;
        }
      })());

    case "health":
      return reply(PG.api("/health", { timeoutMs: 1500 })
        .then((h) => ({ ok: true, health: h }))
        .catch((e) => ({ ok: false, error: e.message })));

    case "proceed_anyway":
      return reply((async () => {
        const host = hostOf(msg.url);
        if (!host) return { ok: false };
        await addBypass(host);
        await EXT.tabs.update(msg.tabId, { url: msg.url });
        return { ok: true };
      })());

    case "settings_updated":
      return reply(syncSettingsFromBackend());

    default:
      return false;
  }
});

// ---------------------------------------------------------------- sağ tık: bağlantıyı tara
// Bağlantıya gidilmeden yalnızca URL analizi yapılır (backend siteyi ziyaret etmez).
const MENU_ID = "phishguard-scan-link";

function createMenus() {
  if (!EXT.contextMenus) return;
  // Firefox ve Chromium MV3'te removeAll bir Promise döndürür (geri çağırma kullanılmaz)
  Promise.resolve(EXT.contextMenus.removeAll()).then(() => {
    EXT.contextMenus.create({
      id: MENU_ID,
      title: "PhishGuard AI ile bağlantıyı tara",
      contexts: ["link"],
      targetUrlPatterns: ["http://*/*", "https://*/*"]
    });
  }).catch(() => {});
}

if (EXT.contextMenus) {
  EXT.contextMenus.onClicked.addListener((info) => {
    if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
    const url = EXT.runtime.getURL("scan.html") + "?url=" + encodeURIComponent(info.linkUrl);
    EXT.windows.create({ url, type: "popup", width: 440, height: 640 }).catch(() => EXT.tabs.create({ url }));
  });
}

// ---------------------------------------------------------------- kurulum
EXT.runtime.onInstalled.addListener(async () => {
  createMenus();
  await syncSettingsFromBackend();
  // MV3'te site izinleri kurulumda verilmemiş olabilir -> kurulum sayfası
  const ok = await EXT.permissions.contains({ origins: ["http://*/*", "https://*/*"] });
  if (!ok) {
    EXT.tabs.create({ url: EXT.runtime.getURL("settings.html?setup=1") });
  }
});

EXT.runtime.onStartup.addListener(() => { syncSettingsFromBackend(); createMenus(); });
