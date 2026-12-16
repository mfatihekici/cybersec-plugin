/*
 * PhishGuard AI - içerik betiği (document_end: DOM ayrıştırıldı, görseller
 * yüklenmemiş olabilir). Ham HTML'e en yakın anı yakalamak için seçildi;
 * veri setindeki sayımlar sunucudan indirilen ham HTML üzerinden yapılmıştır.
 *
 * GİZLİLİK KURALLARI (kesin):
 *  - Hiçbir input/textarea/select DEĞERİ okunmaz (.value kullanılmaz).
 *  - Çerez, localStorage, oturum anahtarı okunmaz.
 *  - Sayfa metni yalnızca yerelde anahtar kelime var/yok kontrolü için taranır;
 *    metnin kendisi gönderilmez.
 *  - Gönderilen tek metin, e-posta ve rakamları maskelenmiş sayfa başlığıdır.
 */
(() => {
  "use strict";
  if (window.top !== window) return; // yalnızca üst çerçeve
  const EXT = globalThis.browser || globalThis.chrome;

  const SOCIAL = ["facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com",
    "youtube.com", "tiktok.com", "t.me", "wa.me"];
  const RE_BANK = /\b(bank|banka|bankacılık|bankacilik|iban|internet şubesi|internet subesi|account number)\b/i;
  const RE_PAY = /\b(pay|payment|ödeme|odeme|kredi kartı|kredi karti|credit card|cvv|checkout|fatura)\b/i;
  const RE_CRYPTO = /\b(crypto|bitcoin|btc|ethereum|wallet|cüzdan|cuzdan|seed phrase|metamask|kripto)\b/i;
  const RE_COPYRIGHT = /(©|&copy;|copyright|telif hakk)/i;
  const MAX_TEXT = 50000;
  // Hassas alan tespiti: YALNIZCA öznitelikler (name/id/autocomplete/placeholder)
  // incelenir; alanın DEĞERİ asla okunmaz.
  const RE_CARD = /(^cc-|card|kart|ccnum|cc[-_]?number|cvv|cvc|cvv2|security[-_]?code|expir|son[-_]?kullanma)/i;
  const RE_IDENTITY = /(tckn|tc[-_ ]?kimlik|tc[-_]?no|kimlik[-_ ]?no|national[-_]?id|identity[-_]?number|iban|ssn)/i;
  const NON_TEXT = new Set(["hidden", "submit", "button", "checkbox", "radio", "image", "reset", "file", "range", "color"]);

  function fieldSignature(el) {
    return [el.getAttribute("name"), el.getAttribute("id"), el.getAttribute("autocomplete"),
      el.getAttribute("placeholder"), el.getAttribute("aria-label")].filter(Boolean).join(" ");
  }
  const MAX_SCRIPT_TEXT = 200000;

  function sanitizeTitle(t) {
    return String(t || "")
      .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, "[eposta]")
      .replace(/\d{3,}/g, "0")
      .trim()
      .slice(0, 120);
  }

  function classifyHref(raw) {
    const v = (raw || "").trim().toLowerCase();
    if (!v || v === "#" || v.startsWith("#") || v.startsWith("javascript:")) return "empty";
    if (/^[a-z][a-z0-9+.-]*:/.test(v) || v.startsWith("//")) return "absolute";
    return "relative";
  }

  function addHost(map, url) {
    try {
      const h = new URL(url, location.href).hostname.toLowerCase();
      if (!h) return;
      if (!(h in map) && Object.keys(map).length >= 100) return; // şema sınırı
      map[h] = (map[h] || 0) + 1;
    } catch (_) { /* geçersiz URL */ }
  }

  function isInvisible(el) {
    const st = (el.getAttribute("style") || "").replace(/\s/g, "").toLowerCase();
    if (st.includes("display:none") || st.includes("visibility:hidden")) return true;
    const w = parseInt(el.getAttribute("width") || "", 10);
    const h = parseInt(el.getAttribute("height") || "", 10);
    if ((!isNaN(w) && w <= 1) || (!isNaN(h) && h <= 1)) return true;
    const r = el.getBoundingClientRect();
    return r.width <= 1 && r.height <= 1;
  }

  function collect() {
    const d = document;
    const page = {
      title: sanitizeTitle(d.title),
      form_count: 0, login_form_count: 0, password_field_count: 0,
      card_field_count: 0, identity_field_count: 0,
      hidden_input_count: d.querySelectorAll("input[type=hidden i]").length,
      has_submit_button: false,
      form_action_hosts: [], empty_form_action_count: 0, suspicious_form_action_count: 0,
      iframe_count: 0, invisible_iframe_count: 0,
      hidden_element_count: d.querySelectorAll(
        "[hidden],[style*='display:none' i],[style*='display: none' i],[style*='visibility:hidden' i],[style*='visibility: hidden' i]"
      ).length,
      link_hosts: {}, relative_link_count: 0, empty_link_count: 0,
      resource_hosts: {}, relative_resource_count: 0,
      img_count: d.images.length,
      css_count: d.querySelectorAll("link[rel~=stylesheet i], style").length,
      js_count: d.scripts.length,
      has_favicon: !!d.querySelector("link[rel~=icon i]"),
      has_description: !!d.querySelector("meta[name=description i][content]"),
      has_copyright: false, has_social_net: false,
      has_bank_kw: false, has_pay_kw: false, has_crypto_kw: false,
      meta_refresh: false, meta_refresh_external: false,
      js_redirect_hint_count: 0, popup_hint_count: 0
    };

    // --- Formlar (yalnızca yapı; değerler OKUNMAZ) ---
    const forms = Array.from(d.forms);
    page.form_count = forms.length;
    page.password_field_count = d.querySelectorAll("input[type=password i]").length;
    for (const el of d.querySelectorAll("input, select")) {
      const type = (el.getAttribute("type") || "text").toLowerCase();
      if (NON_TEXT.has(type) || type === "password") continue;
      const sig = fieldSignature(el);
      if (!sig) continue;
      if (RE_CARD.test(sig)) page.card_field_count++;
      else if (RE_IDENTITY.test(sig)) page.identity_field_count++;
    }
    const hosts = new Set();
    for (const f of forms) {
      if (f.querySelector("input[type=password i]")) page.login_form_count++;
      if (f.querySelector("input[type=submit i], button[type=submit i], button:not([type])")) {
        page.has_submit_button = true;
      }
      const action = (f.getAttribute("action") || "").trim();
      const low = action.toLowerCase();
      if (!action || action === "#" || low === "about:blank") {
        page.empty_form_action_count++;
      } else if (/^(javascript|data|mailto|blob):/.test(low)) {
        page.suspicious_form_action_count++;
      } else {
        try { hosts.add(new URL(action, location.href).hostname.toLowerCase()); } catch (_) {}
      }
    }
    if (!page.has_submit_button) {
      page.has_submit_button = !!d.querySelector("input[type=submit i], button[type=submit i]");
    }
    page.form_action_hosts = Array.from(hosts).slice(0, 20);

    // --- Iframe'ler ---
    const iframes = d.querySelectorAll("iframe, frame");
    page.iframe_count = iframes.length;
    iframes.forEach((f) => { if (isInvisible(f)) page.invisible_iframe_count++; });

    // --- Bağlantılar ---
    for (const a of d.querySelectorAll("a")) {
      const raw = a.getAttribute("href");
      const kind = classifyHref(raw);
      if (kind === "empty") { page.empty_link_count++; continue; }
      if (kind === "relative") { page.relative_link_count++; continue; }
      addHost(page.link_hosts, raw);
      if (!page.has_social_net) {
        try {
          const h = new URL(raw, location.href).hostname.toLowerCase();
          page.has_social_net = SOCIAL.some((s) => h === s || h.endsWith("." + s));
        } catch (_) {}
      }
    }

    // --- Kaynaklar (görsel, script, stil) ---
    const resources = [
      ...Array.from(d.querySelectorAll("img[src]"), (e) => e.getAttribute("src")),
      ...Array.from(d.querySelectorAll("script[src]"), (e) => e.getAttribute("src")),
      ...Array.from(d.querySelectorAll("link[rel~=stylesheet i][href]"), (e) => e.getAttribute("href"))
    ];
    for (const r of resources) {
      if (!r || r.startsWith("data:")) continue;
      if (classifyHref(r) === "relative") page.relative_resource_count++;
      else addHost(page.resource_hosts, r);
    }

    // --- Meta refresh ---
    const meta = d.querySelector("meta[http-equiv=refresh i]");
    if (meta) {
      page.meta_refresh = true;
      const m = /url\s*=\s*['"]?([^'";]+)/i.exec(meta.getAttribute("content") || "");
      if (m) {
        try {
          const h = new URL(m[1], location.href).hostname.toLowerCase();
          const cur = location.hostname.toLowerCase();
          page.meta_refresh_external = !(h === cur || h.endsWith("." + cur) || cur.endsWith("." + h));
        } catch (_) {}
      }
    }

    // --- Satır içi script ipuçları (yalnızca sayım) ---
    let scriptText = "";
    for (const s of d.querySelectorAll("script:not([src])")) {
      scriptText += s.textContent || "";
      if (scriptText.length > MAX_SCRIPT_TEXT) break;
    }
    page.js_redirect_hint_count = (scriptText.match(/(window\.location|location\.href\s*=|location\.replace\()/g) || []).length;
    page.popup_hint_count = (scriptText.match(/window\.open\(/g) || []).length;

    // --- Anahtar kelimeler (metin GÖNDERİLMEZ, yalnızca var/yok) ---
    const body = d.body;
    const raw = body ? (typeof body.innerText === "string" ? body.innerText : body.textContent) : "";
    const text = (raw || "").slice(0, MAX_TEXT) + " " + d.title;
    page.has_bank_kw = RE_BANK.test(text);
    page.has_pay_kw = RE_PAY.test(text);
    page.has_crypto_kw = RE_CRYPTO.test(text);
    page.has_copyright = RE_COPYRIGHT.test(text);
    return page;
  }

  // --- Uyarı bandı (Shadow DOM: sayfa stilleri etkilemez) ---
  const COLORS = { suspicious: ["#f9a825", "#1a1a1a"], high: ["#ef6c00", "#fff"], critical: ["#c62828", "#fff"] };
  const LABELS = { suspicious: "Şüpheli site", high: "Yüksek riskli site", critical: "Kritik riskli site" };

  function showBanner(result, customText) {
    if (!result || !COLORS[result.risk_level]) return;
    const old = document.getElementById("phishguard-ai-banner");
    if (old) old.remove();
    const host = document.createElement("div");
    host.id = "phishguard-ai-banner";
    host.style.cssText = "all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    const [bg, fg] = COLORS[result.risk_level];
    const bar = document.createElement("div");
    bar.setAttribute("style", `font:14px/1.4 system-ui,sans-serif;background:${bg};color:${fg};` +
      "padding:10px 14px;display:flex;gap:12px;align-items:center;box-shadow:0 2px 6px rgba(0,0,0,.3)");
    const msg = document.createElement("div");
    msg.style.flex = "1";
    const strong = document.createElement("strong");
    strong.textContent = `PhishGuard AI: ${LABELS[result.risk_level]} (${Math.round(result.risk_score)}/100). `;
    msg.appendChild(strong);
    const reasons = (result.rules && result.rules.findings || []).slice(0, 2).map((f) => f.title);
    msg.appendChild(document.createTextNode(customText ||
      (reasons.length ? "Neden: " + reasons.join(", ") + ". Kişisel bilgi girmeden önce adresi kontrol edin."
        : "Kişisel bilgi girmeden önce adresi kontrol edin. Ayrıntılar için eklenti simgesine tıklayın.")));
    const close = document.createElement("button");
    close.textContent = "Kapat";
    close.setAttribute("style", `background:transparent;color:${fg};border:1px solid ${fg};border-radius:4px;padding:4px 10px;cursor:pointer`);
    close.addEventListener("click", () => host.remove());
    bar.append(msg, close);
    root.appendChild(bar);
    (document.body || document.documentElement).appendChild(host);
  }

  // --- Analiz ve dinamik sayfa takibi -------------------------------------
  let lastResult = null;          // backend'in bu sayfa için son kararı
  let lastUrl = location.href;
  let lastSensitiveSig = "";
  let reanalyzeCount = 0;
  const MAX_REANALYZE = 5;        // SPA'larda sonsuz yeniden analizi önlemek için üst sınır

  function isSensitiveField(el) {
    if (!el || el.tagName === undefined) return false;
    const tag = el.tagName.toLowerCase();
    if (tag !== "input" && tag !== "select") return false;
    const type = (el.getAttribute("type") || "text").toLowerCase();
    if (type === "password") return true;
    if (NON_TEXT.has(type)) return false;
    const sig = fieldSignature(el);
    return !!sig && (RE_CARD.test(sig) || RE_IDENTITY.test(sig));
  }

  /** Sayfadaki hassas alanların özeti (değer okunmaz; yalnızca sayım). */
  function sensitiveSignature() {
    let n = 0;
    for (const el of document.querySelectorAll("input, select")) if (isSensitiveField(el)) n++;
    return String(n);
  }

  async function analyze() {
    try {
      const page = collect();
      lastSensitiveSig = sensitiveSignature();
      const resp = await EXT.runtime.sendMessage({ type: "page_features", url: location.href, page });
      if (resp && resp.state && resp.state.result) lastResult = resp.state.result;
      if (resp && resp.banner) showBanner(resp.banner);
    } catch (_) {
      /* arka plan betiği yanıt vermedi; popup durumu gösterir */
    }
  }

  // Sayfa açıldıktan SONRA eklenen giriş/ödeme formları (modal, SPA) ve
  // sayfa yenilenmeden değişen adresler (history.pushState) için yeniden analiz.
  let debounce = null;
  function scheduleCheck() {
    clearTimeout(debounce);
    debounce = setTimeout(() => {
      if (reanalyzeCount >= MAX_REANALYZE) return;
      if (location.href !== lastUrl) {
        lastUrl = location.href;
        reanalyzeCount++;
        analyze();
      } else if (sensitiveSignature() !== lastSensitiveSig) {
        reanalyzeCount++;
        analyze();
      }
    }, 800);
  }
  new MutationObserver(scheduleCheck).observe(document.documentElement, { childList: true, subtree: true });
  window.addEventListener("popstate", scheduleCheck);
  window.addEventListener("hashchange", scheduleCheck);

  // --- Anlık koruma: riskli sayfada hassas alana odaklanma ve form gönderimi ---
  const isRisky = (r) => !!r && !r.allowlisted && ["suspicious", "high", "critical"].includes(r.risk_level);
  let focusWarned = false;
  document.addEventListener("focusin", (e) => {
    if (focusWarned || !isRisky(lastResult) || !isSensitiveField(e.target)) return;
    focusWarned = true;
    showBanner(lastResult, "Bu sayfa riskli bulundu. Parola, kart veya kimlik bilgisi girmeden önce " +
      "adres çubuğundaki alan adının gerçekten beklediğiniz kurum olduğundan emin olun.");
  }, true);

  const confirmedForms = new WeakSet();
  function externalTarget(form) {
    try {
      const h = new URL(form.getAttribute("action") || location.href, location.href).hostname.toLowerCase();
      const cur = location.hostname.toLowerCase();
      return (h === cur || h.endsWith("." + cur) || cur.endsWith("." + h)) ? null : h;
    } catch (_) { return null; }
  }
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement) || confirmedForms.has(form)) return;
    if (!isRisky(lastResult)) return;
    const hasSensitive = Array.from(form.querySelectorAll("input, select")).some(isSensitiveField);
    if (!hasSensitive) return;
    const target = externalTarget(form);
    if (!target && !["high", "critical"].includes(lastResult.risk_level)) return;
    // İlk gönderim durdurulur; kullanıcı bilerek tekrar gönderirse izin verilir.
    e.preventDefault();
    e.stopImmediatePropagation();
    confirmedForms.add(form);
    showBanner(lastResult, (target ? `Bu form bilgilerinizi "${target}" adresine gönderiyor. ` : "") +
      "Gönderim PhishGuard AI tarafından durduruldu. Siteden eminseniz formu tekrar gönderin.");
  }, true);

  EXT.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === "collect") {
      analyze();
      sendResponse({ ok: true });
      return false;
    }
    return undefined;
  });

  analyze();
})();
