/*
 * PhishGuard AI - eklenti sayfaları ve arka plan betiği için ortak yardımcılar.
 * Bu dosya background (manifest) ve popup/warning/settings/dashboard sayfalarına
 * <script src="common.js"> ile yüklenir. Content script'e YÜKLENMEZ.
 */
"use strict";

const EXT = globalThis.browser || globalThis.chrome;

const PG = {
  DEFAULT_API: "http://127.0.0.1:8000",
  URL_TIMEOUT_MS: 1500,   // URL analizi gezinmeyi bekletir; kısa tutulur
  PAGE_TIMEOUT_MS: 4000,

  LEVELS: {
    low:        { label: "Düşük risk",        color: "#2e7d32", text: "#ffffff" },
    suspicious: { label: "Şüpheli",           color: "#f9a825", text: "#1a1a1a" },
    high:       { label: "Yüksek risk",       color: "#ef6c00", text: "#ffffff" },
    critical:   { label: "Kritik risk",       color: "#c62828", text: "#ffffff" },
    unknown:    { label: "Analiz edilemedi",  color: "#757575", text: "#ffffff" }
  },

  DEFAULT_SETTINGS: {
    protection_enabled: true,
    auto_block: true,
    block_level: "high",
    warn_on_suspicious: true,
    analyze_pages: true,
    history_enabled: true,
    warn_only_on_sensitive_pages: true,
    domain_age_lookup: false,
    allowlist: []
  },

  /** storage.local'dan değer okur (varsayılanla). */
  async getLocal(key, fallback) {
    const r = await EXT.storage.local.get(key);
    return r[key] === undefined ? fallback : r[key];
  },

  async apiBase() {
    const base = await PG.getLocal("apiBase", PG.DEFAULT_API);
    return String(base).replace(/\/+$/, "");
  },

  /**
   * Backend'e istek. Hata türleri: err.kind = "network" | "timeout" | "http"
   * Not: Backend'e kimlik bilgisi/çerez gönderilmez (credentials: "omit").
   */
  async api(path, { method = "GET", body = undefined, timeoutMs = 3000 } = {}) {
    const base = await PG.apiBase();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let resp;
    try {
      resp = await fetch(base + path, {
        method,
        headers: body !== undefined ? { "Content-Type": "application/json" } : {},
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
        credentials: "omit",
        cache: "no-store"
      });
    } catch (e) {
      const err = new Error(e.name === "AbortError" ? "Backend zaman aşımı" : "Backend'e bağlanılamadı");
      err.kind = e.name === "AbortError" ? "timeout" : "network";
      throw err;
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    try { data = await resp.json(); } catch (_) { data = null; }
    if (!resp.ok) {
      const err = new Error((data && data.detail) || ("HTTP " + resp.status));
      err.kind = "http";
      err.status = resp.status;
      throw err;
    }
    return data;
  },

  /** Güvenli DOM üretimi: metin her zaman textContent ile yazılır (XSS yok). */
  el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "style") node.setAttribute("style", v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const c of [].concat(children)) {
      if (c === null || c === undefined || c === false) continue;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return node;
  },

  /** Açık/koyu tema: "auto" sistem tercihini izler. */
  async applyTheme() {
    const theme = await PG.getLocal("theme", "auto");
    const dark = theme === "dark" || (theme === "auto" &&
      window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  },

  /** 0-100 puan için dairesel gösterge (SVG). Yalnızca sayfalarda kullanılır. */
  gauge(score, level) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 100 100");
    svg.setAttribute("class", "gauge");
    const color = PG.levelInfo(level).color;
    const r = 40, c = 2 * Math.PI * r;
    const mk = (stroke) => {
      const e = document.createElementNS(NS, "circle");
      for (const [k, v] of Object.entries({ cx: 50, cy: 50, r, fill: "none", stroke, "stroke-width": 10 })) e.setAttribute(k, v);
      return e;
    };
    const bg = mk("var(--border)");
    const fg = mk(color);
    fg.setAttribute("stroke-linecap", "round");
    const frac = score === null ? 0 : Math.max(0, Math.min(100, score)) / 100;
    fg.setAttribute("stroke-dasharray", `${c * frac} ${c}`);
    fg.setAttribute("transform", "rotate(-90 50 50)");
    const t = document.createElementNS(NS, "text");
    t.setAttribute("x", 50); t.setAttribute("y", 56); t.setAttribute("text-anchor", "middle");
    t.setAttribute("style", "font-size:24px;font-weight:700;fill:var(--text)");
    t.textContent = score === null ? "?" : String(Math.round(score));
    svg.append(bg, fg, t);
    return svg;
  },

  findingItem(f) {
    return PG.el("li", {}, [
      PG.el("span", { class: "sev sev-" + f.severity, text: f.severity.toUpperCase() }),
      PG.el("span", { class: "finding-title", text: f.title }),
      f.detail ? PG.el("div", { class: "muted small", text: f.detail }) : null
    ]);
  },

  levelInfo(level) {
    return PG.LEVELS[level] || PG.LEVELS.unknown;
  },

  formatTime(iso) {
    try {
      return new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z")
        .toLocaleString("tr-TR", { dateStyle: "short", timeStyle: "short" });
    } catch (_) { return iso; }
  }
};
