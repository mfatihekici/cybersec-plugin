/* PhishGuard AI - açılır pencere */
"use strict";

const $ = (id) => document.getElementById(id);
let currentTab = null;

/** 0-100 puan için yarım daire gösterge (SVG). */
function gauge(score, level) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 100 100");
  svg.setAttribute("class", "gauge");
  const color = PG.levelInfo(level).color;
  const r = 40, c = 2 * Math.PI * r;
  const bg = document.createElementNS(NS, "circle");
  bg.setAttribute("cx", 50); bg.setAttribute("cy", 50); bg.setAttribute("r", r);
  bg.setAttribute("fill", "none"); bg.setAttribute("stroke", "var(--border)"); bg.setAttribute("stroke-width", 10);
  const fg = document.createElementNS(NS, "circle");
  fg.setAttribute("cx", 50); fg.setAttribute("cy", 50); fg.setAttribute("r", r);
  fg.setAttribute("fill", "none"); fg.setAttribute("stroke", color); fg.setAttribute("stroke-width", 10);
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
}

function findingItem(f) {
  return PG.el("li", {}, [
    PG.el("span", { class: "sev sev-" + f.severity, text: f.severity.toUpperCase() }),
    PG.el("span", { class: "finding-title", text: f.title }),
    f.detail ? PG.el("div", { class: "muted small", text: f.detail }) : null
  ]);
}

function render(st) {
  const root = $("content");
  root.replaceChildren();
  if (!currentTab || !/^https?:/.test(currentTab.url || "")) {
    root.append(PG.el("p", { class: "muted", text: "Bu sayfa (tarayıcı iç sayfası) analiz edilmez." }));
    return;
  }
  if (!st) {
    root.append(PG.el("div", { class: "notice info", text: "Bu sekme için henüz analiz yok. 'Yeniden tara' ile başlatabilirsiniz." }));
    return;
  }
  if (st.status === "pending") {
    root.append(PG.el("p", { class: "muted", text: "Analiz ediliyor…" }));
    return;
  }
  if (st.status === "skipped") {
    root.append(PG.el("div", { class: "notice info", text: "Analiz yapılmadı: " + (st.reason || "") }));
    return;
  }
  if (st.status === "error" || !st.result) {
    root.append(
      PG.el("div", { class: "row" }, [gauge(null, "unknown"), PG.el("div", {}, [
        PG.el("span", { class: "pill lvl-unknown", text: PG.LEVELS.unknown.label }),
        PG.el("div", { class: "host", text: new URL(st.url).hostname })
      ])]),
      PG.el("div", { class: "notice error" }, [
        PG.el("strong", { text: "Bu site GÜVENLİ olarak işaretlenmedi. " }),
        "Backend'e ulaşılamadı veya analiz başarısız oldu (" + (st.error || "bilinmeyen hata") +
        "). start.bat ile backend'i başlatıp 'Yeniden tara'ya basın."
      ])
    );
    return;
  }

  const r = st.result;
  const info = PG.levelInfo(r.risk_level);
  root.append(PG.el("div", { class: "gauge-wrap" }, [
    gauge(r.risk_score, r.risk_level),
    PG.el("div", { class: "stack", style: "margin:0" }, [
      PG.el("span", { class: "pill lvl-" + r.risk_level, text: info.label }),
      PG.el("div", { class: "host", text: r.host }),
      PG.el("div", { class: "muted small", text:
        (r.stage === "page" ? "URL + sayfa içeriği analizi" : "Yalnızca URL analizi") +
        (r.cached ? " · önbellekten" : "") + ` · ${Math.round(r.duration_ms)} ms` })
    ])
  ]));

  if (r.allowlisted) root.append(PG.el("div", { class: "notice info", text: "Bu alan adı güvenilir listenizde." }));
  if (r.blacklist && r.blacklist.matched) {
    root.append(PG.el("div", { class: "notice error", text: `Kara liste eşleşmesi (${r.blacklist.source}: ${r.blacklist.entry})` }));
  }
  if (r.decision_note) root.append(PG.el("div", { class: "notice info", text: r.decision_note }));

  // 1) Kural tabanlı bulgular (en anlaşılır açıklama: her zaman ilk)
  const rules = r.rules.findings || [];
  root.append(PG.el("div", { class: "card" }, [
    PG.el("h3", { text: `Kural tabanlı bulgular (${rules.length})` }),
    rules.length ? PG.el("ul", { class: "list" }, rules.slice(0, 8).map(findingItem))
      : PG.el("p", { class: "muted small", text: "Kural tabanlı risk göstergesi bulunmadı." })
  ]));

  // 2) Alan adı bağlamı: popülerlik ve (açıksa) yaş
  const ctxItems = [];
  const rep = r.reputation || {};
  if (rep.available) {
    ctxItems.push(PG.el("li", { text: rep.rank ? `Popülerlik: ${rep.note}` : rep.note }));
  } else {
    ctxItems.push(PG.el("li", { class: "muted", text: "Popülerlik listesi yüklü değil (scripts/download_tranco)." }));
  }
  const age = r.domain_age || {};
  if (age.age_days !== undefined && age.age_days !== null) {
    ctxItems.push(PG.el("li", { text: `Alan adı yaşı: ${age.age_days} gün (kayıt ${age.created})` }));
  } else if (age.note || age.error) {
    ctxItems.push(PG.el("li", { class: "muted", text: "Alan adı yaşı: " + (age.error || age.note) }));
  }
  if (r.sensitive_inputs !== null && r.sensitive_inputs !== undefined) {
    ctxItems.push(PG.el("li", { text: r.sensitive_inputs
      ? "Sayfa parola, kart veya kimlik bilgisi istiyor." : "Sayfada parola, kart veya kimlik alanı yok." }));
  }
  root.append(PG.el("div", { class: "card" }, [PG.el("h3", { text: "Alan adı bağlamı" }),
    PG.el("ul", { class: "list" }, ctxItems)]));

  // 3) Makine öğrenmesi açıklaması
  const ml = r.ml || {};
  const mlCard = PG.el("div", { class: "card" }, [PG.el("h3", { text: "Model açıklaması (ortalama bir siteye göre)" })]);
  if (!ml.available) {
    mlCard.append(PG.el("p", { class: "muted small", text: "Model yüklü değil; karar yalnızca kural ve kara listeye dayanıyor." }));
  } else {
    const adj = (ml.adjusted_score !== null && ml.adjusted_score !== undefined && ml.adjusted_score !== ml.score)
      ? ` → itibar sonrası ${Math.round(ml.adjusted_score)}` : "";
    mlCard.append(PG.el("p", { class: "small muted", text:
      `${ml.model_name} · model puanı ${Math.round(ml.score)}/100${adj} · yalnızca alan adı yazımına bakar` }));
    const feats = (ml.top_features || []);
    if (feats.length) {
      mlCard.append(PG.el("ul", { class: "list" }, feats.map((t) => PG.el("li", {}, [
        PG.el("span", { class: "sev " + (t.contribution > 0 ? "sev-high" : "sev-info"),
          text: t.contribution > 0 ? "▲ RİSK" : "▼ GÜVEN" }),
        PG.el("span", { text: `${t.label}: ${t.value_text}` }),
        t.baseline_text ? PG.el("span", { class: "muted small", text: ` (${t.baseline_text})` }) : null
      ]))));
    }
  }
  root.append(mlCard);
  root.append(PG.el("p", { class: "muted small", text: r.score_note }));
}

async function refreshBackendStatus() {
  const res = await browser.runtime.sendMessage({ type: "health" });
  const el = $("backendStatus");
  el.replaceChildren();
  if (res && res.ok) {
    const m = res.health.models;
    el.append(PG.el("span", { class: "dot", style: "background:var(--low)" }),
      `Backend bağlı · model: URL ${m.url ? "✓" : "✗"} / Sayfa ${m.page ? "✓" : "✗"}`);
  } else {
    el.append(PG.el("span", { class: "dot", style: "background:var(--critical)" }),
      "Backend bağlantısı yok (" + ((res && res.error) || "?") + ")");
  }
}

async function load() {
  await PG.applyTheme();
  [currentTab] = await browser.tabs.query({ active: true, currentWindow: true });
  const st = currentTab ? await browser.runtime.sendMessage({ type: "get_state", tabId: currentTab.id }) : null;
  render(st);
  refreshBackendStatus();
}

$("rescanBtn").addEventListener("click", async () => {
  if (!currentTab) return;
  $("rescanBtn").disabled = true;
  render({ status: "pending" });
  const st = await browser.runtime.sendMessage({ type: "rescan", tabId: currentTab.id });
  // Sayfa analizi birkaç yüz ms sonra tamamlanır; güncel durumu tekrar oku
  setTimeout(async () => {
    render(await browser.runtime.sendMessage({ type: "get_state", tabId: currentTab.id }) || st);
    $("rescanBtn").disabled = false;
  }, 900);
  refreshBackendStatus();
});
$("dashBtn").addEventListener("click", () => { browser.tabs.create({ url: "dashboard.html" }); window.close(); });
$("settingsBtn").addEventListener("click", () => { browser.runtime.openOptionsPage(); window.close(); });
$("themeBtn").addEventListener("click", async () => {
  const order = ["auto", "light", "dark"];
  const cur = await PG.getLocal("theme", "auto");
  await browser.storage.local.set({ theme: order[(order.indexOf(cur) + 1) % order.length] });
  PG.applyTheme();
});

load();
