/* PhishGuard AI - açılır pencere */
"use strict";

const $ = (id) => document.getElementById(id);
let currentTab = null;

const gauge = (score, level) => PG.gauge(score, level);
const findingItem = (f) => PG.findingItem(f);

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
  root.append(actionsCard(r));
  root.append(PG.el("p", { class: "muted small", text: r.score_note }));
}

/** Tek tıkla güvenilir liste / phishing bildirimi (ikinci tıklamayla onay). */
function actionsCard(r) {
  const msg = PG.el("div", { class: "small muted" });
  const confirmClick = (btn, label, fn) => {
    let armed = false;
    btn.addEventListener("click", async () => {
      if (!armed) {
        armed = true;
        btn.textContent = "Emin misiniz? Tekrar tıklayın";
        setTimeout(() => { armed = false; btn.textContent = label; }, 4000);
        return;
      }
      btn.disabled = true;
      try { await fn(); } catch (e) { msg.textContent = "İşlem başarısız: " + e.message; btn.disabled = false; }
    });
  };
  const after = async (text) => {
    msg.textContent = text;
    await EXT.runtime.sendMessage({ type: "settings_updated" });
    const st = await EXT.runtime.sendMessage({ type: "rescan", tabId: currentTab.id });
    setTimeout(async () => render(await EXT.runtime.sendMessage({ type: "get_state", tabId: currentTab.id }) || st), 900);
  };
  const buttons = [];
  if (r.allowlisted) {
    const b = PG.el("button", { class: "btn", text: "Güvenilir listeden çıkar" });
    confirmClick(b, "Güvenilir listeden çıkar", async () => {
      const s = await PG.api("/settings");
      s.allowlist = (s.allowlist || []).filter((d) => d !== r.domain);
      await PG.api("/settings", { method: "PUT", body: s });
      await after("Güvenilir listeden çıkarıldı.");
    });
    buttons.push(b);
  } else {
    const trust = PG.el("button", { class: "btn", text: "Güvenilir siteye ekle" });
    confirmClick(trust, "Güvenilir siteye ekle", async () => {
      await PG.api("/feedback", { method: "POST", body: {
        url: currentTab.url, kind: "false_positive", add_to_allowlist: true, risk_score: r.risk_score } });
      await after(`${r.domain} güvenilir listeye eklendi.`);
    });
    buttons.push(trust);
  }
  if (!(r.blacklist && r.blacklist.matched)) {
    const report = PG.el("button", { class: "btn danger", text: "Phishing olarak bildir" });
    confirmClick(report, "Phishing olarak bildir", async () => {
      await PG.api("/feedback", { method: "POST", body: { url: currentTab.url, kind: "phishing", risk_score: r.risk_score } });
      await after(`${r.host} yerel kara listeye eklendi.`);
    });
    buttons.push(report);
  }
  return PG.el("div", { class: "card" }, [
    PG.el("h3", { text: "Geri bildirim" }),
    PG.el("div", { class: "row wrap" }, buttons),
    msg
  ]);
}

async function refreshBackendStatus() {
  const res = await EXT.runtime.sendMessage({ type: "health" });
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
  [currentTab] = await EXT.tabs.query({ active: true, currentWindow: true });
  const st = currentTab ? await EXT.runtime.sendMessage({ type: "get_state", tabId: currentTab.id }) : null;
  render(st);
  refreshBackendStatus();
}

$("rescanBtn").addEventListener("click", async () => {
  if (!currentTab) return;
  $("rescanBtn").disabled = true;
  render({ status: "pending" });
  const st = await EXT.runtime.sendMessage({ type: "rescan", tabId: currentTab.id });
  // Sayfa analizi birkaç yüz ms sonra tamamlanır; güncel durumu tekrar oku
  setTimeout(async () => {
    render(await EXT.runtime.sendMessage({ type: "get_state", tabId: currentTab.id }) || st);
    $("rescanBtn").disabled = false;
  }, 900);
  refreshBackendStatus();
});
$("dashBtn").addEventListener("click", () => { EXT.tabs.create({ url: EXT.runtime.getURL("dashboard.html") }); window.close(); });
$("settingsBtn").addEventListener("click", () => { EXT.runtime.openOptionsPage(); window.close(); });
$("themeBtn").addEventListener("click", async () => {
  const order = ["auto", "light", "dark"];
  const cur = await PG.getLocal("theme", "auto");
  await EXT.storage.local.set({ theme: order[(order.indexOf(cur) + 1) % order.length] });
  PG.applyTheme();
});

load();
