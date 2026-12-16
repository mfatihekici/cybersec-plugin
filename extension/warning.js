/* PhishGuard AI - uyarı (engelleme) sayfası */
"use strict";

(async () => {
  const params = new URLSearchParams(location.search);
  const tabId = parseInt(params.get("tab") || "-1", 10);
  const url = params.get("url") || "";
  let host = "";
  try { host = new URL(url).hostname; } catch (_) { host = "(geçersiz adres)"; }
  document.getElementById("domain").textContent = host;

  let data = null;
  if (EXT.storage.session) {
    const r = await EXT.storage.session.get("warn_" + tabId);
    data = r["warn_" + tabId] || null;
  }
  const result = data && data.url === url ? data.result : null;

  if (result) {
    const info = PG.levelInfo(result.risk_level);
    document.getElementById("headline").textContent = `${info.label}: bu site engellendi`;
    if (result.risk_level === "high") document.body.classList.add("lvl-bg-high");
    document.getElementById("scoreLine").textContent =
      `Risk puanı: ${Math.round(result.risk_score)}/100 · Seviye: ${info.label}` +
      (result.blacklist && result.blacklist.matched ? " · Kara listede" : "");
    const reasons = document.getElementById("reasons");
    const findings = (result.rules && result.rules.findings) || [];
    if (result.blacklist && result.blacklist.matched) {
      reasons.append(PG.el("li", {}, [PG.el("span", { class: "finding-title", text: "Adres yerel kara listede bulunuyor" })]));
    }
    findings.slice(0, 8).forEach((f) => reasons.append(PG.el("li", {}, [
      PG.el("span", { class: "finding-title", text: f.title }),
      f.detail ? PG.el("div", { class: "muted small", text: f.detail }) : null
    ])));
    if (!reasons.children.length) {
      reasons.append(PG.el("li", { text: "Kural tabanlı bulgu yok; karar makine öğrenmesi modelinin puanına dayanıyor." }));
    }
    const ml = document.getElementById("mlReasons");
    const feats = (result.ml && result.ml.top_features) || [];
    if (result.ml && result.ml.available) {
      ml.append(PG.el("li", { class: "small", text: `${result.ml.model_name} model puanı: ${Math.round(result.ml.score)}/100` }));
    }
    feats.filter((t) => t.contribution > 0).forEach((t) =>
      ml.append(PG.el("li", { text: `${t.label}: ${t.value_text}` + (t.baseline_text ? ` (${t.baseline_text})` : "") })));
    if (!ml.children.length) ml.append(PG.el("li", { class: "muted", text: "Model açıklaması yok." }));
    document.getElementById("note").textContent = result.score_note || "";
  } else {
    document.getElementById("scoreLine").textContent = "Analiz ayrıntıları bulunamadı.";
  }

  // Engellenen istek geçmişe eklenmez; bir önceki kayıt güvenli sayfadır.
  // Geçmiş yoksa (yeni sekme) sekme kapatılır.
  document.getElementById("backBtn").addEventListener("click", async () => {
    if (history.length > 1) { history.back(); return; }
    const t = await EXT.tabs.getCurrent();
    if (t) EXT.tabs.remove(t.id);
  });
  document.getElementById("proceedBtn").addEventListener("click", async () => {
    if (!/^https?:\/\//i.test(url)) return;
    const ok = confirmProceed();
    if (!ok) return;
    await EXT.runtime.sendMessage({ type: "proceed_anyway", tabId, url });
  });

  // Yanlış alarm: alan adını güvenilir listeye ekle ve siteye geç (iki tıklamayla onay)
  let trustArmed = false;
  document.getElementById("trustBtn").addEventListener("click", async () => {
    const btn = document.getElementById("trustBtn");
    if (!/^https?:\/\//i.test(url)) return;
    if (!trustArmed) {
      trustArmed = true;
      btn.textContent = "Emin misiniz? Bu alan adı bir daha uyarılmayacak. Tekrar tıklayın";
      setTimeout(() => { trustArmed = false; btn.textContent = "Bu bir hata: güvenilir listeye ekle"; }, 5000);
      return;
    }
    btn.disabled = true;
    try {
      await PG.api("/feedback", { method: "POST", body: {
        url, kind: "false_positive", add_to_allowlist: true,
        risk_score: result ? result.risk_score : null } });
      await EXT.runtime.sendMessage({ type: "settings_updated" });
      await EXT.runtime.sendMessage({ type: "proceed_anyway", tabId, url });
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "Eklenemedi: " + e.message;
    }
  });

  // Tarayıcı diyalogu (confirm) yerine ikinci tıklama ile onay
  let armed = false;
  function confirmProceed() {
    const btn = document.getElementById("proceedBtn");
    if (armed) return true;
    armed = true;
    btn.textContent = "Emin misiniz? Devam etmek için tekrar tıklayın";
    setTimeout(() => { armed = false; btn.textContent = "Riski anlıyorum, yine de devam et"; }, 5000);
    return false;
  }
})();
