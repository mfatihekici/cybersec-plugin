/* PhishGuard AI - sağ tık "bağlantıyı tara" sonuç penceresi.
 * Bağlantıya GİDİLMEZ: yalnızca adres backend'e gönderilir (URL aşaması).
 * Bu yüzden sayfa içeriği (giriş formu vb.) değerlendirilemez; sonuç bir ön kontroldür. */
"use strict";

(async () => {
  await PG.applyTheme();
  const root = document.getElementById("content");
  const url = new URLSearchParams(location.search).get("url") || "";
  document.getElementById("closeBtn").addEventListener("click", () => window.close());

  const show = (...nodes) => root.replaceChildren(...nodes.filter(Boolean));  // null -> "null" yazmasın
  if (!/^https?:\/\//i.test(url)) {
    show(PG.el("div", { class: "notice error", text: "Yalnızca http:// ve https:// bağlantıları taranabilir." }));
    return;
  }

  let r;
  try {
    r = await PG.api("/analyze/url", { method: "POST", body: { url }, timeoutMs: 4000 });
  } catch (e) {
    show(PG.el("div", { class: "notice error" }, [
      PG.el("strong", { text: "Analiz yapılamadı. Bu bağlantı GÜVENLİ olarak işaretlenmedi. " }),
      `(${e.message}) Backend'i start.bat ile başlatıp tekrar deneyin.`
    ]));
    return;
  }

  const info = PG.levelInfo(r.risk_level);
  const findings = (r.rules && r.rules.findings) || [];
  const ml = r.ml || {};
  const verdict = r.risk_level === "low"
    ? "Adreste belirgin bir risk göstergesi bulunmadı. Açtıktan sonra giriş veya ödeme sayfasında yine dikkatli olun."
    : r.risk_level === "suspicious"
      ? "Adres şüpheli görünüyor. Açarsanız kişisel bilgi girmeden önce alan adını kontrol edin."
      : "Bu bağlantıyı açmamanız önerilir.";

  show(
    PG.el("div", { class: "gauge-wrap" }, [
      PG.gauge(r.risk_score, r.risk_level),
      PG.el("div", { class: "stack", style: "margin:0" }, [
        PG.el("span", { class: "pill lvl-" + r.risk_level, text: info.label }),
        PG.el("div", { class: "host", text: r.host }),
        PG.el("div", { class: "muted small", text: url.length > 90 ? url.slice(0, 90) + "…" : url })
      ])
    ]),
    PG.el("div", { class: r.risk_level === "low" ? "notice info" : "notice error", text: verdict }),
    r.blacklist && r.blacklist.matched
      ? PG.el("div", { class: "notice error", text: `Kara listede (${r.blacklist.source}).` }) : null,
    PG.el("div", { class: "card" }, [
      PG.el("h3", { text: `Kural tabanlı bulgular (${findings.length})` }),
      findings.length ? PG.el("ul", { class: "list" }, findings.slice(0, 8).map(PG.findingItem))
        : PG.el("p", { class: "muted small", text: "Kural tabanlı risk göstergesi bulunmadı." })
    ]),
    PG.el("div", { class: "card" }, [
      PG.el("h3", { text: "Alan adı bağlamı" }),
      PG.el("p", { class: "small", text: (r.reputation && r.reputation.note) || "-" }),
      ml.available
        ? PG.el("ul", { class: "list" }, (ml.top_features || []).filter((t) => t.contribution > 0).map((t) =>
            PG.el("li", { class: "small", text: `▲ ${t.label}: ${t.value_text}` + (t.baseline_text ? ` (${t.baseline_text})` : "") })))
        : PG.el("p", { class: "muted small", text: "Model yüklü değil." })
    ]),
    PG.el("p", { class: "muted small", text: r.score_note })
  );
})();
