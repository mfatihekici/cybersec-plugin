/* PhishGuard AI - güvenlik paneli (harici kütüphane yok; MV3 CSP uzak script'e izin vermez) */
"use strict";

const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const LEVEL_ORDER = ["low", "suspicious", "high", "critical"];

function svgEl(tag, attrs = {}) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

function kpi(label, value, color) {
  return PG.el("div", { class: "card kpi" }, [
    PG.el("div", { class: "value", text: String(value), style: color ? `color:${color}` : undefined }),
    PG.el("div", { class: "label", text: label })
  ]);
}

function renderKpis(s) {
  $("kpis").replaceChildren(
    kpi("Toplam analiz edilen site", s.total),
    kpi("Düşük riskli", s.by_level.low, PG.LEVELS.low.color),
    kpi("Şüpheli", s.by_level.suspicious, "#b8860b"),
    kpi("Yüksek riskli", s.by_level.high, PG.LEVELS.high.color),
    kpi("Kritik riskli", s.by_level.critical, PG.LEVELS.critical.color),
    kpi("Engellenen", s.blocked),
    kpi("Ortalama analiz süresi", s.avg_duration_ms + " ms"),
    kpi("Yanlış alarm bildirimi", (s.feedback && s.feedback.false_positive) || 0),
    kpi("Phishing bildirimi", (s.feedback && s.feedback.phishing) || 0)
  );
}

/** Yığılmış sütun grafik: her gün için seviye dağılımı. */
function renderDaily(daily) {
  const W = 480, H = 200, pad = { l: 28, r: 6, t: 8, b: 28 };
  const max = Math.max(1, ...daily.map((d) => d.total));
  const bw = (W - pad.l - pad.r) / daily.length;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", role: "img",
    "aria-label": "Günlük analiz ve tespit sayıları" });
  const y = (v) => H - pad.b - (v / max) * (H - pad.t - pad.b);
  [0, Math.ceil(max / 2), max].forEach((v) => {
    svg.append(svgEl("line", { x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v), stroke: "var(--border)" }));
    const t = svgEl("text", { x: pad.l - 4, y: y(v) + 4, "text-anchor": "end" }); t.textContent = v; svg.append(t);
  });
  daily.forEach((d, i) => {
    const parts = { low: d.total - d.suspicious - d.high - d.critical, suspicious: d.suspicious, high: d.high, critical: d.critical };
    let acc = 0;
    LEVEL_ORDER.forEach((lv) => {
      const v = Math.max(0, parts[lv]);
      if (!v) return;
      const r = svgEl("rect", { x: pad.l + i * bw + 2, width: Math.max(1, bw - 4), y: y(acc + v),
        height: y(acc) - y(acc + v), fill: PG.LEVELS[lv].color, rx: 2 });
      const title = svgEl("title"); title.textContent = `${d.date} · ${PG.LEVELS[lv].label}: ${v}`;
      r.append(title); svg.append(r);
      acc += v;
    });
    if (i % 2 === 0) {
      const t = svgEl("text", { x: pad.l + i * bw + bw / 2, y: H - 10, "text-anchor": "middle" });
      t.textContent = d.date.slice(5); svg.append(t);
    }
  });
  $("dailyChart").replaceChildren(svg);
  $("dailyLegend").replaceChildren(...LEVEL_ORDER.map((lv) => PG.el("span", { class: "row", style: "gap:4px" }, [
    PG.el("span", { class: "dot", style: `background:${PG.LEVELS[lv].color}` }), PG.LEVELS[lv].label])));
}

function barRows(container, rows, colorFn) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  container.replaceChildren(...(rows.length ? rows.map((r) => PG.el("div", { class: "bar-row" }, [
    PG.el("span", { text: r.label, title: r.label, style: "overflow:hidden;text-overflow:ellipsis;white-space:nowrap" }),
    PG.el("div", { class: "bar-track" }, [PG.el("div", { class: "bar-fill",
      style: `width:${(r.value / max) * 100}%;background:${colorFn(r)}` })]),
    PG.el("span", { text: String(r.value), style: "text-align:right" })
  ])) : [PG.el("p", { class: "muted", text: "Henüz veri yok." })]));
}

let historyItems = [];

function filteredItems() {
  const q = $("searchBox").value.trim().toLowerCase();
  const lv = $("levelFilter").value;
  const ac = $("actionFilter").value;
  return historyItems.filter((it) =>
    (!q || it.host.toLowerCase().includes(q) || it.domain.toLowerCase().includes(q)) &&
    (!lv || it.risk_level === lv) &&
    (!ac || it.action === ac));
}

function renderHistory(h) {
  if (h) historyItems = h.items;
  const items = filteredItems();
  $("historyCount").textContent = `${items.length} / ${historyItems.length} kayıt`;
  h = { items };
  const body = $("historyBody");
  body.replaceChildren();
  if (!h.items.length) {
    body.append(PG.el("tr", {}, [PG.el("td", { colspan: 8, class: "muted",
      text: historyItems.length ? "Filtreye uyan kayıt yok." : "Geçmiş boş." })]));
    return;
  }
  h.items.forEach((it) => body.append(PG.el("tr", {}, [
    PG.el("td", { text: PG.formatTime(it.created_at) }),
    PG.el("td", { text: it.host }),
    PG.el("td", { text: String(Math.round(it.risk_score)) }),
    PG.el("td", {}, [PG.el("span", { class: "pill lvl-" + it.risk_level, text: PG.levelInfo(it.risk_level).label })]),
    PG.el("td", { text: it.stage === "page" ? "URL+HTML" : "URL" }),
    PG.el("td", { text: it.blocked ? "Engellendi" : (it.action === "warn" ? "Uyarıldı" : "İzin verildi") }),
    PG.el("td", { class: "small", text: it.factors.slice(0, 3).map((f) => f.title).join(", ") || "-" }),
    PG.el("td", { text: Math.round(it.duration_ms) + " ms" })
  ])));
}

function renderModelInfo(info) {
  const box = $("modelInfo");
  box.replaceChildren();
  for (const stage of ["url", "page"]) {
    const m = info.models[stage];
    if (!m || !m.available) {
      box.append(PG.el("p", { text: `${stage.toUpperCase()} modeli: yüklü değil. ${m && m.error ? m.error : ""}` }));
      continue;
    }
    const t = m.thresholds || {};
    const hm = (m.test_metrics && m.test_metrics.at_high_threshold) || {};
    box.append(PG.el("p", {}, [PG.el("strong", { text: `${stage.toUpperCase()} modeli: ${m.model_name}` }),
      PG.el("br"),
      `Eşikler (doğrulama): şüpheli ${t.suspicious}, yüksek ${t.high}, kritik ${t.critical}`,
      PG.el("br"),
      hm.recall !== undefined ? `Test (yüksek eşik): recall ${hm.recall.toFixed(3)}, FPR ${hm.fpr.toFixed(4)}, F1 ${hm.f1.toFixed(3)}` : "",
      PG.el("br"),
      `Eğitim: ${m.trained_at || "-"}`]));
  }
  box.append(PG.el("p", { class: "muted", text: info.score_note }));
}

async function load() {
  await PG.applyTheme();
  $("errorBox").hidden = true;
  try {
    const [stats, hist, info] = await Promise.all([
      PG.api("/statistics"), PG.api("/history?limit=500"), PG.api("/model/info")]);
    renderKpis(stats);
    renderDaily(stats.daily);
    barRows($("levelChart"), LEVEL_ORDER.map((lv) => ({ label: PG.LEVELS[lv].label, value: stats.by_level[lv], lv })),
      (r) => PG.LEVELS[r.lv].color);
    barRows($("factorChart"), stats.top_factors.map((f) => ({ label: f.title, value: f.count })), () => "var(--accent)");
    renderHistory(hist);
    renderModelInfo(info);
  } catch (e) {
    $("errorBox").hidden = false;
    $("errorBox").textContent = "Backend'e ulaşılamadı: " + e.message + ". start.bat ile backend'i başlatın.";
  }
}

let clearArmed = false;
$("clearBtn").addEventListener("click", async () => {
  const btn = $("clearBtn");
  if (!clearArmed) {   // onay için ikinci tıklama (tarayıcı diyalogu kullanılmaz)
    clearArmed = true;
    btn.textContent = "Emin misiniz? Tekrar tıklayın";
    setTimeout(() => { clearArmed = false; btn.textContent = "Geçmişi temizle"; }, 4000);
    return;
  }
  clearArmed = false;
  btn.textContent = "Geçmişi temizle";
  try { await PG.api("/history", { method: "DELETE" }); } catch (e) { alertBox(e); }
  load();
});
function alertBox(e) { $("errorBox").hidden = false; $("errorBox").textContent = "İşlem başarısız: " + e.message; }
$("refreshBtn").addEventListener("click", load);
["searchBox", "levelFilter", "actionFilter"].forEach((id) =>
  $(id).addEventListener(id === "searchBox" ? "input" : "change", () => renderHistory()));

/** Filtrelenmiş geçmişi CSV olarak indirir (rapor tabloları için). */
function csvCell(v) {
  const s = v === null || v === undefined ? "" : String(v);
  // Excel formül enjeksiyonunu önle (=, +, -, @ ile başlayan hücreler)
  const safe = /^[=+\-@]/.test(s) ? "'" + s : s;
  return /[";\n]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
}
$("csvBtn").addEventListener("click", () => {
  const cols = ["created_at", "host", "domain", "risk_score", "risk_level", "stage", "action", "factors", "duration_ms", "model_name"];
  const rows = filteredItems().map((it) => cols.map((c) =>
    csvCell(c === "factors" ? it.factors.map((f) => f.title).join(" | ") : it[c])).join(";"));
  // Türkçe Excel için ';' ayırıcı ve UTF-8 BOM
  const blob = new Blob(["\ufeff" + [cols.join(";"), ...rows].join("\n")], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `phishguard_gecmis_${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

load();
