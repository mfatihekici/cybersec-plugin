"""
Sayfa modelinin GERÇEK meşru giriş sayfalarındaki yanlış alarm oranı.

Her sayfa için:
  1. Sayfa özellikleri GERÇEK extension/content.js ile (jsdom) çıkarılır,
  2. Tam backend hattından geçirilir (kurallar + kara liste + ML + itibar + karar),
  3. Sonuçlar ayrı bir geçici veri tabanına yazılır (kişisel geçmişiniz kirlenmez).

Raporlanan:
  * Eklentinin bu meşru sayfalarda ne yapacağı (izin / uyarı / engelleme),
  * Sayfa modelinin HAM puanı (itibar indirimi öncesi) -> modelin kendi yanlış alarmı,
  * Popüler (top) ve az bilinen (tail) siteler ayrı.

Ön koşullar:
    python -m scripts.build_login_set
    Node.js (nodejs.org, LTS) + cd tests/js && npm install
Kullanım:
    python -m scripts.evaluate_login_pages
Çıktı: machine_learning/reports/login_pages_eval.md / .json
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOGIN_CSV = ROOT / "data" / "realworld" / "login_pages.csv"
HARNESS = ROOT / "tests" / "js" / "content_harness.js"
REPORTS = ROOT / "machine_learning" / "reports"


def extract_features(rows):
    """content.js'i jsdom'da toplu çalıştırır; {file: page_features} döndürür."""
    node = shutil.which("node")
    if not node:
        sys.exit("Node.js bulunamadı. nodejs.org'dan LTS sürümünü kurun, sonra: cd tests/js && npm install")
    env = dict(os.environ)
    nm = ROOT / "tests" / "js" / "node_modules"
    if nm.exists():
        env["NODE_PATH"] = str(nm)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump([{"file": str(ROOT / r["file"]), "url": r["url"]} for r in rows], f)
        lst = f.name
    proc = subprocess.run([node, str(HARNESS), "--batch", lst], capture_output=True, text=True,
                          env=env, encoding="utf-8")
    if proc.returncode != 0 and "Cannot find module 'jsdom'" in proc.stderr:
        sys.exit("jsdom kurulu değil: cd tests/js && npm install")
    out = {}
    for line in proc.stdout.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "page" in d:
            out[d["file"]] = d["page"]
    return out


def main() -> int:
    if not LOGIN_CSV.exists():
        print("Önce: python -m scripts.build_login_set")
        return 1
    with open(LOGIN_CSV, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    feats = extract_features(rows)
    print(f"{len(feats)}/{len(rows)} sayfa için özellik çıkarıldı.")

    # Ayrı geçici veri tabanı + test istemcisi (backend'in tam hattı)
    tmp = Path(tempfile.mkdtemp(prefix="pg_login_eval_"))
    os.environ["PHISHGUARD_DB_PATH"] = str(tmp / "eval.db")
    os.environ["PHISHGUARD_ALLOWED_HOSTS"] = "127.0.0.1,localhost,testserver"
    os.environ["PHISHGUARD_RATE_LIMIT"] = "100000"
    from fastapi.testclient import TestClient
    from backend.main import app

    results = []
    with TestClient(app) as c:
        health = c.get("/health").json()
        for r in rows:
            page = feats.get(str(ROOT / r["file"]))
            if page is None:
                continue
            b = c.post("/analyze/page", json={"url": r["url"], "page": page}).json()
            if "risk_level" not in b:
                continue
            results.append({
                "domain": r["domain"], "group": r["group"], "rank": int(r["rank"]),
                "level": b["risk_level"], "action": b["action"], "score": b["risk_score"],
                "ml_raw": b["ml"].get("score"), "ml_adj": b["ml"].get("adjusted_score"),
                "findings": [f["id"] for f in b["rules"]["findings"]],
                "strong": b["strong_evidence"],
            })
    if not results:
        print("Değerlendirilecek sayfa yok.")
        return 1

    def summary(items):
        n = len(items)
        act = Counter(i["action"] for i in items)
        lv = Counter(i["level"] for i in items)
        raw = [i["ml_raw"] for i in items if i["ml_raw"] is not None]
        return {"n": n,
                "action": {k: act.get(k, 0) for k in ("allow", "warn", "block")},
                "level": {k: lv.get(k, 0) for k in ("low", "suspicious", "high", "critical")},
                "ml_raw_ge_30": sum(x >= 30 for x in raw), "ml_raw_ge_60": sum(x >= 60 for x in raw),
                "ml_raw_n": len(raw)}

    groups = {"tümü": results, "popüler (top)": [r for r in results if r["group"] == "top"],
              "az bilinen (tail)": [r for r in results if r["group"] == "tail"]}
    sums = {g: summary(v) for g, v in groups.items() if v}
    top_findings = Counter(f for r in results if r["action"] != "allow" for f in r["findings"]).most_common(8)

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "login_pages_eval.json").write_text(json.dumps(
        {"health": health, "summary": sums, "results": results, "top_findings": top_findings},
        indent=2, ensure_ascii=False), encoding="utf-8")
    pct = lambda a, n: f"%{100 * a / max(n, 1):.1f}"
    L = [f"# Meşru giriş sayfalarında yanlış alarm ({datetime.now():%Y-%m-%d %H:%M})", "",
         f"Modeller: {health['models']}, itibar listesi: {health.get('reputation_entries', 0):,} alan adı.",
         "Tüm sayfalar meşru sitelerin gerçek giriş sayfalarıdır; ideal sonuç hepsinin 'izin' almasıdır.", "",
         "| Grup | Sayfa | İzin | Uyarı | Engel | Ham sayfa modeli ≥30 | Ham sayfa modeli ≥60 |",
         "|---|---|---|---|---|---|---|"]
    for g, s in sums.items():
        L.append(f"| {g} | {s['n']} | {pct(s['action']['allow'], s['n'])} | {pct(s['action']['warn'], s['n'])} | "
                 f"{pct(s['action']['block'], s['n'])} | {pct(s['ml_raw_ge_30'], s['ml_raw_n'])} | "
                 f"{pct(s['ml_raw_ge_60'], s['ml_raw_n'])} |")
    L += ["", "**Ham sayfa modeli**: itibar indirimi ve kurallar olmadan yalnızca modelin puanı. "
          "Bu sütun yüksekse model PhiUSIIL'deki 'meşru = ana sayfa' artefaktını öğrenmiş demektir.", "",
          "## Uyarı/engellemeye en çok yol açan kural bulguları", ""]
    L += [f"- `{f}`: {n}" for f, n in top_findings] or ["- (yok)"]
    blocked = [r for r in results if r["action"] == "block"][:15]
    if blocked:
        L += ["", "## Engellenen meşru sayfalar (ilk 15)", "",
              "| Alan adı | Grup | Puan | Ham ML | Bulgular |", "|---|---|---|---|---|"]
        L += [f"| {r['domain']} | {r['group']} | {r['score']:.0f} | {r['ml_raw'] or '-'} | {', '.join(r['findings'][:3]) or '-'} |"
              for r in blocked]
    L += ["", "Sınırlamalar: statik HTML (JavaScript çalıştırılmadı); jsdom'da `innerText` olmadığı için "
          "anahtar kelime taraması `textContent` ile yapıldı (script metinleri dahil, bir miktar fazla tetikleyebilir)."]
    (REPORTS / "login_pages_eval.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
