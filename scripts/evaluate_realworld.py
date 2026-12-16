"""
Gerçek dünya test seti değerlendirmesi + Deney 3 (kural / kara liste / ML / hibrit).

Girdi:
    data/realworld/phishing_feed.csv   (scripts.collect_feeds ile 3-4 gün toplanır)
    data/realworld/legit_urls.csv      (scripts.build_legit_set)
    machine_learning/models/url_model.joblib (varsa)
    backend/data/tranco.csv            (varsa; itibar sinyali)

Kullanım (backend'in ÇALIŞMASI GEREKMEZ; modüller doğrudan kullanılır):
    python -m scripts.evaluate_realworld
    python -m scripts.evaluate_realworld --max-per-class 2000

Yöntem:
  * Kara listenin adil ölçümü için ZAMANSAL bölme: feed'in ilk yarısında görülen
    host'lar kara liste olur; değerlendirme yalnızca SONRA görülen phishing
    URL'leri üzerinde yapılır (gerçekte kara liste ancak bilinen tehditleri yakalar).
  * Meşru set iki gruba ayrı raporlanır: "top" (çok popüler) ve "tail"
    (itibar listesinde olmayan az bilinen siteler). İtibar sinyalinin adil
    değerlendirmesi tail grubundadır.
  * Yalnızca URL aşaması ölçülür (sayfa içeriği yok); bu bir alt sınırdır.

Çıktı: machine_learning/reports/realworld_eval.md ve .json
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from datetime import datetime
from pathlib import Path
from typing import Dict, List

import numpy as np
from sklearn.metrics import roc_auc_score

from backend import config
from backend.feature_extractor import URLParseError, extract_url_features, parse_url, url_context
from backend.prediction import ModelManager
from backend.reputation import Reputation
from backend.risk_engine import (combine, decide_action, has_strong_evidence, level_for,
                                 rule_score, scale_probability, url_rules)
from backend.schemas import SettingsModel

ROOT = Path(__file__).resolve().parent.parent
RW = ROOT / "data" / "realworld"
REPORTS = ROOT / "machine_learning" / "reports"
CONFIGS = ["kural", "kara_liste", "ml", "ml+itibar", "hibrit_itibarsiz", "hibrit"]
BANDS = {"şüpheli (>=30)": 30, "yüksek (>=60)": 60}


def load_csv(path: Path) -> List[Dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def score_url(url: str, mm: ModelManager, rep: Reputation, bl_hosts: set) -> Dict:
    p = parse_url(url)
    feats = extract_url_features(p)
    findings = url_rules(feats, url_context(p))
    r = rule_score(findings)
    host = p.host_no_www
    in_bl = host in bl_hosts
    info = rep.lookup(host, p.registered_domain)
    model = mm.get("url")
    ml = ml_rep = None
    if model is not None:
        inputs = {**feats, "domain_text": p.registered_domain}
        prob = float(model.model.predict_proba(
            __import__("pandas").DataFrame([[inputs[f] for f in model.feature_names]],
                                           columns=model.feature_names))[0, 1])
        ml = scale_probability(prob, model.thresholds)
        ml_rep = ml * info["factor"]
    s = {
        "kural": min(90.0, r * 0.9),
        "kara_liste": 100.0 if in_bl else 0.0,
        "ml": ml,
        "ml+itibar": ml_rep,
        "hibrit_itibarsiz": combine(ml, r, in_bl, False)[0],
        "hibrit": combine(ml_rep, r, in_bl, False)[0],
    }
    strong = has_strong_evidence(findings, in_bl)
    action, _ = decide_action(level_for(s["hibrit"]), SettingsModel(), stage="url",
                              strong=strong, sensitive=None)
    return {"scores": s, "url_stage_block": action == "block", "rank": info["rank"]}


def metrics(y: np.ndarray, s: np.ndarray) -> Dict:
    out = {"roc_auc": float(roc_auc_score(y, s)) if len(set(y)) > 1 else None}
    for name, t in BANDS.items():
        pred = s >= t
        tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
        out[name] = {"recall": tp / max(int((y == 1).sum()), 1),
                     "fpr": fp / max(int((y == 0).sum()), 1),
                     "precision": tp / max(tp + fp, 1)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-per-class", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    feed_p, legit_p = RW / "phishing_feed.csv", RW / "legit_urls.csv"
    if not feed_p.exists() or not legit_p.exists():
        print("Eksik veri. Önce: python -m scripts.collect_feeds (birkaç gün) ve "
              "python -m scripts.build_legit_set")
        return 1
    rng = random.Random(args.seed)
    feed = sorted(load_csv(feed_p), key=lambda r: r["first_seen"])
    legit = load_csv(legit_p)

    # Zamansal bölme: ilk yarı -> kara liste, ikinci yarı -> değerlendirme
    times = sorted({r["first_seen"] for r in feed})
    cutoff = times[len(times) // 2] if len(times) > 1 else None
    if cutoff:
        bl_rows = [r for r in feed if r["first_seen"] < cutoff]
        test_phish = [r for r in feed if r["first_seen"] >= cutoff]
    else:                                     # tek toplama: kara liste ölçülemez
        bl_rows, test_phish = [], feed
    bl_hosts = set()
    for r in bl_rows:
        try:
            bl_hosts.add(parse_url(r["url"]).host_no_www)
        except URLParseError:
            pass
    rng.shuffle(test_phish)
    rng.shuffle(legit)
    test_phish = test_phish[: args.max_per_class]
    legit = legit[: args.max_per_class]

    mm = ModelManager(config.MODELS_DIR)
    rep = Reputation(config.TRANCO_PATH, config.SHARED_HOSTING_PATH, config.TRANCO_MAX_RANK)
    rows = []
    for label, items in ((1, test_phish), (0, legit)):
        for it in items:
            try:
                res = score_url(it["url"], mm, rep, bl_hosts)
            except URLParseError:
                continue
            rows.append({"y": label, "group": it.get("group", "phishing"), "kind": it.get("kind", ""), **res})
    y = np.array([r["y"] for r in rows])
    results = {}
    for cfg in CONFIGS:
        if rows[0]["scores"][cfg] is None:
            results[cfg] = None
            continue
        s = np.array([r["scores"][cfg] for r in rows], dtype=float)
        results[cfg] = {"all": metrics(y, s)}
        for grp in ("top", "tail"):
            mask = (y == 1) | np.array([r["group"] == grp for r in rows])
            results[cfg][grp] = metrics(y[mask], s[mask])

    # URL aşamasında engelleme (karar mantığı: kesin kanıt gerekir)
    blk = np.array([r["url_stage_block"] for r in rows])
    url_block = {"phishing_blocked": float(blk[y == 1].mean()) if (y == 1).any() else 0.0,
                 "legit_blocked": float(blk[y == 0].mean()) if (y == 0).any() else 0.0}
    # Deney 6 (gerçek dünya): hibrit puanda farklı eşikler
    s_h = np.array([r["scores"]["hibrit"] for r in rows])
    thr_table = [{"esik": t, "recall": float((s_h[y == 1] >= t).mean()),
                  "fpr": float((s_h[y == 0] >= t).mean())} for t in range(10, 100, 10)]

    meta = {"tarih": datetime.now().isoformat(timespec="minutes"),
            "phishing_test": int((y == 1).sum()), "legit_test": int((y == 0).sum()),
            "legit_top": sum(1 for r in rows if r["group"] == "top"),
            "legit_tail": sum(1 for r in rows if r["group"] == "tail"),
            "blacklist_hosts": len(bl_hosts), "cutoff": cutoff,
            "model": mm.get("url").model_name if mm.get("url") else None,
            "model_error": mm.errors.get("url"), "tranco_loaded": rep.available}
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "realworld_eval.json").write_text(json.dumps(
        {"meta": meta, "results": results, "url_stage_block": url_block, "threshold_table": thr_table},
        indent=2, ensure_ascii=False), encoding="utf-8")

    L = [f"# Gerçek dünya değerlendirmesi ({meta['tarih']})", "",
         f"- Phishing (değerlendirme, zamansal bölme sonrası): {meta['phishing_test']:,}",
         f"- Meşru: {meta['legit_test']:,} (popüler {meta['legit_top']:,}, az bilinen {meta['legit_tail']:,})",
         f"- Kara liste (ilk yarıdaki host'lar): {meta['blacklist_hosts']:,}  | kesim: {meta['cutoff']}",
         f"- URL modeli: {meta['model'] or 'YOK (' + str(meta['model_error']) + ')'} | Tranco: {meta['tranco_loaded']}",
         "- Yalnızca URL aşaması ölçülmüştür (sayfa içeriği analizi ek kanıt sağlar).", "",
         "## Deney 3 - Yöntem karşılaştırması", "",
         "| Yöntem | Meşru grubu | ROC-AUC | Recall (≥30) | FPR (≥30) | Recall (≥60) | FPR (≥60) |",
         "|---|---|---|---|---|---|---|"]
    for cfg in CONFIGS:
        if results[cfg] is None:
            L.append(f"| {cfg} | - | model yok | | | | |")
            continue
        for grp in ("all", "top", "tail"):
            m = results[cfg][grp]
            auc = f"{m['roc_auc']:.3f}" if m["roc_auc"] is not None else "-"
            a, b = m["şüpheli (>=30)"], m["yüksek (>=60)"]
            L.append(f"| {cfg} | {grp} | {auc} | {a['recall']:.3f} | {a['fpr']:.3f} | {b['recall']:.3f} | {b['fpr']:.3f} |")
    L += ["", "## URL aşamasında engelleme (kesin kanıt kuralıyla)", "",
          f"- Phishing'in engellenen oranı: %{url_block['phishing_blocked']*100:.1f}",
          f"- Meşru sitelerin engellenen oranı: %{url_block['legit_blocked']*100:.2f}", "",
          "## Deney 6 (gerçek dünya) - Hibrit puanda eşiklerin etkisi", "",
          "| Eşik | Recall | FPR |", "|---|---|---|"]
    L += [f"| {r['esik']} | {r['recall']:.3f} | {r['fpr']:.3f} |" for r in thr_table]
    (REPORTS / "realworld_eval.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    print(f"\n[kaydedildi] {REPORTS / 'realworld_eval.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
