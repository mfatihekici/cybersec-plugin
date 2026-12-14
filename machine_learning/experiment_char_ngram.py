"""
Deney: Alan adının KARAKTER N-GRAM'ları ile Logistic Regression
       vs elle tasarlanmış DOMAIN özellikleri (LR ve XGBoost).

Fikir: "secure-login", "verify-acc", "-giris", "0nline" gibi kalıpları elle
özellik yazmadan, alan adını 2-5 harflik parçalara bölerek öğrenmek.
Her iki yöntem de YALNIZCA kayıtlı alan adını (eTLD+1) görür; aynı grup
tabanlı bölme kullanılır -> adil karşılaştırma.

Bu bir DENEYDİR: sonuç daha iyiyse backend'e entegrasyon ayrıca yapılmalıdır
(model metin girdisi aldığı için prediction.py'de küçük bir uyarlama gerekir).

Kullanım (proje kökünden, eğitim verisi indirildikten sonra):
    python -m machine_learning.experiment_char_ngram
    python -m machine_learning.experiment_char_ngram --sample 60000   # hızlı

Gerçek dünya seti (data/realworld/*.csv) varsa onun üzerinde de ölçer.
Çıktı: machine_learning/reports/char_ngram_experiment.md / .json
"""

from __future__ import annotations

import argparse
import csv
import json
import time
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from backend.feature_extractor import URLParseError, extract_url_features, parse_url
from machine_learning import evaluate as ev
from machine_learning.preprocessing import (drop_correlated, group_split, load_raw, prepare,
                                            url_feature_list)

ROOT = Path(__file__).resolve().parent
DEFAULT_DATA = ROOT / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
REPORTS = ROOT / "reports"
RW = ROOT.parent / "data" / "realworld"


def realworld_set():
    """Gerçek dünya seti (varsa): (alan_adları, sayısal_özellikler, etiketler)"""
    ph, lg = RW / "phishing_feed.csv", RW / "legit_urls.csv"
    if not ph.exists() or not lg.exists():
        return None
    urls, y = [], []
    for path, label in ((ph, 1), (lg, 0)):
        with open(path, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                urls.append(r["url"])
                y.append(label)
    doms, feats, ys = [], [], []
    for u, l in zip(urls, y):
        try:
            p = parse_url(u)
        except URLParseError:
            continue
        doms.append(p.registered_domain)
        feats.append(extract_url_features(p))
        ys.append(l)
    import pandas as pd
    return doms, pd.DataFrame(feats), np.array(ys)


def summarize(y, s, tag):
    m = ev.compute_metrics(y, s)
    return {"set": tag, "roc_auc": m["roc_auc"], "f1@0.5": m["f1"], "fpr@0.5": m["fpr"],
            "recall@FPR1%": ev.recall_at_fpr(y, s, 0.01)["recall"],
            "recall@FPR5%": ev.recall_at_fpr(y, s, 0.05)["recall"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(DEFAULT_DATA))
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    df = load_raw(args.data)
    if args.sample and args.sample < len(df):
        df = df.sample(args.sample, random_state=args.seed)
    data = prepare(df)
    sp = group_split(data.y, data.groups, seed=args.seed)
    tr, te = sp["train"], sp["test"]
    domains = np.array(data.groups)                     # kayıtlı alan adı metni
    cols, _ = drop_correlated(data.X_url[url_feature_list(["domain"])].iloc[tr])
    Xn = data.X_url[cols]

    models = {
        "CharNgram-LR (alan adı metni)": (
            Pipeline([("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3,
                                                sublinear_tf=True, max_features=300_000)),
                      ("clf", LogisticRegression(C=4.0, max_iter=3000))]), "text"),
        "DOMAIN özellikleri - LR": (
            Pipeline([("sc", StandardScaler()), ("clf", LogisticRegression(max_iter=3000))]), "num"),
        "DOMAIN özellikleri - XGBoost": (
            XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, tree_method="hist",
                          eval_metric="logloss", n_jobs=-1, random_state=args.seed), "num"),
    }
    rw = realworld_set()
    rows = []
    for name, (model, kind) in models.items():
        Xtr = domains[tr] if kind == "text" else Xn.iloc[tr]
        Xte = domains[te] if kind == "text" else Xn.iloc[te]
        t0 = time.perf_counter()
        model.fit(Xtr, data.y[tr])
        fit_s = time.perf_counter() - t0
        s = model.predict_proba(Xte)[:, 1]
        r = {"model": name, "train_s": round(fit_s, 1), **summarize(data.y[te], s, "PhiUSIIL test")}
        rows.append(r)
        print(r)
        if rw:
            d, f, y = rw
            Xrw = np.array(d) if kind == "text" else f[cols]
            rr = {"model": name, "train_s": "", **summarize(y, model.predict_proba(Xrw)[:, 1], "Gerçek dünya")}
            rows.append(rr)
            print(rr)

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "char_ngram_experiment.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    L = ["# Deney: karakter n-gram vs elle tasarlanmış alan adı özellikleri", "",
         "Her iki yöntem de yalnızca kayıtlı alan adını görür; grup tabanlı bölme.", "",
         "| Model | Küme | ROC-AUC | Recall @FPR1% | Recall @FPR5% | FPR @0.5 | Eğitim (s) |", "|---|---|---|---|---|---|---|"]
    L += [f"| {r['model']} | {r['set']} | {r['roc_auc']:.4f} | {r['recall@FPR1%']:.3f} | {r['recall@FPR5%']:.3f} | "
          f"{r['fpr@0.5']:.3f} | {r['train_s']} |" for r in rows]
    (REPORTS / "char_ngram_experiment.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
