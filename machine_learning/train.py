"""
PhishGuard AI - Model eğitimi ve karşılaştırma

Kullanım (proje kök klasöründen):
    python -m machine_learning.download_dataset
    python -m machine_learning.train                 # tam eğitim
    python -m machine_learning.train --fast          # hızlı deneme (küçük örneklem)

Üretilenler:
    machine_learning/models/url_model.joblib    -> /analyze/url  (yalnız URL)
    machine_learning/models/page_model.joblib   -> /analyze/page (URL + HTML)
    machine_learning/models/model_info.json
    machine_learning/reports/*.png, *.json, training_summary.md

İki ayrı model eğitmemizin sebebi: URL analizi sayfa yüklenmeden ÖNCE yapılır
ve HTML özellikleri henüz yoktur. Eksik HTML özelliklerini 0 ile doldurup tek
model kullanmak yanlış tahminlere yol açar; bu yüzden URL aşaması kendi
modeline sahiptir.
"""

from __future__ import annotations

import argparse
import json
import platform
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, GroupShuffleSplit, RandomizedSearchCV
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from backend.feature_extractor import (FEATURE_LABELS_TR, PAGE_MODEL_FEATURES, TEXT_FEATURE,
                                      model_inputs)
from machine_learning import evaluate as ev
from machine_learning.preprocessing import (
    EXCLUDED_COLUMNS,
    decide_feature_groups,
    drop_correlated,
    platform_domains,
    group_split,
    load_raw,
    prepare,
    random_split,
    run_eda,
    url_feature_list,
)

from machine_learning.sanity_urls import LEGIT_REAL_URLS

ROOT = Path(__file__).resolve().parent
DEFAULT_DATA = ROOT / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"  # --reports-dir ile değiştirilebilir
MAX_SINGLE_LATENCY_MS = 10.0  # canlı sistemde tek tahmin için üst sınır

warnings.filterwarnings("ignore", category=UserWarning)


# ---------------------------------------------------------------------------
# Model tanımları ve hiperparametre arama uzayları
# ---------------------------------------------------------------------------

def build_models(seed: int) -> Dict[str, tuple]:
    """
    (tahminci, hiperparametre dağılımı) çiftleri.
    SVM: 235 bin satırda RBF çekirdekli SVC O(n^2) maliyetlidir; bu yüzden
    doğrusal SVM (LinearSVC) kullanılır ve olasılık için iç kalibrasyonla sarılır.
    """
    return {
        "LogisticRegression": (
            Pipeline([("scaler", StandardScaler()),
                      ("clf", LogisticRegression(max_iter=3000, random_state=seed))]),
            {"clf__C": [0.01, 0.1, 1.0, 10.0], "clf__class_weight": [None, "balanced"]},
        ),
        "DecisionTree": (
            DecisionTreeClassifier(random_state=seed),
            {"max_depth": [6, 10, 14, 20, None], "min_samples_leaf": [1, 5, 20, 50],
             "criterion": ["gini", "entropy"]},
        ),
        "RandomForest": (
            RandomForestClassifier(n_jobs=-1, random_state=seed),
            {"n_estimators": [100, 200, 300], "max_depth": [10, 16, 24, None],
             "min_samples_leaf": [1, 2, 5], "max_features": ["sqrt", 0.5]},
        ),
        "LinearSVM": (
            CalibratedClassifierCV(
                Pipeline([("scaler", StandardScaler()),
                          ("svc", LinearSVC(dual="auto", max_iter=5000, random_state=seed))]),
                method="sigmoid", cv=3),
            {"estimator__svc__C": [0.01, 0.1, 1.0, 10.0]},
        ),
        "XGBoost": (
            XGBClassifier(tree_method="hist", eval_metric="logloss", n_jobs=-1,
                          random_state=seed, verbosity=0),
            {"n_estimators": [150, 300, 500], "max_depth": [4, 6, 8],
             "learning_rate": [0.03, 0.1, 0.2], "subsample": [0.8, 1.0],
             "colsample_bytree": [0.7, 1.0], "min_child_weight": [1, 5]},
        ),
    }


# Metin (alan adı) girdisi kullanan modeller
TEXT_MODELS = {"CharNgram-LR"}


def build_text_model(numeric_names: List[str], seed: int) -> tuple:
    """
    Karakter n-gram modeli: alan adını 2-5 harflik parçalara böler (TF-IDF) ve
    sayısal DOMAIN özellikleriyle birlikte Logistic Regression'a verir.
    Deneyde (experiment_char_ngram.py) PhiUSIIL testinde ROC-AUC 0,855 ile
    elle tasarlanmış özelliklerin (XGBoost 0,723) belirgin önüne geçti.
    """
    prep = ColumnTransformer([
        ("ngram", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=3,
                                  sublinear_tf=True, max_features=300_000), TEXT_FEATURE),
        ("num", StandardScaler(), numeric_names),
    ])
    pipe = Pipeline([("prep", prep), ("clf", LogisticRegression(max_iter=3000, random_state=seed))])
    return pipe, {"clf__C": [0.5, 1.0, 2.0, 4.0, 8.0], "clf__class_weight": [None, "balanced"]}


def importance_with_names(model, names: List[str]) -> tuple:
    """(özellik adları, önem değerleri); n-gram modelinde adlar dönüştürücüden alınır."""
    if isinstance(model, Pipeline) and hasattr(model[0], "get_feature_names_out") \
            and hasattr(model[-1], "coef_"):
        raw = list(model[0].get_feature_names_out())
        labels = [f"'{n[7:].strip()}' parçası" if n.startswith("ngram__")
                  else FEATURE_LABELS_TR.get(n.split("__", 1)[-1], n) for n in raw]
        return labels, np.abs(model[-1].coef_).ravel()
    return [FEATURE_LABELS_TR.get(n, n) for n in names], feature_importance(model, names)


def feature_importance(model, names: List[str]) -> np.ndarray:
    """Model türüne göre global özellik önemi."""
    if hasattr(model, "feature_importances_"):
        return np.asarray(model.feature_importances_, dtype=float)
    if isinstance(model, Pipeline) and hasattr(model[-1], "coef_"):
        return np.abs(model[-1].coef_).ravel()
    if isinstance(model, CalibratedClassifierCV):
        coefs = [np.abs(c.estimator[-1].coef_).ravel() for c in model.calibrated_classifiers_]
        return np.mean(coefs, axis=0)
    return np.zeros(len(names))


def single_thread(model):
    """
    Canlı sistemde tek satırlık tahminlerde paralel iş parçacığı açmak
    gecikmeyi artırır; eğitimden sonra n_jobs=1 yapılır.
    """
    for est in (model, getattr(model, "estimator", None)):
        if est is not None and "n_jobs" in getattr(est, "get_params", lambda: {})():
            try:
                est.set_params(n_jobs=1)
            except ValueError:
                pass
    return model


def calibrate(base_model, X_cal, y_cal, method: str):
    """Önceden eğitilmiş modeli dondurup ayrı bir kalibrasyon kümesiyle kalibre eder."""
    try:
        from sklearn.frozen import FrozenEstimator  # scikit-learn >= 1.6
        cal = CalibratedClassifierCV(FrozenEstimator(base_model), method=method)
    except ImportError:  # eski sürümler
        cal = CalibratedClassifierCV(base_model, method=method, cv="prefit")
    cal.fit(X_cal, y_cal)
    return cal


# ---------------------------------------------------------------------------
# Bir özellik kümesi için tam deney
# ---------------------------------------------------------------------------

def run_feature_set(tag: str, X: pd.DataFrame, y: np.ndarray, groups: np.ndarray,
                    splits: Dict[str, np.ndarray], fast: bool, seed: int,
                    text: np.ndarray = None) -> Dict:
    """text verilirse (kayıtlı alan adları) karakter n-gram modeli de aday olur."""
    tr, va, te = splits["train"], splits["val"], splits["test"]
    # Kopya / sabit özellikleri YALNIZCA eğitim kümesine bakarak ayıkla
    keep, dropped = drop_correlated(X.iloc[tr])
    X = X[keep]
    X_text = X.assign(**{TEXT_FEATURE: text}) if text is not None else None

    def view(model_name: str) -> pd.DataFrame:
        return X_text if model_name in TEXT_MODELS else X
    print(f"\n========== Özellik kümesi: {tag}  ({X.shape[1]} özellik, {len(dropped)} ayıklandı) ==========")
    for d in dropped:
        print(f"  [ayıklandı] {d['feature']}: {d['reason']}")
    names = list(X.columns)
    Xtr, ytr, gtr = X.iloc[tr], y[tr], groups[tr]
    Xva, yva = X.iloc[va], y[va]
    Xte, yte = X.iloc[te], y[te]

    # Hiperparametre araması büyük veride maliyetli: eğitim kümesinden örneklem
    rng = np.random.default_rng(seed)
    n_search = min(len(tr), 8000 if fast else 40000)
    search_idx = rng.choice(len(tr), size=n_search, replace=False)
    n_iter = 3 if fast else 10

    results, val_scores, test_scores, fitted, search_info = {}, {}, {}, {}, {}
    candidates_all = dict(build_models(seed))
    if X_text is not None:
        candidates_all["CharNgram-LR"] = build_text_model(list(X.columns), seed)
    for name, (est, space) in candidates_all.items():
        Xv = view(name)
        Xtr, Xva, Xte = Xv.iloc[tr], Xv.iloc[va], Xv.iloc[te]
        t0 = time.perf_counter()
        n_groups = len(set(gtr[search_idx]))
        cv = GroupKFold(n_splits=min(3, n_groups))
        search = RandomizedSearchCV(est, space, n_iter=n_iter, scoring="roc_auc", cv=cv,
                                    random_state=seed, n_jobs=-1, error_score="raise")
        search.fit(Xtr.iloc[search_idx], ytr[search_idx], groups=gtr[search_idx])
        search_s = time.perf_counter() - t0

        model = search.best_estimator_
        t0 = time.perf_counter()
        model.fit(Xtr, ytr)  # en iyi parametrelerle tam eğitim kümesinde eğitim
        train_s = time.perf_counter() - t0
        single_thread(model)

        sv = model.predict_proba(Xva)[:, 1]
        st = model.predict_proba(Xte)[:, 1]
        lat = ev.measure_latency(model, Xte)
        test_m = ev.compute_metrics(yte, st, 0.5)
        test_m.update({"train_time_s": round(train_s, 2), "search_time_s": round(search_s, 2),
                       **lat, "best_params": {k: (v if isinstance(v, (int, float, str, type(None)))
                                                  else str(v)) for k, v in search.best_params_.items()},
                       "cv_best_roc_auc": float(search.best_score_)})
        val_r = ev.recall_at_fpr(yva, sv, 0.01)
        test_m["val_recall_at_fpr1"] = val_r["recall"]
        test_m["test_recall_at_fpr1"] = ev.recall_at_fpr(yte, st, 0.01)["recall"]
        results[name], val_scores[name], test_scores[name], fitted[name] = test_m, sv, st, model
        search_info[name] = search.best_params_
        print(f"  {name:<18} AUC={test_m['roc_auc']:.4f} F1={test_m['f1']:.4f} "
              f"FPR={test_m['fpr']:.4f} FNR={test_m['fnr']:.4f} "
              f"R@FPR1%(val)={val_r['recall']:.4f} tekil={lat['single_sample_ms']:.2f}ms "
              f"eğitim={train_s:.1f}s")

    # --- Model seçimi (DOĞRULAMA kümesinde; test yalnızca raporlama için) ---
    eligible = [n for n in results if results[n]["single_sample_ms"] <= MAX_SINGLE_LATENCY_MS] or list(results)
    selected = max(eligible, key=lambda n: (round(results[n]["val_recall_at_fpr1"], 3),
                                            ev.compute_metrics(yva, val_scores[n])["roc_auc"]))
    reason = ("Doğrulama kümesinde yanlış alarm oranı %1 ile sınırlıyken en yüksek phishing "
              f"tespit oranını veren ve tekil tahmin süresi {MAX_SINGLE_LATENCY_MS} ms altında "
              "kalan model seçildi (eşitlikte ROC-AUC).")
    print(f"  -> Seçilen model: {selected}")
    Xsel = view(selected)
    names = list(Xsel.columns)
    Xtr, Xva, Xte = Xsel.iloc[tr], Xsel.iloc[va], Xsel.iloc[te]

    # --- Kalibrasyon: doğrulama kümesi grup bazlı ikiye bölünür ---
    gva = groups[va]
    gss = GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=seed)
    cal_rel, thr_rel = next(gss.split(np.arange(len(va)), yva, gva))
    base = fitted[selected]
    # İki kalibrasyon yöntemi denenir; eşik kümesinde Brier skoru düşük olan seçilir.
    # (Isotonic büyük veride esnektir ama basamaklı çıktı verir: birçok site aynı puanı alır.)
    candidates = {}
    for m in ("sigmoid", "isotonic"):
        if m == "isotonic" and len(cal_rel) < 2000:
            continue
        cal_m = calibrate(base, Xva.iloc[cal_rel], yva[cal_rel], m)
        s_m = cal_m.predict_proba(Xva.iloc[thr_rel])[:, 1]
        candidates[m] = (ev.compute_metrics(yva[thr_rel], s_m)["brier"], cal_m, s_m)
    method = min(candidates, key=lambda k: candidates[k][0])
    _, calibrated, s_thr = candidates[method]
    thresholds = ev.choose_thresholds(yva[thr_rel], s_thr)

    st_cal = calibrated.predict_proba(Xte)[:, 1]
    cal_info = {
        "method": method,
        "brier_by_method_val": {k: round(v[0], 5) for k, v in candidates.items()},
        "brier_before_test": float(ev.compute_metrics(yte, test_scores[selected])["brier"]),
        "brier_after_test": float(ev.compute_metrics(yte, st_cal)["brier"]),
        "note": ("Kalibrasyon veri setinin sınıf oranına (~%43 phishing) göre yapılmıştır. "
                 "Gerçek internette phishing oranı çok daha düşüktür; bu nedenle skor "
                 "'olasılık' değil 'risk skoru' olarak sunulur."),
    }
    sel_test = {
        "at_high_threshold": ev.compute_metrics(yte, st_cal, thresholds["high"]),
        "at_suspicious_threshold": ev.compute_metrics(yte, st_cal, thresholds["suspicious"]),
        "at_critical_threshold": ev.compute_metrics(yte, st_cal, thresholds["critical"]),
    }

    # --- Grafikler ---
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ev.plot_roc({n: (yte, s) for n, s in test_scores.items()},
                REPORTS_DIR / f"{tag}_roc.png", f"ROC eğrileri - {tag} (test)")
    ev.plot_confusion_matrices({n: results[n]["confusion_matrix"] for n in results},
                               REPORTS_DIR / f"{tag}_confusion.png", f"Karışıklık matrisleri - {tag}")
    ev.plot_metric_comparison(results, REPORTS_DIR / f"{tag}_comparison.png",
                              f"Model karşılaştırması - {tag} (test, eşik 0.5)")
    imp_names, imp_vals = importance_with_names(base, names)
    ev.plot_feature_importance(imp_names, imp_vals,
                               REPORTS_DIR / f"{tag}_feature_importance.png",
                               f"Özellik önemi - {selected}")
    ev.plot_calibration(yte, test_scores[selected], st_cal, REPORTS_DIR / f"{tag}_calibration.png")
    thr_rows = ev.threshold_table(yte, st_cal)
    ev.plot_threshold_curve(thr_rows, REPORTS_DIR / f"{tag}_thresholds.png",
                            f"Eşik - hata oranları ({tag}, test)")

    # SHAP global önem (seçilen model, test örneklemi)
    shap_global = None
    try:
        from backend.explainability import ShapExplainer
        expl = ShapExplainer(base, Xtr.sample(min(200, len(Xtr)), random_state=seed))
        sample = Xte.sample(min(500, len(Xte)), random_state=seed)
        vals = expl.shap_matrix(sample)
        if vals is None and selected in TEXT_MODELS:
            print("  [bilgi] N-gram modelinde global SHAP yerine katsayı grafiği kullanıldı "
                  f"({tag}_feature_importance.png); tekil açıklamalar backend'de üretilir.")
        if vals is not None:
            shap_global = np.abs(vals).mean(axis=0)
            ev.plot_feature_importance([FEATURE_LABELS_TR.get(n, n) for n in names], shap_global,
                                       REPORTS_DIR / f"{tag}_shap_importance.png",
                                       f"SHAP ortalama |etki| - {selected}")
    except Exception as exc:  # SHAP opsiyonel; eğitim başarısız olmasın
        print(f"  [uyarı] SHAP grafiği üretilemedi: {exc}")

    sanity = real_world_sanity_check(calibrated, names, thresholds) if tag == "url" else None
    if sanity:
        print(f"  [sağlık kontrolü] {sanity['n']} gerçek meşru adres: {sanity['flagged_high']} yüksek "
              f"(%{sanity['flagged_rate']*100:.0f}), {sanity['flagged_suspicious_or_more']} en az şüpheli "
              f"(%{sanity['suspicious_rate']*100:.0f}) -> {sanity['verdict']}")
        if sanity["verdict"] == "UYARI":
            print("  [UYARI] Model gerçek gezinmede çok yanlış alarm üretecek. Örnekler:", sanity["examples"][:5])

    bundle = {
        "model": calibrated,
        "base_model": base,
        "model_name": selected,
        "feature_set": tag,
        "feature_names": names,
        "thresholds": thresholds,
        "calibration": cal_info,
        "background": Xtr.sample(min(200, len(Xtr)), random_state=seed),
        "test_metrics": sel_test,
        "sanity_check": sanity,
        "dropped_features": dropped,
        "selection_reason": reason,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                     "xgboost": __import__("xgboost").__version__},
    }
    return {"bundle": bundle, "results": results, "selected": selected, "thresholds": thresholds,
            "sanity_check": sanity, "dropped_features": dropped,
            "calibration": cal_info, "selected_test": sel_test, "threshold_table": thr_rows,
            "shap_global": dict(zip(names, map(float, shap_global))) if shap_global is not None else None,
            "best_params": {k: {p: str(v) for p, v in d.items()} for k, d in search_info.items()},
            "fitted": fitted}


def real_world_sanity_check(calibrated_model, feature_names: List[str], thresholds: Dict) -> Dict:
    """
    Gerçek gezinme sağlık kontrolü: elle seçilmiş meşru adreslerin (derin yol,
    alt alan adı, sorgu içeren) kaçı 'yüksek risk' eşiğini aşıyor?
    Bilimsel metrik değildir; veri seti artefaktlarına karşı alarmdır.
    """
    rows = pd.DataFrame([model_inputs(u) for u in LEGIT_REAL_URLS])
    for f in feature_names:            # sayfa modeli: HTML özellikleri yok -> nötr 0
        if f not in rows.columns:
            rows[f] = 0.0
    probs = calibrated_model.predict_proba(rows[feature_names])[:, 1]
    flagged = [(u, round(float(p), 3)) for u, p in zip(LEGIT_REAL_URLS, probs) if p >= thresholds["high"]]
    n_susp = int((probs >= thresholds["suspicious"]).sum())
    rate = len(flagged) / len(LEGIT_REAL_URLS)
    susp_rate = n_susp / len(LEGIT_REAL_URLS)
    return {"n": len(LEGIT_REAL_URLS), "flagged_high": len(flagged), "flagged_rate": round(rate, 3),
            "flagged_suspicious_or_more": n_susp, "suspicious_rate": round(susp_rate, 3),
            "median_prob": round(float(np.median(probs)), 4), "examples": flagged[:10],
            "verdict": "UYARI" if (rate > 0.10 or susp_rate > 0.25) else "OK"}


def experiment_random_vs_group(X: pd.DataFrame, y: np.ndarray, groups: np.ndarray,
                               model, seed: int) -> Dict:
    """Deney 4: rastgele bölme ile grup bölme arasındaki fark (alan adı sızıntısı)."""
    from sklearn.base import clone
    out = {}
    for label, sp in (("random_split", random_split(y, seed=seed)),
                      ("group_split", group_split(y, groups, seed=seed))):
        m = clone(model).fit(X.iloc[sp["train"]], y[sp["train"]])
        s = m.predict_proba(X.iloc[sp["test"]])[:, 1]
        r = ev.compute_metrics(y[sp["test"]], s)
        out[label] = {k: r[k] for k in ("accuracy", "precision", "recall", "f1", "roc_auc", "fpr", "fnr")}
    return out


def write_summary_md(summary: Dict, path: Path) -> None:
    lines = ["# Eğitim özeti (otomatik üretildi)", "",
             f"- Tarih: {summary['trained_at']}",
             f"- Veri: {summary['data_file']}",
             f"- Satır (temizlik sonrası): {summary['prep']['n_after_cleaning']:,}",
             f"- Farklı kayıtlı alan adı: {summary['prep']['n_groups']:,}",
             "- URL özellik grubu kararları:"] + [f"  - {r}" for r in summary["group_reasons"]] + [
             f"- URL modeli eğitiminden çıkarılan platform satırları: {summary['platform_exclusion']['rows_excluded']:,} "
             f"(%{100 * (summary['platform_exclusion']['phishing_share_of_excluded'] or 0):.1f}'i phishing; "
             f"kaynak: {summary['platform_exclusion']['source']}). En çok: "
             + ", ".join(f"{k} ({v})" for k, v in list(summary['platform_exclusion']['top_domains'].items())[:8]),
             "  - Gerekçe: bu alan adlarındaki phishing etiketi platformda barındırılan içeriğe aittir, alan adına değil.", ""]
    for tag in ("url", "page"):
        if tag not in summary["feature_sets"]:
            continue
        fs = summary["feature_sets"][tag]
        lines += [f"## {tag.upper()} modeli", "",
                  "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | Eğitim (s) | Tekil tahmin (ms) |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for n, r in fs["results"].items():
            lines.append(f"| {n} | {r['accuracy']:.4f} | {r['precision']:.4f} | {r['recall']:.4f} | "
                         f"{r['f1']:.4f} | {r['roc_auc']:.4f} | {r['fpr']:.4f} | {r['fnr']:.4f} | "
                         f"{r['train_time_s']} | {r['single_sample_ms']} |")
        t = fs["thresholds"]
        lines += ["", f"Seçilen: **{fs['selected']}**. Eşikler (doğrulamadan): şüpheli={t['suspicious']}, "
                      f"yüksek={t['high']}, kritik={t['critical']}.",
                  f"Kalibrasyon ({fs['calibration']['method']}): Brier {fs['calibration']['brier_before_test']:.4f} → "
                  f"{fs['calibration']['brier_after_test']:.4f}", ""]
        sc = fs.get("sanity_check")
        if sc:
            lines += [f"**Gerçek gezinme sağlık kontrolü:** {sc['n']} elle seçilmiş meşru adresten "
                      f"{sc['flagged_high']} tanesi yüksek (%{sc['flagged_rate']*100:.0f}), "
                      f"{sc['flagged_suspicious_or_more']} tanesi en az şüpheli (%{sc['suspicious_rate']*100:.0f}) "
                      f"→ **{sc['verdict']}**. (Bilimsel metrik değildir; artefakt alarmıdır.)", ""]
        if fs.get("dropped_features"):
            lines += ["Ayıklanan kopya/sabit özellikler: " +
                      ", ".join(f"`{d['feature']}` ({d['reason']})" for d in fs["dropped_features"]), ""]
        rec = fs["thresholds"].get("recall_at")
        if rec:
            lines += [f"Eşiklerde doğrulama tespit oranı: şüpheli %{rec['suspicious']*100:.1f}, "
                      f"yüksek %{rec['high']*100:.1f}, kritik %{rec['critical']*100:.1f}", ""]
    if "experiment_split" in summary:
        lines += ["## Deney 4 - Rastgele bölme vs grup bölme (görülmemiş alan adları)", "",
                  "| Bölme | Accuracy | F1 | ROC-AUC | FPR | FNR |", "|---|---|---|---|---|---|"]
        for k, r in summary["experiment_split"].items():
            lines.append(f"| {k} | {r['accuracy']:.4f} | {r['f1']:.4f} | {r['roc_auc']:.4f} | {r['fpr']:.4f} | {r['fnr']:.4f} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    global REPORTS_DIR
    ap = argparse.ArgumentParser(description="PhishGuard AI model eğitimi")
    ap.add_argument("--data", default=str(DEFAULT_DATA))
    ap.add_argument("--fast", action="store_true", help="Küçük örneklem ve az arama (deneme amaçlı)")
    ap.add_argument("--sample", type=int, default=0, help="Veri setinden rastgele N satır kullan")
    ap.add_argument("--feature-groups", choices=["auto", "all"], default="auto",
                    help="auto: veri seti artefaktı olan URL özellik gruplarını dışla (önerilen)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--models-dir", default=str(MODELS_DIR))
    ap.add_argument("--reports-dir", default=str(REPORTS_DIR))
    ap.add_argument("--skip-split-experiment", action="store_true")
    ap.add_argument("--keep-platform-domains", action="store_true",
                    help="Popüler platform alan adlarını URL modeli eğitiminden ÇIKARMA (önerilmez)")
    args = ap.parse_args()
    REPORTS_DIR = Path(args.reports_dir)

    data_path = Path(args.data)
    if not data_path.exists():
        print(f"[HATA] Veri bulunamadı: {data_path}\nÖnce: python -m machine_learning.download_dataset")
        return 1

    df = load_raw(data_path)
    if args.sample and args.sample < len(df):
        df = df.sample(args.sample, random_state=args.seed)
    eda = run_eda(df, REPORTS_DIR)
    print("[EDA] sınıflar:", eda["class_counts"], "| artefakt kontrolü:", json.dumps(eda["artifact_check"]))
    groups, group_reasons = decide_feature_groups(eda, args.feature_groups)
    for r in group_reasons:
        print("[karar]", r)

    data = prepare(df)
    splits = group_split(data.y, data.groups, seed=args.seed)
    print(f"[bölme] train={len(splits['train']):,} val={len(splits['val']):,} test={len(splits['test']):,} "
          "(alan adları kümeler arasında ortak değil)")

    # URL modeli: platform alan adlarının satırları çıkarılır (bkz. platform_domains)
    plat, plat_note = (set(), "kapalı (--keep-platform-domains)") if args.keep_platform_domains else \
        platform_domains(ROOT.parent / "backend" / "data" / "shared_hosting.txt",
                         ROOT.parent / "backend" / "data" / "tranco.csv")
    plat_mask = np.isin(data.groups, list(plat)) if plat else np.zeros(len(data.y), dtype=bool)
    url_splits = {k: v[~plat_mask[v]] for k, v in splits.items()}
    excl = pd.Series(data.groups[plat_mask]).value_counts()
    plat_info = {"source": plat_note, "rows_excluded": int(plat_mask.sum()),
                 "phishing_share_of_excluded": round(float(data.y[plat_mask].mean()), 4) if plat_mask.any() else None,
                 "top_domains": {k: int(v) for k, v in excl.head(15).items()}}
    print(f"[platform] URL modeli eğitiminden {plat_info['rows_excluded']:,} satır çıkarıldı "
          f"(%{100 * (plat_info['phishing_share_of_excluded'] or 0):.1f}'i phishing etiketli). Kaynak: {plat_note}")
    print("           En çok:", dict(list(plat_info["top_domains"].items())[:8]))

    url_cols = url_feature_list(groups)
    sets = {"url": data.X_url[url_cols],
            "page": pd.concat([data.X_url[url_cols], data.X_page[PAGE_MODEL_FEATURES]], axis=1)}

    models_dir = Path(args.models_dir)
    models_dir.mkdir(parents=True, exist_ok=True)
    summary = {"trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "data_file": data_path.name, "eda": eda, "prep": data.report,
               "group_reasons": group_reasons, "feature_groups": groups,
               "platform_exclusion": plat_info,
               "excluded_columns": EXCLUDED_COLUMNS,
               "split_sizes": {k: int(len(v)) for k, v in splits.items()}, "feature_sets": {}}
    for tag, X in sets.items():
        out = run_feature_set(tag, X, data.y, data.groups, url_splits if tag == "url" else splits,
                              args.fast, args.seed,
                              text=np.asarray(data.groups) if tag == "url" else None)
        out["bundle"]["platform_exclusion"] = plat_info if tag == "url" else None
        out["bundle"]["feature_groups"] = groups
        out["bundle"]["group_reasons"] = group_reasons
        joblib.dump(out["bundle"], models_dir / f"{tag}_model.joblib", compress=3)
        summary["feature_sets"][tag] = {k: v for k, v in out.items() if k not in ("bundle", "fitted")}
        if tag == "url" and not args.skip_split_experiment:
            keep_rows = ~plat_mask
            summary["experiment_split"] = experiment_random_vs_group(
                X.assign(**{TEXT_FEATURE: np.asarray(data.groups)})[out["bundle"]["feature_names"]][keep_rows]
                .reset_index(drop=True), data.y[keep_rows], data.groups[keep_rows],
                out["fitted"][out["selected"]], args.seed)

    info = {tag: {"model_name": fs["selected"], "thresholds": fs["thresholds"],
                  "test_metrics_at_high": fs["selected_test"]["at_high_threshold"],
                  "calibration": fs["calibration"]}
            for tag, fs in summary["feature_sets"].items()}
    info["trained_at"] = summary["trained_at"]
    info["feature_groups"] = groups
    info["sanity_check"] = summary["feature_sets"]["url"].get("sanity_check")
    (models_dir / "model_info.json").write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
    (REPORTS_DIR / "training_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    write_summary_md(summary, REPORTS_DIR / "training_summary.md")
    print(f"\n[tamam] Modeller: {models_dir}  Raporlar: {REPORTS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
