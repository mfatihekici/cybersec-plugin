"""
Model değerlendirme: metrikler, eşik analizi ve grafikler.

Tüm metriklerde pozitif sınıf = phishing (1).
  * FPR (yanlış alarm oranı) = FP / (FP + TN) -> meşru siteyi phishing sanma
  * FNR (kaçırma oranı)      = FN / (FN + TP) -> phishing'i kaçırma
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List, Optional

import matplotlib

matplotlib.use("Agg")  # Ekransız ortamlarda (Colab/sunucu) çizim için
import matplotlib.pyplot as plt
import numpy as np
from sklearn.calibration import calibration_curve
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def compute_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float = 0.5) -> Dict:
    """Bir eşik değerinde bütün sınıflandırma metriklerini hesaplar."""
    y_pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, scores)) if len(set(y_true)) > 1 else float("nan"),
        "fpr": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "fnr": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "brier": float(brier_score_loss(y_true, np.clip(scores, 0, 1))),
    }


def recall_at_fpr(y_true: np.ndarray, scores: np.ndarray, max_fpr: float = 0.01) -> Dict:
    """Yanlış alarm oranı max_fpr'yi aşmadan ulaşılabilen en yüksek tespit oranı."""
    fpr, tpr, thr = roc_curve(y_true, scores)
    ok = np.where(fpr <= max_fpr)[0]
    if len(ok) == 0:
        return {"max_fpr": max_fpr, "recall": 0.0, "threshold": 1.0}
    i = ok[np.argmax(tpr[ok])]
    return {"max_fpr": max_fpr, "recall": float(tpr[i]), "threshold": float(min(thr[i], 1.0))}


def measure_latency(model, X, n_single: int = 200) -> Dict:
    """Toplu ve tekil (canlı sistemdeki gibi tek satır) tahmin süresi."""
    t0 = time.perf_counter()
    model.predict_proba(X)
    batch_ms = (time.perf_counter() - t0) * 1000
    n = min(n_single, len(X))
    rows = [X.iloc[[i]] for i in range(n)]
    t0 = time.perf_counter()
    for r in rows:
        model.predict_proba(r)
    single_ms = (time.perf_counter() - t0) * 1000 / max(n, 1)
    return {"batch_total_ms": round(batch_ms, 2),
            "batch_per_sample_ms": round(batch_ms / max(len(X), 1), 5),
            "single_sample_ms": round(single_ms, 3)}


def threshold_table(y_true: np.ndarray, scores: np.ndarray,
                    thresholds: Optional[List[float]] = None) -> List[Dict]:
    """Deney 6: farklı eşiklerde FPR / FNR / precision / recall."""
    thresholds = thresholds or [round(t, 2) for t in np.arange(0.1, 0.96, 0.05)]
    rows = []
    for t in thresholds:
        m = compute_metrics(y_true, scores, t)
        rows.append({k: m[k] for k in ("threshold", "precision", "recall", "f1", "fpr", "fnr")})
    return rows


def choose_thresholds(y_true: np.ndarray, scores: np.ndarray,
                      suspicious_fpr: float = 0.05, high_fpr: float = 0.01,
                      critical_fpr: float = 0.002) -> Dict:
    """
    Risk seviyesi eşiklerini doğrulama verisinden YANLIŞ ALARM ORANINA göre seçer:
      * suspicious: meşru sitelerin en fazla %5'ine uyarı (FPR <= 0.05) veren en düşük eşik
      * high      : FPR <= %1 olan en düşük eşik (otomatik engelleme)
      * critical  : FPR <= %0,2 olan en düşük eşik
    Not: İlk sürümde "şüpheli" eşiği phishing'lerin %95'ini yakalayacak şekilde
    seçiliyordu; model zayıfladığında bu eşik 0,175'e düştü ve meşru sitelerin
    çoğu sarı göründü. Uyarı bandının yanlış alarm oranı mutlaka sınırlanmalı.
    Her eşikte ulaşılan tespit oranı (recall) da kaydedilir.
    """
    defaults = {"suspicious": 0.30, "high": 0.60, "critical": 0.80}
    try:
        fpr, tpr, thr = roc_curve(y_true, scores)
    except ValueError:
        return {**defaults, "source": "default"}
    thr = np.clip(thr, 0, 1)

    def pick(max_fpr, fallback):
        ok = np.where(fpr <= max_fpr)[0]
        if not len(ok):
            return fallback, 0.0
        i = ok[-1]                        # FPR sınırını aşmayan en düşük eşik
        return float(thr[i]), float(tpr[i])

    susp, r_s = pick(suspicious_fpr, defaults["suspicious"])
    high, r_h = pick(high_fpr, defaults["high"])
    crit, r_c = pick(critical_fpr, defaults["critical"])
    # Monotonluk ve makul aralık (eşitlik durumunda küçük aralık bırak)
    susp = min(max(susp, 0.02), 0.95)
    high = min(max(high, susp + 0.01), 0.98)
    crit = min(max(crit, high + 0.005), 0.995)
    return {"suspicious": round(susp, 4), "high": round(high, 4), "critical": round(crit, 4),
            "source": "validation",
            "recall_at": {"suspicious": round(r_s, 4), "high": round(r_h, 4), "critical": round(r_c, 4)},
            "targets": {"suspicious_max_fpr": suspicious_fpr, "high_max_fpr": high_fpr,
                        "critical_max_fpr": critical_fpr}}


# ---------------------------------------------------------------------------
# Grafikler
# ---------------------------------------------------------------------------

def plot_roc(curves: Dict[str, tuple], path: Path, title: str) -> None:
    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    for name, (y, s) in curves.items():
        fpr, tpr, _ = roc_curve(y, s)
        ax.plot(fpr, tpr, label=f"{name} (AUC={roc_auc_score(y, s):.4f})")
    ax.plot([0, 1], [0, 1], "--", color="grey", linewidth=1)
    ax.set_xlabel("Yanlış pozitif oranı (FPR)")
    ax.set_ylabel("Doğru pozitif oranı (Recall)")
    ax.set_title(title)
    ax.legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def plot_confusion_matrices(cms: Dict[str, Dict], path: Path, title: str) -> None:
    n = len(cms)
    fig, axes = plt.subplots(1, n, figsize=(3.2 * n, 3.2))
    axes = np.atleast_1d(axes)
    for ax, (name, cm) in zip(axes, cms.items()):
        m = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
        ax.imshow(m, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{m[i, j]:,}", ha="center", va="center",
                        color="white" if m[i, j] > m.max() / 2 else "black", fontsize=9)
        ax.set_xticks([0, 1], ["Meşru", "Phishing"])
        ax.set_yticks([0, 1], ["Meşru", "Phishing"])
        ax.set_xlabel("Tahmin")
        ax.set_ylabel("Gerçek")
        ax.set_title(name, fontsize=9)
    fig.suptitle(title)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def plot_metric_comparison(results: Dict[str, Dict], path: Path, title: str) -> None:
    metrics = ["accuracy", "precision", "recall", "f1", "roc_auc"]
    names = list(results)
    x = np.arange(len(metrics))
    w = 0.8 / max(len(names), 1)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    for i, n in enumerate(names):
        ax.bar(x + i * w, [results[n][m] for m in metrics], w, label=n)
    ax.set_xticks(x + w * (len(names) - 1) / 2, ["Accuracy", "Precision", "Recall", "F1", "ROC-AUC"])
    lo = min(results[n][m] for n in names for m in metrics)
    ax.set_ylim(max(0.0, lo - 0.05), 1.0)
    ax.set_title(title)
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def plot_feature_importance(names: List[str], values: np.ndarray, path: Path,
                            title: str, top: int = 15) -> None:
    order = np.argsort(values)[::-1][:top]
    fig, ax = plt.subplots(figsize=(7, 0.35 * len(order) + 1.2))
    ax.barh([names[i] for i in order][::-1], values[order][::-1])
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def plot_calibration(y: np.ndarray, before: np.ndarray, after: np.ndarray, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5.5, 5))
    for label, s in (("Kalibrasyon öncesi", before), ("Kalibrasyon sonrası", after)):
        frac, mean = calibration_curve(y, np.clip(s, 0, 1), n_bins=10, strategy="quantile")
        ax.plot(mean, frac, marker="o", label=f"{label} (Brier={brier_score_loss(y, np.clip(s,0,1)):.4f})")
    ax.plot([0, 1], [0, 1], "--", color="grey")
    ax.set_xlabel("Tahmin edilen skor")
    ax.set_ylabel("Gerçek phishing oranı")
    ax.set_title("Güvenilirlik (kalibrasyon) eğrisi")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def plot_threshold_curve(rows: List[Dict], path: Path, title: str) -> None:
    t = [r["threshold"] for r in rows]
    fig, ax = plt.subplots(figsize=(6.5, 4.5))
    ax.plot(t, [r["fpr"] for r in rows], marker="o", label="FPR (yanlış alarm)")
    ax.plot(t, [r["fnr"] for r in rows], marker="s", label="FNR (kaçırma)")
    ax.set_xlabel("Eşik")
    ax.set_ylabel("Oran")
    ax.set_title(title)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)
