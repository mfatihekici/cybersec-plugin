"""
Açıklanabilir yapay zekâ (XAI) modülü.

* Ağaç tabanlı modeller (XGBoost, Random Forest, Decision Tree) için
  SHAP TreeExplainer kullanılır.
* Doğrusal modeller (Logistic Regression, Linear SVM) için SHAP'in doğrusal
  model formülü uygulanır: katkı_i = w_i * (x_i - E[x_i])  (ölçeklenmiş uzayda).
  Bu, shap.LinearExplainer'ın bağımsız özellik varsayımıyla verdiği sonuçla
  aynıdır ve ek bağımlılık gerektirmez.

Not: SHAP değerleri kalibrasyon ÖNCESİ modelin ham çıktısını (log-odds /
karar fonksiyonu) açıklar. Kalibrasyon monoton bir dönüşüm olduğundan
özelliklerin yönü ve sıralaması değişmez; ancak SHAP değerleri doğrudan
"risk puanı" farkı olarak okunmamalıdır.
"""

from __future__ import annotations

from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from backend.feature_extractor import FEATURE_LABELS_TR

try:
    import shap  # opsiyonel bağımlılık
except Exception:  # pragma: no cover - shap kurulu değilse
    shap = None


_BINARY_EXTRA = {"suspicious_tld", "mixed_script", "brand_in_subdomain", "brand_domain_mismatch",
                 "brand_in_path", "domain_mixed_script", "domain_brand_mismatch"}


def _is_binary(name: str) -> bool:
    return name.startswith(("has_", "is_", "domain_is_")) or name in _BINARY_EXTRA


def _describe_value(name: str, value: float, baseline: bool = False) -> str:
    """Özellik değerini kullanıcıya okunur biçimde yazar (baseline=True: ortalama için)."""
    if _is_binary(name):
        return "evet" if value >= 0.5 else "hayır"
    if name.endswith("_ratio") or name in {"brand_lookalike_score", "title_domain_match",
                                           "domain_brand_lookalike"}:
        return f"{value:.2f}"
    if name.endswith("entropy"):
        return f"{value:.2f} bit"
    return f"{value:.1f}" if baseline else f"{int(round(value))}"


class ShapExplainer:
    """Seçilen modele uygun açıklayıcıyı kurar ve tek satırlık açıklama üretir."""

    def __init__(self, base_model, background: pd.DataFrame):
        self.model = base_model
        self.feature_names = list(background.columns)
        # Açıklamalar "ortalama bir siteye göre" okunur: eğitim örnekleminin ortalaması
        self.bg_mean = background.mean()
        self.kind = "none"
        self._tree = None
        self._linear: List[tuple] = []  # (scaler, coef, bg_mean_scaled)

        name = type(base_model).__name__
        if name in {"XGBClassifier", "RandomForestClassifier", "DecisionTreeClassifier",
                    "ExtraTreesClassifier", "GradientBoostingClassifier"} and shap is not None:
            self._tree = shap.TreeExplainer(base_model)
            self.kind = "shap_tree"
        else:
            pipes = []
            if name == "Pipeline":
                pipes = [base_model]
            elif name == "CalibratedClassifierCV":
                pipes = [c.estimator for c in base_model.calibrated_classifiers_]
            for pipe in pipes:
                try:
                    scaler, clf = pipe[0], pipe[-1]
                    coef = np.asarray(clf.coef_).ravel()
                    bg = scaler.transform(background)
                    self._linear.append((scaler, coef, bg.mean(axis=0)))
                except Exception:
                    continue
            if self._linear:
                self.kind = "shap_linear"

    @property
    def available(self) -> bool:
        return self.kind != "none"

    def shap_matrix(self, X: pd.DataFrame) -> Optional[np.ndarray]:
        """(n_örnek, n_özellik) katkı matrisi; pozitif değer phishing yönüne iter."""
        if self.kind == "shap_tree":
            vals = self._tree.shap_values(X)
            if isinstance(vals, list):           # eski shap: sınıf başına liste
                vals = vals[1]
            vals = np.asarray(vals)
            if vals.ndim == 3:                   # yeni shap: (n, f, sınıf)
                vals = vals[:, :, 1]
            return vals
        if self.kind == "shap_linear":
            contribs = [coef * (scaler.transform(X) - mean)
                        for scaler, coef, mean in self._linear]
            return np.mean(contribs, axis=0)
        return None

    def explain(self, x: pd.DataFrame, top_k: int = 4, min_abs: float = 0.05) -> List[Dict]:
        """
        Tek satır için en etkili özellikler: en fazla top_k riski artıran ve 2
        riski azaltan. Çok küçük katkılar (|katkı| < min_abs) gösterilmez.
        Her özellik için eğitim verisindeki ortalama değer de verilir; böylece
        "nokta sayısı: 1 → risk" gibi satırlar "ortalama 1.5" bağlamıyla okunur.
        """
        vals = self.shap_matrix(x)
        if vals is None:
            return []
        row = vals[0]
        values = x.iloc[0]
        order = np.argsort(-np.abs(row))
        out = []
        for i in order[: top_k * 2]:
            name = self.feature_names[i]
            contrib = float(row[i])
            if abs(contrib) < min_abs:
                continue
            out.append({
                "feature": name,
                "label": FEATURE_LABELS_TR.get(name, name),
                "value": float(values.iloc[i]),
                "value_text": _describe_value(name, float(values.iloc[i])),
                "baseline_text": ("ortalama " + _describe_value(name, float(self.bg_mean[name]), True))
                                 if not _is_binary(name) else "",
                "contribution": round(contrib, 4),
                "direction": "risk_artirdi" if contrib > 0 else "risk_azaltti",
            })
        increasing = [o for o in out if o["contribution"] > 0][:top_k]
        decreasing = [o for o in out if o["contribution"] < 0][:2]
        return increasing + decreasing
