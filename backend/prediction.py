"""
Model yükleme ve tahmin.

İki model paketi (joblib) beklenir:
    machine_learning/models/url_model.joblib   -> stage="url"
    machine_learning/models/page_model.joblib  -> stage="page"

Paket bulunamazsa sistem çökmez: ML bileşeni "kullanılamıyor" olarak
işaretlenir ve karar kural + kara liste ile verilir (yanıtta açıkça belirtilir).
"""

from __future__ import annotations

import json
import logging
import struct
import threading
from pathlib import Path
from typing import Dict, Optional

import joblib
import numpy as np
import pandas as pd

from backend.explainability import ShapExplainer
from backend.feature_extractor import extract_url_features

MAX_REAL_WORLD_FLAG_RATE = 0.10   # meşru gerçek adreslerin en fazla %10'u "yüksek" olabilir

log = logging.getLogger("phishguard.prediction")

_XGB_LOAD_LOCK = threading.Lock()
_LOCAL_XGB_RNG_STATE: Optional[bytes] = None
_UBJ_INT_FMTS = {ord("i"): (1, ">b"), ord("U"): (1, ">B"), ord("I"): (2, ">h"),
                 ord("l"): (4, ">i"), ord("L"): (8, ">q")}


def _get_local_xgb_rng_state() -> bytes:
    """Mevcut işletim sisteminin C++ STL biçiminde geçerli bir XGBoost rng_state üretir."""
    global _LOCAL_XGB_RNG_STATE
    if _LOCAL_XGB_RNG_STATE is None:
        import xgboost as xgb
        dm = xgb.DMatrix(np.zeros((1, 1), dtype=np.float32), label=np.zeros(1, dtype=np.float32))
        cfg = json.loads(xgb.train({}, dm, num_boost_round=0).save_config())
        _LOCAL_XGB_RNG_STATE = cfg["learner"]["generic_param"]["rng_state"].encode("utf-8")
    return _LOCAL_XGB_RNG_STATE


def _patch_ubjson_rng_state(buf: bytearray) -> Optional[bytearray]:
    """Linux (Colab/GCC) <-> Windows (MSVC) arasında uyumsuz XGBoost rng_state alanını düzeltir."""
    marker = b"rng_stateS"
    pos = buf.find(marker)
    if pos < 0:
        return None
    len_pos = pos + len(marker)
    if len_pos >= len(buf) or buf[len_pos] not in _UBJ_INT_FMTS:
        return None
    nbytes, fmt = _UBJ_INT_FMTS[buf[len_pos]]
    str_start = len_pos + 1 + nbytes
    str_len = struct.unpack(fmt, buf[len_pos + 1:str_start])[0]
    local_rng = _get_local_xgb_rng_state()
    return bytearray(buf[:len_pos] + b"L" + struct.pack(">q", len(local_rng)) + local_rng + buf[str_start + str_len:])


def _load_joblib(path: Path):
    """
    Modeli yükler. Colab (Linux/GCC) üzerinde XGBoost 3.4+ ile kaydedilen joblib
    paketlerindeki C++ mt19937 rng_state alanı Windows (MSVC) üzerinde
    'input stream corrupted' hatası verebilir; tahmin için kullanılmayan bu alan
    gerekirse yerel platform biçimiyle değiştirilerek güvenli şekilde yüklenir.
    """
    try:
        return joblib.load(path)
    except Exception as exc:
        if "input stream corrupted" not in str(exc):
            raise
        import xgboost as xgb
        with _XGB_LOAD_LOCK:
            orig_setstate = xgb.Booster.__setstate__

            def _compat_setstate(self, state):
                try:
                    return orig_setstate(self, state)
                except Exception as inner:
                    handle = state.get("handle") if isinstance(state, dict) else None
                    if "input stream corrupted" in str(inner) and isinstance(handle, (bytes, bytearray)):
                        patched = _patch_ubjson_rng_state(bytearray(handle))
                        if patched is not None:
                            return orig_setstate(self, {**state, "handle": patched})
                    raise

            xgb.Booster.__setstate__ = _compat_setstate
            try:
                bundle = joblib.load(path)
                log.info("Model çapraz-işletim-sistemi XGBoost uyumluluk katmanıyla yüklendi: %s", path.name)
                return bundle
            finally:
                xgb.Booster.__setstate__ = orig_setstate


class LoadedModel:
    def __init__(self, stage: str, bundle: Dict, path: Path):
        self.stage = stage
        self.path = path
        self.model = bundle["model"]                 # kalibre edilmiş model
        self.base_model = bundle["base_model"]       # SHAP için ham model
        self.model_name: str = bundle["model_name"]
        self.feature_names = list(bundle["feature_names"])
        self.thresholds: Dict = bundle["thresholds"]
        self.meta = {k: bundle.get(k) for k in ("feature_set", "calibration", "test_metrics",
                                                "selection_reason", "trained_at", "versions",
                                                "feature_groups", "group_reasons", "sanity_check")}
        self._lock = threading.Lock()
        try:
            self.explainer: Optional[ShapExplainer] = ShapExplainer(self.base_model, bundle["background"])
        except Exception as exc:  # açıklayıcı kurulamazsa tahmin yine çalışır
            log.warning("SHAP açıklayıcı kurulamadı (%s): %s", stage, exc)
            self.explainer = None

    def _frame(self, features: Dict[str, float]) -> pd.DataFrame:
        missing = [f for f in self.feature_names if f not in features]
        if missing:
            raise KeyError(f"Model için eksik özellikler: {missing[:5]}")
        return pd.DataFrame([[features[f] for f in self.feature_names]], columns=self.feature_names)

    def predict(self, features: Dict[str, float], explain: bool = True, top_k: int = 4) -> Dict:
        X = self._frame(features)
        with self._lock:  # bazı tahminciler iş parçacığı güvenli değildir
            prob = float(self.model.predict_proba(X)[0, 1])
            top = []
            if explain and self.explainer is not None and self.explainer.available:
                try:
                    top = self.explainer.explain(X, top_k=top_k)
                except Exception as exc:
                    log.warning("SHAP açıklaması üretilemedi: %s", exc)
        return {"probability": prob, "top_features": top,
                "explainer": self.explainer.kind if self.explainer else None}


def real_world_check(m: "LoadedModel") -> Dict:
    """
    Açılışta güvenlik ağı: elle seçilmiş gerçek meşru adreslerin kaçını model
    'yüksek risk' sayıyor? Çok fazlaysa model veri seti artefaktı öğrenmiştir
    ve kullanıcıyı her sitede engeller -> model kullanılmaz.
    """
    from machine_learning.sanity_urls import LEGIT_REAL_URLS
    rows = pd.DataFrame([extract_url_features(u) for u in LEGIT_REAL_URLS])
    for f in m.feature_names:
        if f not in rows.columns:
            rows[f] = 0.0
    probs = m.model.predict_proba(rows[m.feature_names])[:, 1]
    flagged = int((probs >= m.thresholds["high"]).sum())
    susp = int((probs >= m.thresholds["suspicious"]).sum())
    return {"n": len(LEGIT_REAL_URLS), "flagged_high": flagged,
            "flagged_rate": round(flagged / len(LEGIT_REAL_URLS), 3),
            "suspicious_or_more": susp, "suspicious_rate": round(susp / len(LEGIT_REAL_URLS), 3)}


class ModelManager:
    def __init__(self, models_dir: Path):
        self.models_dir = Path(models_dir)
        self.models: Dict[str, LoadedModel] = {}
        self.errors: Dict[str, str] = {}
        self.load()

    def load(self) -> None:
        self.models.clear()
        self.errors.clear()
        for stage in ("url", "page"):
            path = self.models_dir / f"{stage}_model.joblib"
            if not path.exists():
                self.errors[stage] = f"Model dosyası yok: {path.name} (önce eğitimi çalıştırın)"
                continue
            try:
                bundle = _load_joblib(path)
                if "feature_groups" not in bundle:
                    self.errors[stage] = ("Model reddedildi: eski sürümle (artefakt kontrolü olmadan) "
                                          "eğitilmiş. Güncel kodla yeniden eğitin.")
                    log.error(self.errors[stage])
                    continue
                m = LoadedModel(stage, bundle, path)
                if stage == "url":
                    chk = real_world_check(m)
                    m.meta["startup_check"] = chk
                    if chk["flagged_rate"] > MAX_REAL_WORLD_FLAG_RATE:
                        self.errors[stage] = (f"Model reddedildi: {chk['n']} gerçek meşru adresin "
                                              f"{chk['flagged_high']} tanesini yüksek riskli buldu.")
                        log.error(self.errors[stage])
                        continue
                    if chk["suspicious_rate"] > 0.25:
                        log.warning("Model gerçek meşru adreslerin %%%d'ine en az 'şüpheli' veriyor; "
                                    "uyarılar yalnızca hassas alan içeren sayfalarda gösterilir.",
                                    round(chk["suspicious_rate"] * 100))
                self.models[stage] = m
                log.info("Model yüklendi: %s (%s)", stage, m.model_name)
            except Exception as exc:
                self.errors[stage] = f"Model yüklenemedi: {exc}"
                log.error("Model yüklenemedi (%s): %s", stage, exc)

    def get(self, stage: str) -> Optional[LoadedModel]:
        return self.models.get(stage)

    def info(self) -> Dict:
        out = {}
        for stage in ("url", "page"):
            m = self.models.get(stage)
            if m is None:
                out[stage] = {"available": False, "error": self.errors.get(stage)}
                continue
            out[stage] = {"available": True, "model_name": m.model_name,
                          "feature_names": m.feature_names, "thresholds": m.thresholds,
                          "explainer": m.explainer.kind if m.explainer else None, **m.meta}
        return out
