"""
Eğitim hattı ve tahmin testleri (SENTETİK veriyle): python -m pytest tests/test_prediction.py -v
"""

import numpy as np
import pytest

from backend.feature_extractor import extract_page_features, extract_url_features
from backend.prediction import ModelManager
from machine_learning import evaluate as ev
from machine_learning.preprocessing import (decide_feature_groups, group_split, prepare,
                                            run_eda, url_feature_list)
from tests.conftest import MODELS_DIR
from tests.synthetic import make_synthetic


def test_prepare_excludes_leaky_columns():
    data = prepare(make_synthetic(400, seed=3), verbose=False)
    cols = set(data.X_url.columns) | set(data.X_page.columns)
    assert "URLSimilarityIndex" not in cols and "FILENAME" not in cols
    assert set(np.unique(data.y)) <= {0, 1}


def test_label_mapping_phishing_is_one():
    df = make_synthetic(300, seed=4, noise=0)
    data = prepare(df, verbose=False)
    # sentetikte phishing URL'lerinin çoğu https değil/şüpheli; meşru hepsi www ile başlar
    legit_urls = data.urls[data.y == 0]
    assert legit_urls.str.contains("://www.").mean() > 0.95


def test_group_split_has_no_domain_leakage():
    data = prepare(make_synthetic(800, seed=5), verbose=False)
    sp = group_split(data.y, data.groups, seed=0)
    g = {k: set(data.groups[v]) for k, v in sp.items()}
    assert not (g["train"] & g["test"]) and not (g["train"] & g["val"]) and not (g["val"] & g["test"])
    assert sum(len(v) for v in sp.values()) == len(data.y)


PHIUSIIL_LIKE_EDA = {"artifact_check": {   # gerçek eğitimde ölçülen oranlar
    "has_subdomain_rate": {"legitimate": 0.0, "phishing": 0.45},
    "https_rate": {"legitimate": 1.0, "phishing": 0.4874},
    "has_path_rate": {"legitimate": 0.0, "phishing": 0.2842}}}


def test_feature_groups_exclude_dataset_artifacts():
    groups, reasons = decide_feature_groups(PHIUSIIL_LIKE_EDA)
    assert groups == ["domain"]
    assert len(reasons) == 4
    assert decide_feature_groups(PHIUSIIL_LIKE_EDA, "all")[0] == ["domain", "host", "scheme", "path"]


def test_feature_groups_keep_balanced_groups():
    eda = {"artifact_check": {
        "has_subdomain_rate": {"legitimate": 0.35, "phishing": 0.60},
        "https_rate": {"legitimate": 0.90, "phishing": 0.70},
        "has_path_rate": {"legitimate": 0.70, "phishing": 0.90}}}
    assert decide_feature_groups(eda)[0] == ["domain", "host", "scheme", "path"]


def test_url_feature_list_order():
    cols = url_feature_list(["path", "domain"])
    assert cols[0] == "domain_length" and cols[-1] == "brand_in_path"


def test_eda_reports_artifacts():
    rep = run_eda(make_synthetic(300, seed=6))
    assert rep["n_rows"] == 300
    assert "www_prefix_rate" in rep["artifact_check"]


def test_thresholds_are_monotonic():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 2000)
    s = np.clip(y * 0.6 + rng.normal(0.2, 0.2, 2000), 0, 1)
    t = ev.choose_thresholds(y, s)
    assert 0 < t["suspicious"] < t["high"] < t["critical"] <= 0.99


def test_metrics_definitions():
    y = np.array([0, 0, 1, 1])
    m = ev.compute_metrics(y, np.array([0.1, 0.9, 0.8, 0.2]))
    assert m["confusion_matrix"] == {"tn": 1, "fp": 1, "fn": 1, "tp": 1}
    assert m["fpr"] == 0.5 and m["fnr"] == 0.5


def test_trained_models_load_and_predict(trained_models):
    mm = ModelManager(MODELS_DIR)
    assert set(mm.models) == {"url", "page"}
    url = "http://paypa1-login.secure-verify.xyz/webscr?cmd=_login"
    feats = extract_url_features(url)
    out = mm.get("url").predict(feats)
    assert 0.0 <= out["probability"] <= 1.0
    assert out["top_features"], "SHAP/doğrusal açıklama üretilmeli"
    assert all(t["feature"] in feats for t in out["top_features"])
    page_feats = {**feats, **extract_page_features(url, {"password_field_count": 1})}
    assert 0.0 <= mm.get("page").predict(page_feats)["probability"] <= 1.0


def test_missing_feature_raises(trained_models):
    mm = ModelManager(MODELS_DIR)
    with pytest.raises(KeyError):
        mm.get("url").predict({"host_length": 3.0})


def _dummy_bundle(always_phishing: bool, with_groups: bool = True):
    import pandas as pd
    from sklearn.dummy import DummyClassifier
    from backend.feature_extractor import DOMAIN_FEATURES
    X = pd.DataFrame([[0.0] * len(DOMAIN_FEATURES)] * 4, columns=DOMAIN_FEATURES)
    clf = DummyClassifier(strategy="constant", constant=int(always_phishing)).fit(X, [0, 1, 0, 1])
    b = {"model": clf, "base_model": clf, "model_name": "Dummy", "feature_set": "url",
         "feature_names": DOMAIN_FEATURES, "background": X,
         "thresholds": {"suspicious": 0.3, "high": 0.6, "critical": 0.8}}
    if with_groups:
        b["feature_groups"] = ["domain"]
    return b


def test_model_flagging_real_sites_is_rejected(tmp_path):
    import joblib
    joblib.dump(_dummy_bundle(always_phishing=True), tmp_path / "url_model.joblib")
    mm = ModelManager(tmp_path)
    assert "url" not in mm.models and "reddedildi" in mm.errors["url"]
    joblib.dump(_dummy_bundle(always_phishing=False), tmp_path / "url_model.joblib")
    assert "url" in ModelManager(tmp_path).models


def test_legacy_model_without_artifact_check_is_rejected(tmp_path):
    import joblib
    joblib.dump(_dummy_bundle(always_phishing=False, with_groups=False), tmp_path / "url_model.joblib")
    mm = ModelManager(tmp_path)
    assert "url" not in mm.models and "eski sürüm" in mm.errors["url"]


def test_missing_models_do_not_crash(tmp_path):
    mm = ModelManager(tmp_path)
    assert mm.models == {} and "url" in mm.errors
    assert mm.info()["url"]["available"] is False
