"""
Pytest ortak ayarları.

Testler GERÇEK veri setine veya internete ihtiyaç duymaz. Model gerektiren
testler için tests/synthetic.py ile küçük YAPAY bir veri üretilip geçici bir
klasöre hızlı modeller eğitilir. Bu modellerin metrikleri anlamsızdır;
yalnızca kodun uçtan uca çalıştığını doğrular.
"""

import os
import tempfile
from pathlib import Path

import pytest

# backend.config içe aktarılmadan ÖNCE ortam değişkenleri ayarlanmalı
_TMP = Path(tempfile.mkdtemp(prefix="phishguard_test_"))
os.environ["PHISHGUARD_MODELS_DIR"] = str(_TMP / "models")
os.environ["PHISHGUARD_DB_PATH"] = str(_TMP / "test.db")
os.environ["PHISHGUARD_ALLOWED_HOSTS"] = "127.0.0.1,localhost,testserver"
# Testler için küçük bir popülerlik listesi (gerçek Tranco listesi depoda yok)
_TRANCO = _TMP / "tranco.csv"
_TRANCO.write_text("1,google.com\n30,github.com\n12,wikipedia.org\n5000,example.com\n"
                   "60000,example.org\n150000,orta-populer.com\n", encoding="utf-8")
os.environ["PHISHGUARD_TRANCO_PATH"] = str(_TRANCO)

MODELS_DIR = _TMP / "models"
REPORTS_DIR = _TMP / "reports"


@pytest.fixture(scope="session")
def trained_models():
    """Sentetik veriyle hızlı URL ve sayfa modelleri eğitir (oturum başına bir kez)."""
    import joblib
    import pandas as pd

    from backend.feature_extractor import PAGE_MODEL_FEATURES
    from machine_learning import train
    from machine_learning.preprocessing import group_split, prepare, url_feature_list
    from tests.synthetic import make_synthetic

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    train.REPORTS_DIR = REPORTS_DIR
    data = prepare(make_synthetic(2500, seed=11), verbose=False)
    splits = group_split(data.y, data.groups, seed=1)
    cols = url_feature_list(["domain"])   # gerçek eğitimdeki auto kararıyla aynı
    sets = {"url": data.X_url[cols],
            "page": pd.concat([data.X_url[cols], data.X_page[PAGE_MODEL_FEATURES]], axis=1)}
    outputs = {}
    for tag, X in sets.items():
        out = train.run_feature_set(tag, X, data.y, data.groups, splits, fast=True, seed=1)
        out["bundle"]["feature_groups"] = ["domain"]
        joblib.dump(out["bundle"], MODELS_DIR / f"{tag}_model.joblib")
        outputs[tag] = out
    return outputs


@pytest.fixture()
def client(trained_models):
    from fastapi.testclient import TestClient

    from backend.main import app

    with TestClient(app) as c:
        c.delete("/history")
        c.put("/settings", json={})
        yield c
