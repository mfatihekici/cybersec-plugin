"""
v0.3 eklemeleri: geri bildirim, kara liste otomatik yenileme, n-gram URL modeli,
açıklama filtreleri ve content.js dinamik davranışı.
    python -m pytest tests/test_v03_features.py -v
"""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from backend.blacklist import Blacklist

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ kara liste
def test_blacklist_reloads_when_file_changes(tmp_path, monkeypatch):
    f = tmp_path / "feed.txt"
    f.write_text("# boş\n", encoding="utf-8")
    bl = Blacklist([f])
    monkeypatch.setattr(Blacklist, "RELOAD_CHECK_S", 0.0)
    assert not bl.check("http://yeni-kampanya.example/x").matched
    time.sleep(0.01)
    f.write_text("yeni-kampanya.example\n", encoding="utf-8")
    os.utime(f, (time.time() + 5, time.time() + 5))       # mtime kesin değişsin
    assert bl.check("http://yeni-kampanya.example/x").matched


def test_user_blacklist_entry(tmp_path):
    bl = Blacklist([tmp_path / "yok.txt"], user_file=tmp_path / "user.txt")
    assert bl.add_user_entry("Kotu-Site.Example")
    assert bl.check("https://kotu-site.example/giris").matched
    assert not bl.add_user_entry("kotu-site.example")       # ikinci kez eklenmez
    assert (tmp_path / "user.txt").read_text(encoding="utf-8").count("kotu-site.example") == 1


# ------------------------------------------------------------------ geri bildirim API
def test_feedback_phishing_adds_to_user_blacklist(client):
    from backend import main
    url = "https://yeni-oltalama-ornek.com/hesap/dogrula"
    assert not client.post("/analyze/url", json={"url": url}).json()["blacklist"]["matched"]
    r = client.post("/feedback", json={"url": url, "kind": "phishing", "risk_score": 40}).json()
    assert r["blacklisted"] and r["host"] == "yeni-oltalama-ornek.com"
    b = client.post("/analyze/url", json={"url": url}).json()
    assert b["blacklist"]["matched"] and b["action"] == "block"
    assert client.get("/feedback").json()["counts"]["phishing"] >= 1
    assert client.get("/statistics").json()["feedback"]["phishing"] >= 1
    main.state.blacklist.user_file.unlink(missing_ok=True)
    main.state.blacklist.reload()


def test_feedback_false_positive_allowlists(client):
    url = "https://kucuk-kutuphane-ornek.com.tr/giris"
    r = client.post("/feedback", json={"url": url, "kind": "false_positive", "add_to_allowlist": True}).json()
    assert r["allowlisted"] and r["domain"] == "kucuk-kutuphane-ornek.com.tr"
    assert "kucuk-kutuphane-ornek.com.tr" in client.get("/settings").json()["allowlist"]
    b = client.post("/analyze/url", json={"url": url}).json()
    assert b["allowlisted"] and b["action"] == "allow"
    client.put("/settings", json={})


def test_feedback_rejects_free_text_and_bad_kind(client):
    assert client.post("/feedback", json={"url": "https://a.com/", "kind": "phishing",
                                          "note": "kişisel not"}).status_code == 422
    assert client.post("/feedback", json={"url": "https://a.com/", "kind": "spam"}).status_code == 422
    assert client.post("/feedback", json={"url": "ftp://a.com/", "kind": "phishing"}).status_code == 422


# ------------------------------------------------------------------ açıklamalar
def test_absent_binary_features_not_shown_as_reasons(client):
    b = client.post("/analyze/url", json={"url": "https://github.com/python/cpython"}).json()
    for t in b["ml"]["top_features"]:
        if t["value_text"] == "hayır":
            pytest.fail(f"Sitede olmayan özellik gerekçe gösterildi: {t['label']}")


# ------------------------------------------------------------------ n-gram modeli
def test_char_ngram_candidate_trains_loads_and_explains(tmp_path):
    import joblib
    import numpy as np
    from backend.feature_extractor import model_inputs
    from backend.prediction import ModelManager
    from machine_learning import train
    from machine_learning.preprocessing import group_split, prepare, url_feature_list
    from tests.synthetic import make_synthetic

    train.REPORTS_DIR = tmp_path / "reports"
    data = prepare(make_synthetic(1500, seed=21), verbose=False)
    sp = group_split(data.y, data.groups, seed=2)
    out = train.run_feature_set("url", data.X_url[url_feature_list(["domain"])], data.y, data.groups,
                                sp, fast=True, seed=2, text=np.asarray(data.groups))
    assert "CharNgram-LR" in out["results"]
    # Paketi n-gram modeliyle kaydet (seçilmemiş olsa bile yükleme yolunu test et)
    bundle = out["bundle"]
    bundle["feature_groups"] = ["domain"]
    joblib.dump(bundle, tmp_path / "url_model.joblib")
    mm = ModelManager(tmp_path)
    if "url" not in mm.models:            # sentetik model sağlık kontrolünden kalabilir
        pytest.skip(mm.errors.get("url"))
    m = mm.get("url")
    res = m.predict(model_inputs("http://paypa1-hesap-dogrula.xyz/giris"))
    assert 0 <= res["probability"] <= 1
    if out["selected"] == "CharNgram-LR":
        assert res["explainer"] == "ngram_linear"


# ------------------------------------------------------------------ content.js (jsdom)
def _node_with_jsdom():
    node = shutil.which("node")
    if not node:
        return None, None
    env = dict(os.environ)
    for cand in (ROOT / "tests" / "js" / "node_modules", Path("/tmp/weblint/node_modules")):
        if (cand / "jsdom").exists():
            env["NODE_PATH"] = str(cand)
            return node, env
    return None, None


def test_content_js_dynamic_forms_and_submit_guard():
    node, env = _node_with_jsdom()
    if not node:
        pytest.skip("Node.js + jsdom yok (cd tests/js && npm install)")
    out = subprocess.run([node, str(ROOT / "tests" / "js" / "dynamic_test.js")], capture_output=True,
                         text=True, env=env, timeout=60, check=True)
    r = json.loads(out.stdout)
    risky, safe = r["risky"], r["safe"]
    assert risky["reanalyzed"] and risky["password_seen_after"] == 1      # sonradan açılan form
    assert risky["first_submit_blocked"] and not risky["second_submit_blocked"]
    assert risky["banner_shown"]
    assert not safe["first_submit_blocked"] and not safe["banner_shown"]
