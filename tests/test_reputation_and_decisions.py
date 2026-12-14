"""
İtibar (Tranco), hassas alan tabanlı karar, alan adı yaşı ve açıklama testleri:
    python -m pytest tests/test_reputation_and_decisions.py -v
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend import risk_engine as re_
from backend.config import SHARED_HOSTING_PATH
from backend.domain_age import DomainAge
from backend.reputation import Reputation
from backend.schemas import SettingsModel
from tests.conftest import _TRANCO

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "demo_page_features.json")
                      .read_text(encoding="utf-8"))["pages"]


# ------------------------------------------------------------------ itibar
@pytest.fixture()
def rep():
    return Reputation(_TRANCO, SHARED_HOSTING_PATH, max_rank=200_000)


def test_reputation_tiers(rep):
    assert rep.lookup("github.com", "github.com")["factor"] == 0.25
    assert rep.lookup("www.example.org", "example.org")["factor"] == 0.5
    assert rep.lookup("orta-populer.com", "orta-populer.com")["factor"] == 0.8
    unknown = rep.lookup("kitap-yurdu2.com", "kitap-yurdu2.com")
    assert unknown["factor"] == 1.0 and unknown["rank"] is None


def test_shared_hosting_gets_no_discount(rep):
    r = rep.lookup("sites.google.com", "google.com")
    assert r["shared_hosting"] and r["factor"] == 1.0
    r = rep.lookup("kotu-sayfa.github.io", "github.io")
    assert r["shared_hosting"] and r["factor"] == 1.0


def test_missing_tranco_is_graceful(tmp_path):
    r = Reputation(tmp_path / "yok.csv", SHARED_HOSTING_PATH)
    assert not r.available and r.lookup("a.com", "a.com")["factor"] == 1.0


# ------------------------------------------------------------------ karar
S = SettingsModel()


def test_url_stage_defers_without_strong_evidence():
    action, note = re_.decide_action("high", S, stage="url", strong=False, sensitive=None)
    assert action == "allow" and "sayfa içeriği" in note
    assert re_.decide_action("high", S, stage="url", strong=True, sensitive=None)[0] == "block"


def test_page_stage_requires_sensitive_inputs():
    assert re_.decide_action("suspicious", S, stage="page", strong=False, sensitive=False)[0] == "allow"
    assert re_.decide_action("suspicious", S, stage="page", strong=False, sensitive=True)[0] == "warn"
    assert re_.decide_action("high", S, stage="page", strong=False, sensitive=True)[0] == "block"


def test_setting_restores_old_behaviour():
    s = SettingsModel(warn_only_on_sensitive_pages=False)
    assert re_.decide_action("suspicious", s, stage="page", strong=False, sensitive=False)[0] == "warn"
    assert re_.decide_action("high", s, stage="url", strong=False, sensitive=None)[0] == "block"


def test_strong_evidence_definition():
    f = lambda i, w=10: {"id": i, "weight": w}
    assert re_.has_strong_evidence([], blacklisted=True)
    assert re_.has_strong_evidence([f("url_brand_lookalike")], False)
    assert re_.has_strong_evidence([f("url_ip_host"), f("url_brand_path")], False)
    assert not re_.has_strong_evidence([f("url_ip_host")], False)
    assert not re_.has_strong_evidence([f("url_brand_mismatch"), f("url_no_https")], False)
    assert re_.has_strong_evidence([f("page_title_brand", 30)], False)
    assert not re_.has_strong_evidence([f("page_title_brand", 15)], False)


def test_domain_age_rules():
    assert re_.domain_age_rules({"age_days": 3})[0]["id"] == "domain_very_new"
    assert re_.domain_age_rules({"age_days": 20})[0]["id"] == "domain_new"
    assert re_.domain_age_rules({"age_days": 400}) == []
    assert re_.domain_age_rules({"age_days": None}) == []


# ------------------------------------------------------------------ RDAP (ağsız, sahte fetcher)
def test_domain_age_lookup_and_cache(tmp_path):
    calls = []

    def fake(domain, timeout):
        calls.append(domain)
        return datetime.now(timezone.utc) - timedelta(days=5, hours=1)

    da = DomainAge(tmp_path / "a.db", fetcher=fake)
    r1 = da.lookup("yeni-alan.com")
    r2 = da.lookup("yeni-alan.com")
    assert r1["age_days"] == 5 and r2["cached"] is True and calls == ["yeni-alan.com"]
    assert da.lookup("../etc/passwd")["checked"] is False      # geçersiz girdi asla sorgulanmaz
    assert len(calls) == 1


def test_domain_age_network_error(tmp_path):
    def boom(domain, timeout):
        raise OSError("ağ yok")
    r = DomainAge(tmp_path / "b.db", fetcher=boom).lookup("ornek.com")
    assert r["checked"] is False and "başarısız" in r["error"]


# ------------------------------------------------------------------ API uçtan uca
def test_popular_site_ml_score_discounted(client):
    b = client.post("/analyze/url", json={"url": "https://github.com/python/cpython"}).json()
    assert b["reputation"]["rank"] == 30 and b["reputation"]["factor"] == 0.25
    assert b["ml"]["adjusted_score"] == pytest.approx(b["ml"]["score"] * 0.25, abs=0.02)


def test_page_without_sensitive_fields_not_warned(client):
    b = client.post("/analyze/page", json=FIXTURES["hidden_iframe"]).json()
    assert b["sensitive_inputs"] is False
    if not b["strong_evidence"]:
        assert b["action"] == "allow"


def test_card_payment_page_is_detected(client):
    b = client.post("/analyze/page", json=FIXTURES["card_payment"]).json()
    assert b["sensitive_inputs"] is True
    ids = {f["id"] for f in b["rules"]["findings"]}
    assert "page_external_payment_form" in ids and b["strong_evidence"]
    assert b["action"] in ("warn", "block")


def test_domain_age_off_by_default(client):
    b = client.post("/analyze/page", json=FIXTURES["suspicious_login"]).json()
    assert "kapalı" in b["domain_age"]["note"]


def test_domain_age_on_uses_lookup(client, monkeypatch):
    from backend import main
    monkeypatch.setattr(main.state.domain_age, "lookup",
                        lambda d: {"checked": True, "age_days": 2, "created": "2026-12-11", "error": None})
    client.put("/settings", json={"domain_age_lookup": True})
    page = dict(FIXTURES["external_form"])
    page = {"url": "https://kargo-takip-merkezi.com/adres", "page": FIXTURES["external_form"]["page"]}
    b = client.post("/analyze/page", json=page).json()
    assert b["domain_age"]["age_days"] == 2
    assert "domain_very_new" in {f["id"] for f in b["rules"]["findings"]}
    client.put("/settings", json={})


def test_explanations_have_baseline(client):
    b = client.post("/analyze/url", json={"url": "https://selcuk-ornek2-macizle.com/"}).json()
    feats = b["ml"]["top_features"]
    assert len([t for t in feats if t["contribution"] > 0]) <= 4
    assert all(abs(t["contribution"]) >= 0.05 for t in feats)
    assert any(t["baseline_text"].startswith("ortalama") for t in feats if t["baseline_text"])
