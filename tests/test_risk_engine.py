"""Risk motoru testleri: python -m pytest tests/test_risk_engine.py -v"""

import pytest

from backend import feature_extractor as fe
from backend import risk_engine as re_
from backend.schemas import SettingsModel

TH = {"suspicious": 0.4, "high": 0.7, "critical": 0.9}


def test_scale_probability_anchor_points():
    assert re_.scale_probability(0.0, TH) == 0
    assert re_.scale_probability(0.4, TH) == pytest.approx(30)
    assert re_.scale_probability(0.7, TH) == pytest.approx(60)
    assert re_.scale_probability(0.9, TH) == pytest.approx(80)
    assert re_.scale_probability(1.0, TH) == 100


def test_scale_probability_monotonic():
    vals = [re_.scale_probability(p / 100, TH) for p in range(101)]
    assert all(b >= a for a, b in zip(vals, vals[1:]))


@pytest.mark.parametrize("score,level", [(0, "low"), (29.9, "low"), (30, "suspicious"),
                                         (59.9, "suspicious"), (60, "high"), (80, "critical")])
def test_levels(score, level):
    assert re_.level_for(score) == level


def test_actions_follow_settings():
    s = SettingsModel()
    assert re_.action_for("critical", s) == "block"
    assert re_.action_for("high", s) == "block"
    assert re_.action_for("suspicious", s) == "warn"
    assert re_.action_for("low", s) == "allow"
    s2 = SettingsModel(block_level="critical")
    assert re_.action_for("high", s2) == "warn"
    s3 = SettingsModel(auto_block=False)
    assert re_.action_for("critical", s3) == "warn"
    assert re_.action_for("critical", SettingsModel(protection_enabled=False)) == "allow"


def test_combine_rules():
    assert re_.combine(50, 40, blacklisted=True, allowlisted=False)[0] == 100
    assert re_.combine(90, 40, blacklisted=True, allowlisted=True)[0] == 0
    final, note = re_.combine(None, 100, False, False)
    assert final <= 90 and "ML" in note
    # olasılıksal VEYA: sonuç her iki bileşenden de küçük olamaz
    f, _ = re_.combine(40, 30, False, False)
    assert f >= 40 and f >= 0.9 * 30


def _url_findings(url):
    return re_.url_rules(fe.extract_url_features(url), fe.url_context(url))


def test_https_alone_gives_no_safe_bonus_and_official_brand_is_clean():
    assert _url_findings("https://www.paypal.com/") == []
    ids = {f["id"] for f in _url_findings("http://www.paypal.com/")}
    assert ids == {"url_no_https"}


def test_brand_name_alone_is_not_decisive():
    findings = _url_findings("https://paypal-destek.com/")
    score = re_.rule_score(findings)
    final, _ = re_.combine(None, score, False, False)
    assert re_.level_for(final) == "low"          # yalnızca marka adı -> engelleme yok
    assert any(f["id"] == "url_brand_mismatch" for f in findings)


def test_strong_rules_fire():
    ids = {f["id"] for f in _url_findings("http://paypal.com.hesap-dogrula.tk/giris")}
    assert {"url_brand_subdomain", "url_suspicious_tld", "url_no_https"} <= ids
    assert "url_ip_host" in {f["id"] for f in _url_findings("http://10.0.0.5/login")}


def test_page_rules_external_login_form():
    url = "https://novabank-giris.localhost/"
    page = {"title": "NovaBank Giriş", "password_field_count": 1, "login_form_count": 1,
            "form_action_hosts": ["toplayici.localhost"]}
    pf = fe.extract_page_features(url, page)
    ids = {f["id"] for f in re_.page_rules(pf, fe.page_context(url, page),
                                           fe.extract_url_features(url), "novabank-giris.localhost")}
    assert {"page_external_login_form", "page_title_brand"} <= ids


def test_allowlist_matching():
    s = SettingsModel(allowlist=["example.com"])
    assert re_.is_allowlisted("www.example.com", "example.com", s)
    assert re_.is_allowlisted("a.b.example.com", "example.com", s)
    assert not re_.is_allowlisted("example.com.evil.tk", "evil.tk", s)
