"""
FastAPI uç nokta ve güvenlik testleri: python -m pytest tests/test_api.py -v
"""

import json
from pathlib import Path

import pytest

from backend.schemas import PageFeaturesIn

FIXTURES = json.loads((Path(__file__).parent / "fixtures" / "demo_page_features.json")
                      .read_text(encoding="utf-8"))["pages"]
EXT_ORIGIN = "moz-extension://1234abcd-12ab-34cd-56ef-1234567890ab"
CHROME_EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["models"] == {"url": True, "page": True}


def test_analyze_url_response_shape(client):
    r = client.post("/analyze/url", json={"url": "https://www.example.com/"})
    assert r.status_code == 200
    b = r.json()
    assert 0 <= b["risk_score"] <= 100
    assert b["risk_level"] in {"low", "suspicious", "high", "critical"}
    assert b["action"] in {"allow", "warn", "block"}
    assert b["ml"]["available"] is True and "yorumlanmamalıdır" in b["score_note"]


def test_cache_hit(client):
    url = {"url": "https://cache-test.example.org/"}
    assert client.post("/analyze/url", json=url).json()["cached"] is False
    assert client.post("/analyze/url", json=url).json()["cached"] is True


@pytest.mark.parametrize("payload", [
    {"url": "ftp://example.com/file"},
    {"url": "javascript:alert(1)//x"},
    {"url": "https://a.com/", "unexpected": 1},
    {"url": "https://" + "a" * 3000 + ".com"},
    {},
])
def test_invalid_requests_rejected(client, payload):
    assert client.post("/analyze/url", json=payload).status_code == 422


def test_page_payload_cannot_contain_user_data(client):
    r = client.post("/analyze/page", json={"url": "https://a.com/",
                                           "page": {"password_value": "gizli"}})
    assert r.status_code == 422


def test_body_size_limit(client):
    r = client.post("/analyze/url", content=b"x" * 70_000,
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_web_origin_forbidden_extension_origin_allowed(client):
    r = client.post("/analyze/url", json={"url": "https://a.com/"},
                    headers={"Origin": "https://kotu-site.example"})
    assert r.status_code == 403
    r = client.post("/analyze/url", json={"url": "https://a.com/"}, headers={"Origin": EXT_ORIGIN})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == EXT_ORIGIN
    r2 = client.post("/analyze/url", json={"url": "https://a.com/"}, headers={"Origin": CHROME_EXT_ORIGIN})
    assert r2.status_code == 200
    assert r2.headers.get("access-control-allow-origin") == CHROME_EXT_ORIGIN
    pre = client.options("/settings", headers={"Origin": "https://kotu-site.example",
                                               "Access-Control-Request-Method": "PUT"})
    assert pre.headers.get("access-control-allow-origin") is None


def test_own_origin_allowed_for_docs_page(client):
    r = client.post("/analyze/url", json={"url": "https://a.com/"},
                    headers={"Origin": "http://127.0.0.1:8000"})
    assert r.status_code == 200
    r = client.post("/analyze/url", json={"url": "https://a.com/"},
                    headers={"Origin": "http://127.0.0.1:9999"})
    assert r.status_code == 403


def test_dns_rebinding_host_header_rejected(client):
    r = client.get("/health", headers={"Host": "kotu-site.example"})
    assert r.status_code == 400


def test_blacklist_match_is_critical(client):
    r = client.post("/analyze/url", json={"url": "http://alt.kara-liste-demo.localhost/x"}).json()
    assert r["blacklist"]["matched"] and r["risk_score"] == 100
    assert r["risk_level"] == "critical" and r["action"] == "block"


def test_history_privacy_and_visit_upsert(client):
    secret_url = "https://shop.example.net/odeme?kart=4111111111111111&token=abc"
    client.post("/analyze/url", json={"url": secret_url, "visit_id": "ziyaret1"})
    client.post("/analyze/page", json={"url": secret_url, "visit_id": "ziyaret1",
                                       "page": FIXTURES["normal"]["page"]})
    h = client.get("/history").json()
    assert h["total"] == 1                                  # aynı ziyaret tek satır
    row = h["items"][0]
    assert row["stage"] == "page" and row["host"] == "shop.example.net"
    dumped = json.dumps(h)
    assert "4111" not in dumped and "token" not in dumped and "/odeme" not in dumped


def test_clear_history_and_statistics(client):
    for u in ("https://a.example.com/", "http://10.1.2.3/login", "http://kara-liste-demo.localhost/"):
        client.post("/analyze/url", json={"url": u})
    s = client.get("/statistics").json()
    assert s["total"] == 3 and s["blocked"] >= 1 and len(s["daily"]) == 14
    assert sum(s["by_level"].values()) == 3
    assert client.delete("/history").json()["deleted"] == 3
    assert client.get("/statistics").json()["total"] == 0


def test_settings_roundtrip_and_effects(client):
    r = client.put("/settings", json={"allowlist": ["https://Kara-Liste-Demo.localhost/yol"],
                                      "history_enabled": False})
    assert r.json()["allowlist"] == ["kara-liste-demo.localhost"]
    b = client.post("/analyze/url", json={"url": "http://kara-liste-demo.localhost/"}).json()
    assert b["allowlisted"] and b["risk_score"] == 0 and b["action"] == "allow"
    assert client.get("/history").json()["total"] == 0      # geçmiş kapalı
    client.put("/settings", json={"protection_enabled": False})
    b = client.post("/analyze/url", json={"url": "http://10.0.0.1/login"}).json()
    assert b["action"] == "allow"
    assert client.put("/settings", json={"block_level": "her-zaman"}).status_code == 422


def test_model_info(client):
    info = client.get("/model/info").json()
    for stage in ("url", "page"):
        m = info["models"][stage]
        assert m["available"] and set(m["thresholds"]) >= {"suspicious", "high", "critical"}


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_content_script_contract(client, name):
    """content.js'in demo sayfalarında ürettiği gerçek çıktı şemaya uyar ve analiz edilir."""
    fx = FIXTURES[name]
    PageFeaturesIn(**fx["page"])
    r = client.post("/analyze/page", json={"url": fx["url"], "page": fx["page"]})
    assert r.status_code == 200, r.text
    assert r.json()["stage"] == "page"


def test_page_rules_on_demo_fixtures(client):
    b = client.post("/analyze/page", json=FIXTURES["suspicious_login"]).json()
    ids = {f["id"] for f in b["rules"]["findings"]}
    assert {"page_external_login_form", "page_title_brand", "url_brand_mismatch"} <= ids
    legit = client.post("/analyze/page", json=FIXTURES["legit_login"]).json()
    legit_ids = {f["id"] for f in legit["rules"]["findings"]}
    assert "page_title_brand" not in legit_ids and "page_external_login_form" not in legit_ids


def test_rules_only_mode_when_models_missing(client, tmp_path):
    from backend import main
    from backend.prediction import ModelManager
    saved = main.state.models
    main.state.models = ModelManager(tmp_path)
    try:
        b = client.post("/analyze/url", json={"url": "http://paypal.com.hesap-dogrula.tk/"}).json()
        assert b["ml"]["available"] is False
        assert "ML modeli kullanılamadı" in b["score_note"]
        assert b["risk_score"] <= 90
    finally:
        main.state.models = saved
        main.state.cache.clear()


def test_rate_limit(client, monkeypatch):
    from backend import config, main
    monkeypatch.setattr(config, "RATE_LIMIT_REQUESTS", 5)
    main.state.requests.clear()
    codes = [client.get("/health").status_code for _ in range(8)]
    assert codes.count(429) >= 1
    main.state.requests.clear()


def test_many_requests_and_latency(client):
    import time
    t0 = time.perf_counter()
    for i in range(100):
        r = client.post("/analyze/url", json={"url": f"http://site{i}.example-test.org/giris?i={i}"})
        assert r.status_code == 200
    per_req_ms = (time.perf_counter() - t0) * 1000 / 100
    assert per_req_ms < 200
