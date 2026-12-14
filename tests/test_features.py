"""URL ve sayfa özellik çıkarımı testleri: python -m pytest tests/test_features.py -v"""

import pytest

from backend import feature_extractor as fe


def test_feature_order_matches_schema():
    f = fe.extract_url_features("https://www.example.com/a/b?x=1")
    assert list(f) == fe.URL_FEATURES
    assert all(isinstance(v, float) for v in f.values())


def test_www_and_root_path_normalization():
    a = fe.extract_url_features("https://www.example.com/")
    b = fe.extract_url_features("https://example.com")
    host_feats = fe.HOST_FEATURES + fe.SCHEME_FEATURES
    assert {k: a[k] for k in host_feats} == {k: b[k] for k in host_feats}
    assert a["path_length"] == 0 and b["path_length"] == 0


def test_domain_features_ignore_subdomain_path_and_scheme():
    """DOMAIN grubu veri seti artefaktlarından (www/yol/https) etkilenmemeli."""
    a = fe.extract_url_features("https://www.github.com")
    b = fe.extract_url_features("http://gist.api.github.com/python/cpython?tab=readme")
    assert {k: a[k] for k in fe.DOMAIN_FEATURES} == {k: b[k] for k in fe.DOMAIN_FEATURES}


def test_public_suffix_rules():
    p = fe.parse_url("https://login.paypal.com.secure-x.co.uk/")
    assert p.registered_domain == "secure-x.co.uk"
    assert p.suffix == "co.uk"
    assert fe.parse_url("https://www.garanti.com.tr").registered_domain == "garanti.com.tr"


def test_psl_is_offline():
    # Çalışma anında PSL indirilmez (gömülü liste kullanılır)
    assert fe._TLD_EXTRACT.suffix_list_urls == ()


def test_ip_detection():
    assert fe.extract_url_features("http://192.168.1.10/login")["has_ip"] == 1
    assert fe.extract_url_features("http://[::1]:8080/")["has_ip"] == 1
    assert fe.extract_url_features("http://3232235777/")["has_ip"] == 1
    assert fe.extract_url_features("https://example.com/")["has_ip"] == 0


def test_punycode_homograph_and_lookalike():
    f = fe.extract_url_features("https://xn--pypal-4ve.com/")
    assert f["is_punycode"] == 1 and f["has_non_ascii"] == 1
    assert f["brand_lookalike_score"] == 1.0          # Kiril 'а' -> paypal
    assert fe.extract_url_features("https://paypa1-giris.com/")["brand_lookalike_score"] == 1.0
    assert fe.url_context("https://amaz0n-destek.xyz/")["lookalike_brand"] == "amazon"


def test_official_brand_domain_is_not_mismatch():
    f = fe.extract_url_features("https://www.paypal.com/signin")
    assert f["brand_domain_mismatch"] == 0 and f["brand_lookalike_score"] == 0


def test_brand_in_subdomain_mismatch():
    f = fe.extract_url_features("https://paypal.com.hesap-dogrula.tk/")
    assert f["brand_in_subdomain"] == 1 and f["brand_domain_mismatch"] == 1
    assert f["suspicious_tld"] == 1


def test_special_chars_encoding_and_at_symbol():
    f = fe.extract_url_features("http://user@evil.example/%2F%2Fx?a=1&b=2")
    assert f["has_at_symbol"] == 1
    assert f["percent_encoded_count"] == 2
    assert f["num_query_params"] == 2


def test_entropy_bounds():
    assert fe.shannon_entropy("") == 0
    assert fe.shannon_entropy("aaaa") == 0
    assert fe.shannon_entropy("abcd") == pytest.approx(2.0)


def test_invalid_urls():
    with pytest.raises(fe.URLParseError):
        fe.parse_url("")
    with pytest.raises(fe.URLParseError):
        fe.parse_url("http://")


def test_title_domain_match():
    assert fe.title_domain_match("Garanti BBVA - Giriş", "garanti") == 1.0
    assert fe.title_domain_match("", "garanti") == 0.0
    assert 0.0 <= fe.title_domain_match("Tamamen alakasız", "garanti") < 1.0


def test_page_features_use_registered_domain():
    page = {"title": "Ornek", "password_field_count": 1,
            "form_action_hosts": ["login.example.com"],               # aynı kayıtlı alan adı
            "link_hosts": {"cdn.example.com": 3, "other.org": 1}, "relative_link_count": 4}
    f = fe.extract_page_features("https://www.example.com/", page)
    assert list(f) == fe.PAGE_MODEL_FEATURES
    assert f["has_external_form_submit"] == 0
    assert f["self_ref_count"] == 7 and f["external_ref_count"] == 1
    page["form_action_hosts"] = ["collector.other.org"]
    assert fe.extract_page_features("https://www.example.com/", page)["has_external_form_submit"] == 1


def test_page_context_title_brand():
    ctx = fe.page_context("https://novabank-giris.localhost/", {"title": "NovaBank Giriş"})
    assert ctx["title_brands"] == ["novabank"]
    ctx2 = fe.page_context("http://novabank.localhost/", {"title": "NovaBank Giriş"})
    assert ctx2["title_brands"] == []


def test_extraction_speed():
    import time
    t0 = time.perf_counter()
    for i in range(300):
        fe.extract_url_features(f"http://sub{i}.example-login.xyz/a/b?c={i}")
    assert (time.perf_counter() - t0) / 300 < 0.01   # URL başına < 10 ms
