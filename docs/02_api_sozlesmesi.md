# 2. Ortak API sözleşmesi ve özellik şeması

**Bu belge ekibin eş zamanlı çalışabilmesi için 1. gün dondurulur.** Değişiklik gerektiğinde `backend/schemas.py`, `backend/feature_extractor.py`, `extension/background.js` / `content.js` ve bu belge **aynı pull request'te** güncellenir. Otomatik doğrulama: `tests/test_api.py::test_content_script_contract`.

Taban adres: `http://127.0.0.1:8000` · Etkileşimli belge: `http://127.0.0.1:8000/docs`

## 2.1 Uç noktalar

| Yöntem | Yol | Açıklama |
|---|---|---|
| GET | `/health` | Durum, yüklü modeller, kara liste kayıt sayısı |
| POST | `/analyze/url` | Yalnızca URL analizi (sayfa yüklenmeden önce) |
| POST | `/analyze/page` | URL + DOM özellikleri analizi |
| GET | `/history?limit=50&offset=0` | Analiz geçmişi (yalnızca alan adları) |
| DELETE | `/history` | Geçmişi temizler |
| GET | `/statistics?days=14` | Panel istatistikleri |
| GET | `/model/info` | Model adı, özellik listesi, eşikler, test metrikleri |
| POST | `/feedback` | Kullanıcı geri bildirimi: `{"url", "kind": "phishing"\|"false_positive", "add_to_allowlist", "risk_score"}` |
| GET | `/feedback` | Geri bildirim kayıtları ve sayıları |
| GET | `/settings` | Koruma ayarları |
| PUT | `/settings` | Koruma ayarlarını kaydeder |

Hata kodları: `400` geçersiz URL / Host, `403` izin verilmeyen Origin, `413` gövde > 64 KB, `422` şema hatası, `429` hız sınırı (300 istek / 10 sn), `504` analiz zaman aşımı (2 sn).

## 2.2 POST /analyze/url

```json
{ "url": "https://ornek.com/giris", "visit_id": "a1b2c3d4e5f6" }
```
`visit_id` isteğe bağlıdır; aynı ziyaretin URL ve sayfa analizleri geçmişte tek satırda birleşir.

## 2.3 POST /analyze/page

```json
{
  "url": "https://ornek.com/giris",
  "visit_id": "a1b2c3d4e5f6",
  "redirect_count": 0,
  "page": {
    "title": "Ornek - Giris",
    "form_count": 1, "login_form_count": 1, "password_field_count": 1,
    "card_field_count": 0, "identity_field_count": 0,
    "hidden_input_count": 2, "has_submit_button": true,
    "form_action_hosts": ["toplayici.baska-site.com"],
    "empty_form_action_count": 0, "suspicious_form_action_count": 0,
    "iframe_count": 0, "invisible_iframe_count": 0, "hidden_element_count": 3,
    "link_hosts": {"ornek.com": 12, "facebook.com": 1},
    "relative_link_count": 20, "empty_link_count": 4,
    "resource_hosts": {"cdn.ornek.com": 5}, "relative_resource_count": 8,
    "img_count": 10, "css_count": 2, "js_count": 6,
    "has_favicon": true, "has_description": true, "has_copyright": true,
    "has_social_net": true, "has_bank_kw": false, "has_pay_kw": false, "has_crypto_kw": false,
    "meta_refresh": false, "meta_refresh_external": false,
    "js_redirect_hint_count": 0, "popup_hint_count": 0
  }
}
```

**Gizlilik:** Şemada kullanıcı girdisi için alan YOKTUR; bilinmeyen alan gönderilirse istek `422` ile reddedilir.

## 2.4 Analiz yanıtı (her iki analiz uç noktası)

```json
{
  "analysis_id": 17,
  "stage": "page",
  "host": "ornek-giris.xyz",
  "domain": "ornek-giris.xyz",
  "risk_score": 91.4,
  "risk_level": "critical",
  "action": "block",
  "score_kind": "risk_skoru",
  "score_note": "Bu değer ... RİSK SKORUDUR ...",
  "allowlisted": false,
  "ml": {
    "available": true, "model_name": "XGBoost", "feature_set": "page",
    "probability": 0.97, "score": 88.5, "explainer": "shap_tree",
    "top_features": [
      {"feature": "brand_lookalike_score", "label": "Bir markaya benzeyen alan adı",
       "value": 1.0, "value_text": "1.00", "contribution": 1.84, "direction": "risk_artirdi"}
    ]
  },
  "rules": {
    "score": 65,
    "findings": [
      {"id": "page_external_login_form", "title": "Farklı alan adına gönderilen giriş formu",
       "detail": "...", "severity": "high", "weight": 35}
    ]
  },
  "blacklist": {"matched": false, "source": null, "entry": null},
  "reputation": {"available": true, "rank": null, "tier": null, "factor": 1.0,
                 "shared_hosting": false, "note": "Alan adı popülerlik listesinin ilk 200,000 sırasında değil."},
  "domain_age": {"checked": false, "note": "Alan adı yaşı sorgusu ayarlardan kapalı."},
  "sensitive_inputs": true,
  "strong_evidence": true,
  "decision_note": "",
  "duration_ms": 12.3,
  "cached": false
}
```

- `risk_level`: `low | suspicious | high | critical` (backend'e ulaşılamazsa eklenti tarafında `unknown`)
- `action`: `allow | warn | block` (ayarlara göre)
- Kural bulguları (`rules.findings`) ile model açıklamaları (`ml.top_features`) **ayrı** alanlardadır; arayüz bunları ayrı bölümlerde gösterir.
- `ml.score`: modelin eşiklere göre ölçeklenmiş puanı; `ml.adjusted_score`: popülerlik indirimi sonrası (birleştirmede bu kullanılır).
- `ml.top_features[].baseline_text`: özelliğin eğitim verisindeki ortalaması ("ortalama 15.2"); açıklamalar ortalama bir siteye göredir.
- `strong_evidence` + `sensitive_inputs` → `action`: kesin kanıt yoksa URL aşamasında `allow` (sayfa beklenir), sayfa aşamasında hassas alan yoksa `allow`. Gerekçe `decision_note`'tadır. **Seviye ve puan değişmez**, yalnızca eylem.

## 2.5 Ayarlar

```json
{
  "protection_enabled": true, "auto_block": true, "block_level": "high",
  "warn_on_suspicious": true, "analyze_pages": true, "history_enabled": true,
  "warn_only_on_sensitive_pages": true, "domain_age_lookup": false,
  "allowlist": ["ornek.edu.tr"]
}
```

## 2.6 Ortak özellik listesi

Kaynak: `backend/feature_extractor.py` (`DOMAIN_FEATURES`, `HOST_FEATURES`, `SCHEME_FEATURES`, `PATH_FEATURES`, `PAGE_MODEL_FEATURES`). Türkçe adlar `FEATURE_LABELS_TR` sözlüğündedir.

**DOMAIN (14) – yalnızca kayıtlı alan adından:** domain_length, domain_label_length, domain_digit_count, domain_hyphen_count, domain_entropy, domain_vowel_ratio, tld_length, suspicious_tld, has_ip, domain_is_punycode, domain_mixed_script, domain_keyword_count, domain_brand_lookalike, domain_brand_mismatch

**HOST (15):** host_length, subdomain_count, host_digit_count, host_hyphen_count, host_dot_count, has_port, is_punycode, has_non_ascii, mixed_script, host_entropy, keyword_count_host, brand_in_subdomain, brand_lookalike_score, brand_domain_mismatch

**SCHEME (1):** is_https

**PATH (15):** url_length, path_length, path_depth, query_length, num_query_params, digit_count_url, special_char_count_url, hyphen_count_url, percent_encoded_count, has_at_symbol, has_double_slash_path, has_embedded_url, url_entropy, keyword_count_path, brand_in_path
**Metin girdisi:** `domain_text` = kayıtlı alan adı (eTLD+1). Karakter n-gram modeli seçilirse kullanılır; `feature_extractor.model_inputs()` sayısal özelliklerle birlikte üretir.

**Hangi grupların modele girdiği eğitimde otomatik belirlenir** (`decide_feature_groups`): bir grubun dayandığı yapısal özellik (alt alan adı / HTTPS / yol) bir sınıfta neredeyse sabitse (≤%1 veya ≥%99) grup modelden çıkarılır ve yalnızca kural motorunda kullanılır. PhiUSIIL'de meşru URL'lerin tamamı `https://www.<alanadı>` olduğundan **URL modeli yalnızca DOMAIN grubunu** kullanır. Bütün gruplar her istekte hesaplanır (kurallar için); model yalnızca paketindeki `feature_names` listesini kullanır.

**PAGE (21):** has_password_field, has_hidden_fields, has_submit_button, has_external_form_submit, iframe_count, img_count, css_count, js_count, self_ref_count, empty_ref_count, external_ref_count, external_ref_ratio, has_title, title_domain_match, has_favicon, has_description, has_copyright, has_social_net, has_bank_kw, has_pay_kw, has_crypto_kw

Tanım ayrıntıları: "harici" = farklı **kayıtlı alan adı** (Public Suffix List ile, ör. `a.example.co.uk` ve `b.example.co.uk` aynı). Host özelliklerinden önce baştaki `www.` kaldırılır; `/` kök yolu boş yol sayılır.
