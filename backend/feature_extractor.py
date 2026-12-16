"""
PhishGuard AI - Ortak özellik çıkarım modülü
============================================

Bu modül projenin "tek doğruluk kaynağıdır":
  * machine_learning/preprocessing.py eğitim verisini BU modülle üretir,
  * backend/prediction.py canlı tahminde BU modülü kullanır.

Böylece eğitim ve tahmin aşamasında birebir aynı özellik mantığı uygulanır
(train/serve skew önlenir).

Önemli tasarım kararları
------------------------
1. Backend hiçbir URL'yi ziyaret etmez. Bütün URL özellikleri yalnızca URL
   metninden hesaplanır (SSRF riski yok).
2. Alan adı ayrıştırmada Public Suffix List kullanılır (tldextract'ın pakete
   gömülü kopyası; çalışma anında internetten indirme YAPILMAZ).
3. Host özellikleri hesaplanırken baştaki "www." kaldırılır. Sebep: PhiUSIIL
   veri setinde meşru URL'lerin büyük bölümü "https://www." ile başlar; model
   "www yoksa phishing" gibi bir veri seti artefaktını öğrenmesin.
4. Yol ("/") tek başına boş yol kabul edilir: "https://a.com" ile
   "https://a.com/" aynı özellikleri üretir.
5. Özellikler gruplara ayrılmıştır (HOST, SCHEME, PATH). Eğitim betiği veri
   setindeki dağılıma bakarak PATH grubunu modelden çıkarabilir (bkz. docs).
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract
from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

# ---------------------------------------------------------------------------
# Sabitler
# ---------------------------------------------------------------------------

DATA_DIR = Path(__file__).resolve().parent / "data"

# Çevrimdışı PSL: suffix_list_urls=() -> internetten indirme yok, gömülü liste kullanılır.
_TLD_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False
)

# Yerel test/demo ortamları için "sahte" uzantılar (PSL'de yoklar).
DEV_SUFFIXES = {"localhost", "test", "example", "invalid", "local"}

# Phishing URL'lerinde sık görülen anahtar kelimeler (İngilizce + Türkçe).
SUSPICIOUS_KEYWORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "account",
    "update", "secure", "security", "banking", "confirm", "password", "passwd",
    "webscr", "wallet", "unlock", "suspend", "billing", "invoice", "support",
    "recover", "auth", "token", "session",
    "giris", "dogrula", "dogrulama", "hesap", "guncelle", "sifre", "odeme",
    "fatura", "kart", "musteri", "onay", "iade",
)

# Kötüye kullanımı yüksek / ücretsiz dağıtılan TLD'ler (kural ve model özelliği).
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click", "country",
    "work", "rest", "icu", "cam", "buzz", "sbs", "cfd", "monster", "quest",
    "support", "live", "online", "site", "website", "space", "fun", "lol",
}

# URL'deki "özel karakter" tanımı (harf/rakam dışındaki ve yaygın ayraçlar).
SPECIAL_CHARS = set("@~!$&'()*+,;=%#?_-.:/[]")

# Görsel olarak benzer (homoglif) karakterlerin sadeleştirilmesi.
_CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i",
    # Latin harflere benzeyen Kiril/Yunan harfleri (homograf saldırıları)
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ο": "o", "ν": "v",
    "α": "a", "ı": "i",
})
_MULTI_CONFUSABLES = (("rn", "m"), ("vv", "w"), ("cl", "d"))

_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TOKEN_SPLIT_RE = re.compile(r"[^0-9a-zÀ-￿]+")

# ---------------------------------------------------------------------------
# Özellik listeleri (ORTAK ŞEMA) - sırası modelin beklediği sıradır
# ---------------------------------------------------------------------------

# DOMAIN: YALNIZCA kayıtlı alan adından (eTLD+1) hesaplanır. Alt alan adı, yol ve
# şemadan bağımsızdır; bu yüzden veri setindeki "meşru = https://www.<alanadı>"
# biçim artefaktından etkilenmez. URL modelinin ana özellik grubudur.
DOMAIN_FEATURES: List[str] = [
    "domain_length",          # kayıtlı alan adı (eTLD+1) uzunluğu
    "domain_label_length",    # ör. "garanti" uzunluğu
    "domain_digit_count",     # alan adı etiketindeki rakam sayısı
    "domain_hyphen_count",    # alan adı etiketindeki tire sayısı
    "domain_entropy",         # alan adı etiketinin Shannon entropisi
    "domain_vowel_ratio",     # sesli harf oranı (rastgele üretilmiş adlar düşük olur)
    "tld_length",             # public suffix uzunluğu
    "suspicious_tld",         # kötüye kullanımı yüksek TLD
    "has_ip",                 # host bir IP adresi mi
    "domain_is_punycode",     # alan adı etiketi xn-- ile mi başlıyor
    "domain_mixed_script",    # etikette Latin + Kiril/Yunan karışımı
    "domain_keyword_count",   # alan adı etiketinde şüpheli kelime sayısı
    "domain_brand_lookalike", # alan adı etiketinin markaya benzerliği (0-1)
    "domain_brand_mismatch",  # alan adı etiketinde marka adı var ama resmi alan adı değil
]

# HOST: alt alan adlarını da içeren özellikler (www. hariç). Veri setinde meşru
# örneklerin hiç alt alan adı yoksa artefakt üretir -> eğitimde otomatik dışlanır.
HOST_FEATURES: List[str] = [
    "host_length",            # www. hariç host uzunluğu
    "subdomain_count",        # www. hariç alt alan adı sayısı
    "host_digit_count",       # host içindeki rakam sayısı
    "host_hyphen_count",      # host içindeki tire sayısı
    "host_dot_count",         # host içindeki nokta sayısı
    "has_port",               # açık port belirtilmiş mi
    "is_punycode",            # xn-- etiketi var mı
    "has_non_ascii",          # çözülmüş host ASCII dışı karakter içeriyor mu
    "mixed_script",           # aynı etikette Latin + Kiril/Yunan karışımı
    "host_entropy",           # host Shannon entropisi
    "keyword_count_host",     # host içindeki şüpheli anahtar kelime sayısı
    "brand_in_subdomain",     # marka adı alt alan adında ama alan adı markanın değil
    "brand_lookalike_score",  # alan adının bir markaya benzerliği (0-1, tam eşleşme hariç)
    "brand_domain_mismatch",  # marka adı host'ta geçiyor ama resmi alan adı değil
]

SCHEME_FEATURES: List[str] = ["is_https"]

PATH_FEATURES: List[str] = [
    "url_length",             # normalize edilmiş tam URL uzunluğu
    "path_length",
    "path_depth",
    "query_length",
    "num_query_params",
    "digit_count_url",
    "special_char_count_url",
    "hyphen_count_url",
    "percent_encoded_count",  # %xx URL kodlama sayısı
    "has_at_symbol",
    "has_double_slash_path",
    "has_embedded_url",       # yol/sorgu içinde başka bir http(s) adresi
    "url_entropy",
    "keyword_count_path",
    "brand_in_path",
]

URL_FEATURES: List[str] = DOMAIN_FEATURES + HOST_FEATURES + SCHEME_FEATURES + PATH_FEATURES

# Metin girdisi: kayıtlı alan adının kendisi (karakter n-gram modeli için).
# Yalnızca eTLD+1 olduğu için www/yol/alt alan adı artefaktlarından etkilenmez.
TEXT_FEATURE = "domain_text"

# Eğitimde artefakt kontrolüne göre seçilebilen gruplar
FEATURE_GROUPS: Dict[str, List[str]] = {
    "domain": DOMAIN_FEATURES,
    "host": HOST_FEATURES,
    "scheme": SCHEME_FEATURES,
    "path": PATH_FEATURES,
}

# Sayfa (HTML/DOM) özellikleri: content script'ten gelen sayımlardan hesaplanır.
# Hepsi PhiUSIIL'de karşılığı olan sütunlardır (eşleme preprocessing.py'de).
PAGE_MODEL_FEATURES: List[str] = [
    "has_password_field",
    "has_hidden_fields",
    "has_submit_button",
    "has_external_form_submit",
    "iframe_count",
    "img_count",
    "css_count",
    "js_count",
    "self_ref_count",
    "empty_ref_count",
    "external_ref_count",
    "external_ref_ratio",
    "has_title",
    "title_domain_match",
    "has_favicon",
    "has_description",
    "has_copyright",
    "has_social_net",
    "has_bank_kw",
    "has_pay_kw",
    "has_crypto_kw",
]

# Türkçe okunabilir adlar (XAI çıktısı için)
FEATURE_LABELS_TR: Dict[str, str] = {
    "domain_label_length": "Alan adı etiketi uzunluğu",
    "domain_digit_count": "Alan adındaki rakam sayısı",
    "domain_hyphen_count": "Alan adındaki tire sayısı",
    "domain_entropy": "Alan adı rastgelelik (entropi) değeri",
    "domain_vowel_ratio": "Alan adındaki sesli harf oranı",
    "domain_is_punycode": "Punycode (xn--) alan adı",
    "domain_mixed_script": "Karışık alfabe (homograf) belirtisi",
    "domain_keyword_count": "Alan adında şüpheli kelime",
    "domain_brand_lookalike": "Bir markaya benzeyen alan adı",
    "domain_brand_mismatch": "Marka adı ile alan adı uyumsuzluğu",
    "host_length": "Alan adı (host) uzunluğu",
    "domain_length": "Kayıtlı alan adı uzunluğu",
    "subdomain_count": "Alt alan adı sayısı",
    "host_digit_count": "Alan adındaki rakam sayısı",
    "host_hyphen_count": "Alan adındaki tire sayısı",
    "host_dot_count": "Alan adındaki nokta sayısı",
    "has_ip": "URL'de IP adresi kullanımı",
    "has_port": "Standart dışı port",
    "is_punycode": "Punycode (xn--) alan adı",
    "has_non_ascii": "ASCII dışı karakterli alan adı",
    "mixed_script": "Karışık alfabe (homograf) belirtisi",
    "host_entropy": "Alan adı rastgelelik (entropi) değeri",
    "tld_length": "Uzantı (TLD) uzunluğu",
    "suspicious_tld": "Kötüye kullanımı yüksek uzantı",
    "keyword_count_host": "Alan adında şüpheli kelime",
    "brand_in_subdomain": "Alt alan adında marka adı",
    "brand_lookalike_score": "Bir markaya benzeyen alan adı",
    "brand_domain_mismatch": "Marka adı ile alan adı uyumsuzluğu",
    "is_https": "HTTPS kullanımı",
    "url_length": "URL uzunluğu",
    "path_length": "Yol uzunluğu",
    "path_depth": "Yol derinliği",
    "query_length": "Sorgu metni uzunluğu",
    "num_query_params": "Sorgu parametresi sayısı",
    "digit_count_url": "URL'deki rakam sayısı",
    "special_char_count_url": "URL'deki özel karakter sayısı",
    "hyphen_count_url": "URL'deki tire sayısı",
    "percent_encoded_count": "URL kodlama (%xx) karakterleri",
    "has_at_symbol": "URL'de '@' karakteri",
    "has_double_slash_path": "Yolda '//' yönlendirme kalıbı",
    "has_embedded_url": "URL içinde gömülü başka adres",
    "url_entropy": "URL rastgelelik (entropi) değeri",
    "keyword_count_path": "Yolda şüpheli kelime",
    "brand_in_path": "Yolda marka adı",
    "has_password_field": "Parola alanı",
    "has_hidden_fields": "Gizli form alanları",
    "has_submit_button": "Gönder düğmesi",
    "has_external_form_submit": "Form başka alan adına gönderiyor",
    "iframe_count": "Iframe sayısı",
    "img_count": "Görsel sayısı",
    "css_count": "CSS dosyası sayısı",
    "js_count": "JavaScript dosyası sayısı",
    "self_ref_count": "Siteye içi bağlantı sayısı",
    "empty_ref_count": "Boş bağlantı sayısı",
    "external_ref_count": "Harici bağlantı sayısı",
    "external_ref_ratio": "Harici bağlantı oranı",
    "has_title": "Sayfa başlığı var",
    "title_domain_match": "Başlık-alan adı uyumu",
    "has_favicon": "Favicon var",
    "has_description": "Meta açıklama var",
    "has_copyright": "Telif bilgisi var",
    "has_social_net": "Sosyal medya bağlantısı var",
    "has_bank_kw": "Bankacılık kelimeleri",
    "has_pay_kw": "Ödeme kelimeleri",
    "has_crypto_kw": "Kripto para kelimeleri",
}


# ---------------------------------------------------------------------------
# Marka listesi
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def load_brands() -> Dict[str, List[str]]:
    """brands.json dosyasını okur: {marka: [resmi kayıtlı alan adları]}"""
    with open(DATA_DIR / "brands.json", encoding="utf-8") as f:
        data = json.load(f)
    return {k.lower(): [d.lower() for d in v] for k, v in data["brands"].items()}


@lru_cache(maxsize=1)
def _official_domains() -> frozenset:
    return frozenset(d for doms in load_brands().values() for d in doms)


# ---------------------------------------------------------------------------
# URL ayrıştırma
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ParsedURL:
    """Normalize edilmiş URL parçaları."""
    original: str
    normalized: str          # parça (#...) olmadan, kök yol "/" olmadan
    scheme: str
    host: str                # küçük harf, ASCII (punycode) biçiminde
    host_unicode: str        # punycode çözülmüş hali
    host_no_www: str
    port: Optional[int]
    path: str                # "/" -> ""
    query: str
    subdomain: str           # www. hariç
    domain_label: str        # ör. "garanti"
    suffix: str              # ör. "com.tr"
    registered_domain: str   # ör. "garanti.com.tr" (IP ise IP'nin kendisi)
    is_ip: bool


class URLParseError(ValueError):
    """Geçersiz URL için fırlatılır."""


def _is_ip(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # Ondalık/hex tamsayı biçimli IPv4 (ör. http://3232235777/)
    if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", h):
        return True
    return False


def _decode_idna(host: str) -> str:
    labels = []
    for lab in host.split("."):
        if lab.startswith("xn--"):
            try:
                labels.append(lab[4:].encode("ascii").decode("punycode"))
                continue
            except Exception:  # bozuk punycode -> olduğu gibi bırak
                pass
        labels.append(lab)
    return ".".join(labels)


def _encode_idna(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except Exception:
        return host


def split_host(host: str) -> tuple:
    """Host'u (subdomain, domain_label, suffix, registered_domain) olarak ayırır."""
    if _is_ip(host):
        return "", host, "", host
    ext = _TLD_EXTRACT(host)
    sub, dom, suf = ext.subdomain, ext.domain, ext.suffix
    if not suf:
        labels = host.split(".")
        if len(labels) >= 2 and labels[-1] in DEV_SUFFIXES:
            suf, dom, sub = labels[-1], labels[-2], ".".join(labels[:-2])
        elif len(labels) >= 2:
            suf, dom, sub = labels[-1], labels[-2], ".".join(labels[:-2])
        else:
            dom = host
    registered = f"{dom}.{suf}" if suf else dom
    return sub, dom, suf, registered


def parse_url(url: str) -> ParsedURL:
    """URL metnini güvenli biçimde ayrıştırır. Ağ isteği yapmaz."""
    if not isinstance(url, str):
        raise URLParseError("URL metin olmalıdır")
    raw = url.strip()
    if not raw or len(raw) > 8192:
        raise URLParseError("URL boş veya çok uzun")
    if "://" not in raw[:12]:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise URLParseError(f"URL ayrıştırılamadı: {exc}") from exc
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").strip(".").lower()
    if not host:
        raise URLParseError("URL'de host bulunamadı")
    host_ascii = _encode_idna(host) if not host.isascii() else host
    host_unicode = _decode_idna(host_ascii)
    host_no_www = host_ascii[4:] if host_ascii.startswith("www.") else host_ascii
    ip = _is_ip(host_ascii)
    sub, dom, suf, reg = split_host(host_ascii)
    if sub == "www":
        sub = ""
    elif sub.startswith("www."):
        sub = sub[4:]
    path = parts.path or ""
    if path == "/":
        path = ""
    query = parts.query or ""
    netloc = host_ascii + (f":{port}" if port else "")
    normalized = f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")
    return ParsedURL(
        original=url, normalized=normalized, scheme=scheme, host=host_ascii,
        host_unicode=host_unicode, host_no_www=host_no_www, port=port, path=path,
        query=query, subdomain=sub, domain_label=dom, suffix=suf,
        registered_domain=reg, is_ip=ip,
    )


# ---------------------------------------------------------------------------
# Yardımcı hesaplamalar
# ---------------------------------------------------------------------------

def shannon_entropy(text: str) -> float:
    """Karakter dağılımının Shannon entropisi (bit/karakter)."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _tokens(text: str) -> List[str]:
    return [t for t in _TOKEN_SPLIT_RE.split(text.lower()) if t]


def _deconfuse(token: str) -> str:
    t = token.translate(_CONFUSABLES)
    for a, b in _MULTI_CONFUSABLES:
        t = t.replace(a, b)
    return t


def _count_keywords(text: str) -> int:
    low = text.lower()
    return sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in low)


def _brand_present(text_tokens: Iterable[str], text_joined: str, brand: str) -> bool:
    """Marka, token olarak veya (uzun markalarda) alt dize olarak geçiyor mu?"""
    toks = set(text_tokens)
    if brand in toks:
        return True
    return len(brand) >= 6 and brand in text_joined


def _is_official(registered: str, brand: str) -> bool:
    return registered in load_brands().get(brand, [])


def _mixed_script(label: str) -> bool:
    scripts = set()
    for ch in label:
        if ch.isascii():
            if ch.isalpha():
                scripts.add("LATIN")
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        for s in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "ARABIC", "HEBREW"):
            if name.startswith(s):
                scripts.add(s)
    return len(scripts) > 1


def _lookalike(p: ParsedURL, include_subdomain: bool = True) -> tuple:
    """
    Alan adı ve alt alan adı etiketlerinin bir markaya benzerliği.
    Dönüş: (skor 0-1, marka veya None)
    * Resmi marka alan adı veya IP ise (0, None).
    * Marka adı birebir token olarak geçiyorsa bu "benzerlik" değil
      "uyumsuzluk" sinyalidir (brand_domain_mismatch) -> burada sayılmaz.
    * Homoglif sadeleştirme sonrası birebir eşleşme -> 1.0 (ör. paypa1 -> paypal).
    * Aksi halde normalize Levenshtein benzerliği (yalnızca >= 0.75 ise).
    """
    if p.is_ip or p.registered_domain in _official_domains():
        return 0.0, None
    labels = _decode_idna(p.domain_label + ("." + p.subdomain if include_subdomain else "")).lower()
    candidates = set(_tokens(labels)) | {_decode_idna(p.domain_label).lower().replace("-", "")}
    best, best_brand = 0.0, None
    for brand in load_brands():
        if len(brand) < 4:
            continue
        for tok in candidates:
            if len(tok) < 4 or tok == brand:
                continue
            if _deconfuse(tok) == brand:
                return 1.0, brand
            sim = Levenshtein.normalized_similarity(tok, brand)
            if sim > best:
                best, best_brand = sim, brand
    if best >= 0.75:
        return round(best, 4), best_brand
    return 0.0, None


def brand_lookalike_score(p: ParsedURL) -> float:
    """Alan adının bir markaya benzerlik skoru (0-1)."""
    return _lookalike(p)[0]


def find_brand_mentions(p: ParsedURL) -> Dict[str, List[str]]:
    """Host ve yolda geçen marka adları (resmi alan adı değilse)."""
    brands = load_brands()
    sub_tokens = _tokens(p.subdomain)
    label_tokens = _tokens(p.domain_label)
    path_text = unquote(p.path + " " + p.query).lower()
    path_tokens = _tokens(path_text)
    result = {"subdomain": [], "domain": [], "path": []}
    for brand in brands:
        if _is_official(p.registered_domain, brand):
            continue
        if _brand_present(sub_tokens, p.subdomain, brand):
            result["subdomain"].append(brand)
        if _brand_present(label_tokens, p.domain_label, brand):
            result["domain"].append(brand)
        if _brand_present(path_tokens, path_text, brand):
            result["path"].append(brand)
    return result


# ---------------------------------------------------------------------------
# URL özellikleri
# ---------------------------------------------------------------------------

def extract_url_features(url: str | ParsedURL) -> Dict[str, float]:
    """
    Bir URL'den URL_FEATURES listesindeki bütün özellikleri hesaplar.
    Dönen sözlüğün anahtar sırası URL_FEATURES ile aynıdır.
    """
    p = url if isinstance(url, ParsedURL) else parse_url(url)
    host = p.host_no_www
    host_unicode = _decode_idna(host)
    mentions = find_brand_mentions(p)
    norm = p.normalized
    path_and_query = p.path + ("?" + p.query if p.query else "")
    query_params = parse_qsl(p.query, keep_blank_values=True)

    label = p.domain_label.lower()
    label_unicode = _decode_idna(label)
    letters = [ch for ch in label_unicode if ch.isalpha()]
    f: Dict[str, float] = {
        # --- DOMAIN (yalnızca eTLD+1) ---
        "domain_length": len(p.registered_domain),
        "domain_label_length": len(label),
        "domain_digit_count": sum(ch.isdigit() for ch in label),
        "domain_hyphen_count": label.count("-"),
        "domain_entropy": round(shannon_entropy(label), 4),
        "domain_vowel_ratio": round(sum(ch in "aeiouıöü" for ch in letters) / len(letters), 4) if letters else 0.0,
        "tld_length": len(p.suffix),
        "suspicious_tld": int(p.suffix.split(".")[-1] in SUSPICIOUS_TLDS if p.suffix else 0),
        "has_ip": int(p.is_ip),
        "domain_is_punycode": int(label.startswith("xn--")),
        "domain_mixed_script": int(_mixed_script(label_unicode)),
        "domain_keyword_count": 0 if p.is_ip else _count_keywords(label),
        "domain_brand_lookalike": _lookalike(p, include_subdomain=False)[0],
        "domain_brand_mismatch": int(bool(mentions["domain"])),
        # --- HOST ---
        "host_length": len(host),
        "subdomain_count": 0 if (p.is_ip or not p.subdomain) else len(p.subdomain.split(".")),
        "host_digit_count": sum(ch.isdigit() for ch in host),
        "host_hyphen_count": host.count("-"),
        "host_dot_count": host.count("."),
        "has_port": int(p.port is not None and p.port not in (80, 443)),
        "is_punycode": int(any(lab.startswith("xn--") for lab in host.split("."))),
        "has_non_ascii": int(not host_unicode.isascii()),
        "mixed_script": int(any(_mixed_script(lab) for lab in host_unicode.split("."))),
        "host_entropy": round(shannon_entropy(host), 4),
        "keyword_count_host": _count_keywords(host),
        "brand_in_subdomain": int(bool(mentions["subdomain"])),
        "brand_lookalike_score": brand_lookalike_score(p),
        "brand_domain_mismatch": int(bool(mentions["subdomain"] or mentions["domain"])),
        # --- SCHEME ---
        "is_https": int(p.scheme == "https"),
        # --- PATH ---
        "url_length": len(norm),
        "path_length": len(p.path),
        "path_depth": len([s for s in p.path.split("/") if s]),
        "query_length": len(p.query),
        "num_query_params": len(query_params),
        "digit_count_url": sum(ch.isdigit() for ch in norm),
        "special_char_count_url": sum(ch in SPECIAL_CHARS for ch in path_and_query),
        "hyphen_count_url": norm.count("-"),
        "percent_encoded_count": len(_PERCENT_RE.findall(norm)),
        "has_at_symbol": int("@" in p.original.split("://", 1)[-1]),
        "has_double_slash_path": int("//" in p.path),
        "has_embedded_url": int(bool(re.search(r"https?(:|%3a)", path_and_query, re.I))),
        "url_entropy": round(shannon_entropy(norm), 4),
        "keyword_count_path": _count_keywords(unquote(path_and_query)),
        "brand_in_path": int(bool(mentions["path"])),
    }
    return {k: float(f[k]) for k in URL_FEATURES}


def model_inputs(url: str | ParsedURL) -> Dict[str, Any]:
    """
    URL modeline verilebilecek TÜM girdiler: sayısal URL özellikleri + alan adı metni.
    Eğitimde (preprocessing: groups = registered_domain) ve canlıda aynı tanım.
    """
    p = url if isinstance(url, ParsedURL) else parse_url(url)
    out: Dict[str, Any] = dict(extract_url_features(p))
    out[TEXT_FEATURE] = p.registered_domain
    return out


def url_context(url: str | ParsedURL) -> Dict[str, Any]:
    """Kural motoru ve açıklamalar için ek (modele girmeyen) bağlam bilgisi."""
    p = url if isinstance(url, ParsedURL) else parse_url(url)
    mentions = find_brand_mentions(p)
    lookalike_brand = _lookalike(p)[1]
    return {
        "host": p.host,
        "host_unicode": p.host_unicode,
        "registered_domain": p.registered_domain,
        "domain_label": p.domain_label,
        "brand_mentions": mentions,
        "lookalike_brand": lookalike_brand,
        "is_official_brand_domain": p.registered_domain in _official_domains(),
    }


# ---------------------------------------------------------------------------
# Sayfa (HTML) özellikleri
# ---------------------------------------------------------------------------

def normalize_title(title: str) -> str:
    t = unicodedata.normalize("NFKC", title or "").lower()
    return " ".join(_tokens(t))


def title_domain_match(title: str, domain_label: str) -> float:
    """
    Sayfa başlığı ile alan adı etiketinin uyumu (0-1).
    Eğitimde veri setinin Title sütunundan, canlıda content script'in
    gönderdiği başlıktan AYNI fonksiyonla hesaplanır.
    """
    t = normalize_title(title)
    label = (domain_label or "").lower().replace("-", "")
    if not t or len(label) < 2:
        return 0.0
    compact = t.replace(" ", "")
    if label in compact:
        return 1.0
    return round(fuzz.partial_ratio(label, compact) / 100.0, 4)


def registered_domain_of_host(host: str) -> str:
    host = (host or "").strip().lower().strip(".")
    if not host:
        return ""
    return split_host(_encode_idna(host) if not host.isascii() else host)[3]


def _host_counts(mapping: Optional[Mapping[str, int]], page_reg: str) -> tuple:
    """{host: adet} -> (aynı kayıtlı alan adı adedi, farklı alan adı adedi)"""
    same = other = 0
    for h, c in (mapping or {}).items():
        try:
            c = max(0, int(c))
        except (TypeError, ValueError):
            continue
        if registered_domain_of_host(h) == page_reg:
            same += c
        else:
            other += c
    return same, other


def extract_page_features(url: str | ParsedURL, page: Mapping[str, Any]) -> Dict[str, float]:
    """
    Content script'in gönderdiği sayım/bayrak verisinden PAGE_MODEL_FEATURES
    hesaplanır. Alan adı karşılaştırmaları PSL ile backend'de yapılır.
    """
    p = url if isinstance(url, ParsedURL) else parse_url(url)
    reg = p.registered_domain

    link_same, link_ext = _host_counts(page.get("link_hosts"), reg)
    self_ref = int(page.get("relative_link_count", 0)) + link_same
    empty_ref = int(page.get("empty_link_count", 0))
    ext_ref = link_ext
    total_ref = self_ref + empty_ref + ext_ref

    form_hosts = [h for h in (page.get("form_action_hosts") or []) if h]
    external_form = any(registered_domain_of_host(h) != reg for h in form_hosts)

    f = {
        "has_password_field": int(int(page.get("password_field_count", 0)) > 0),
        "has_hidden_fields": int(int(page.get("hidden_input_count", 0)) > 0),
        "has_submit_button": int(bool(page.get("has_submit_button", False))),
        "has_external_form_submit": int(external_form),
        "iframe_count": int(page.get("iframe_count", 0)),
        "img_count": int(page.get("img_count", 0)),
        "css_count": int(page.get("css_count", 0)),
        "js_count": int(page.get("js_count", 0)),
        "self_ref_count": self_ref,
        "empty_ref_count": empty_ref,
        "external_ref_count": ext_ref,
        "external_ref_ratio": round(ext_ref / total_ref, 4) if total_ref else 0.0,
        "has_title": int(bool((page.get("title") or "").strip())),
        "title_domain_match": title_domain_match(page.get("title") or "", p.domain_label),
        "has_favicon": int(bool(page.get("has_favicon", False))),
        "has_description": int(bool(page.get("has_description", False))),
        "has_copyright": int(bool(page.get("has_copyright", False))),
        "has_social_net": int(bool(page.get("has_social_net", False))),
        "has_bank_kw": int(bool(page.get("has_bank_kw", False))),
        "has_pay_kw": int(bool(page.get("has_pay_kw", False))),
        "has_crypto_kw": int(bool(page.get("has_crypto_kw", False))),
    }
    return {k: float(f[k]) for k in PAGE_MODEL_FEATURES}


def page_context(url: str | ParsedURL, page: Mapping[str, Any]) -> Dict[str, Any]:
    """Kural motoru için sayfa bağlamı (modele girmeyen sinyaller)."""
    p = url if isinstance(url, ParsedURL) else parse_url(url)
    reg = p.registered_domain
    res_same, res_ext = _host_counts(page.get("resource_hosts"), reg)
    res_same += int(page.get("relative_resource_count", 0))
    res_total = res_same + res_ext
    form_hosts = [h for h in (page.get("form_action_hosts") or []) if h]
    external_form_domains = sorted({registered_domain_of_host(h) for h in form_hosts}
                                   - {reg})
    title_norm = normalize_title(page.get("title") or "")
    title_tokens = title_norm.split()
    title_brands = [b for b in load_brands()
                    if _brand_present(title_tokens, title_norm.replace(" ", ""), b)
                    and not _is_official(reg, b)]
    return {
        "external_resource_ratio": round(res_ext / res_total, 4) if res_total else 0.0,
        "external_form_domains": external_form_domains[:5],
        "title_brands": title_brands[:3],
        "login_form_count": int(page.get("login_form_count", 0)),
        "password_field_count": int(page.get("password_field_count", 0)),
        "card_field_count": int(page.get("card_field_count", 0)),
        "identity_field_count": int(page.get("identity_field_count", 0)),
        "empty_form_action_count": int(page.get("empty_form_action_count", 0)),
        "suspicious_form_action_count": int(page.get("suspicious_form_action_count", 0)),
        "invisible_iframe_count": int(page.get("invisible_iframe_count", 0)),
        "hidden_element_count": int(page.get("hidden_element_count", 0)),
        "meta_refresh": bool(page.get("meta_refresh", False)),
        "meta_refresh_external": bool(page.get("meta_refresh_external", False)),
        "js_redirect_hint_count": int(page.get("js_redirect_hint_count", 0)),
        "popup_hint_count": int(page.get("popup_hint_count", 0)),
        "redirect_count": int(page.get("redirect_count", 0)),
    }
