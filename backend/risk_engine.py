"""
Hibrit risk motoru: kara liste + makine öğrenmesi + kural tabanlı tespit.

Birleştirme mantığı (açıklanabilir olsun diye bilinçli olarak basit):
  1. Kullanıcının güvenilir listesindeyse          -> puan 0, izin ver.
  2. Kara listede eşleşme varsa                     -> puan 100, kritik.
  3. Aksi halde ML puanı (m) ve kural puanı (r) "olasılıksal VEYA" ile
     birleştirilir:  final = 100 * (1 - (1 - m/100) * (1 - 0.9 * r/100))
     Böylece bağımsız kanıtlar birbirini güçlendirir; tek bir zayıf kural
     yüksek bir ML puanını düşüremez.
  4. Model yoksa yalnızca kural puanı kullanılır (üst sınır 90) ve yanıtta
     "ML kullanılamadı" diye belirtilir.

Kural ağırlıkları BAŞLANGIÇ değerleridir; Deney 3'te doğrulama verisiyle
değerlendirilir. HTTPS kullanımı hiçbir zaman "güvenli" puanı kazandırmaz;
marka adının geçmesi tek başına "zararlı" kararı doğurmaz.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from backend.config import LEVEL_BANDS, RULES_ONLY_MAX_SCORE
from backend.schemas import SettingsModel

SEVERITY_BY_WEIGHT = ((30, "high"), (15, "medium"), (6, "low"), (0, "info"))


def _sev(weight: int) -> str:
    for limit, name in SEVERITY_BY_WEIGHT:
        if weight >= limit:
            return name
    return "info"


@dataclass
class RuleResult:
    score: float
    findings: List[Dict] = field(default_factory=list)


def _add(findings: List[Dict], rid: str, title: str, detail: str, weight: int) -> None:
    findings.append({"id": rid, "title": title, "detail": detail, "weight": weight,
                     "severity": _sev(weight)})


# ---------------------------------------------------------------------------
# Kurallar
# ---------------------------------------------------------------------------

def url_rules(f: Dict[str, float], ctx: Dict) -> List[Dict]:
    """URL özellikleri ve bağlamından kural bulguları."""
    out: List[Dict] = []
    reg = ctx.get("registered_domain", "")
    if f["has_ip"]:
        _add(out, "url_ip_host", "Alan adı yerine IP adresi",
             "Meşru kurumlar giriş sayfalarında nadiren çıplak IP adresi kullanır.", 25)
    if f["brand_lookalike_score"] >= 0.85 and ctx.get("lookalike_brand"):
        _add(out, "url_brand_lookalike", "Markaya benzeyen alan adı",
             f"'{reg}' alan adı '{ctx['lookalike_brand']}' markasına çok benziyor ancak markanın resmi alan adı değil.",
             35)
    elif f["brand_lookalike_score"] >= 0.75 and ctx.get("lookalike_brand"):
        _add(out, "url_brand_lookalike_weak", "Markaya kısmen benzeyen alan adı",
             f"'{reg}' ile '{ctx['lookalike_brand']}' arasında yazım benzerliği var.", 12)
    if f["is_punycode"] and (f["mixed_script"] or f["brand_lookalike_score"] >= 0.75):
        _add(out, "url_homograph", "Homograf (benzer karakter) saldırısı belirtisi",
             f"Alan adı uluslararası karakterler içeriyor: {ctx.get('host_unicode', '')}", 30)
    elif f["is_punycode"]:
        _add(out, "url_punycode", "Uluslararası (punycode) alan adı",
             "Tek başına zararlı değildir; diğer bulgularla birlikte değerlendirilir.", 6)
    mentions = ctx.get("brand_mentions", {})
    if mentions.get("subdomain"):
        _add(out, "url_brand_subdomain", "Alt alan adında marka adı",
             f"'{mentions['subdomain'][0]}' alt alan adında geçiyor fakat asıl alan adı '{reg}'.", 30)
    if mentions.get("domain"):
        _add(out, "url_brand_mismatch", "Marka adı ile alan adı uyumsuzluğu",
             f"Alan adında '{mentions['domain'][0]}' geçiyor ama bu markanın resmi alan adı değil.", 20)
    if mentions.get("path"):
        _add(out, "url_brand_path", "URL yolunda marka adı",
             f"Yolda '{mentions['path'][0]}' geçiyor; marka sayfası taklidi olabilir.", 8)
    if f["has_at_symbol"]:
        _add(out, "url_at_symbol", "URL'de '@' karakteri",
             "Tarayıcı '@' işaretinden önceki kısmı yok sayar; adres gizleme tekniğidir.", 20)
    if f["subdomain_count"] >= 3:
        _add(out, "url_many_subdomains", "Çok sayıda alt alan adı",
             f"{int(f['subdomain_count'])} seviye alt alan adı var.", 10)
    if f["suspicious_tld"]:
        _add(out, "url_suspicious_tld", "Kötüye kullanımı yüksek uzantı",
             "Bu uzantı phishing kampanyalarında sık görülür (tek başına kanıt değildir).", 8)
    if f["keyword_count_host"] >= 2:
        _add(out, "url_keywords_host", "Alan adında şüpheli kelimeler",
             "Alan adında 'login, verify, secure, giris, dogrula' gibi birden fazla kelime var.", 12)
    if f["url_length"] > 120:
        _add(out, "url_long", "Olağan dışı URL uzunluğu", f"URL {int(f['url_length'])} karakter.", 5)
    if f["has_embedded_url"] or f["has_double_slash_path"]:
        _add(out, "url_embedded", "URL içinde gömülü adres / yönlendirme kalıbı",
             "Yol veya sorgu içinde başka bir adres bulunuyor.", 8)
    if f["percent_encoded_count"] >= 10:
        _add(out, "url_encoded", "Yoğun URL kodlama",
             f"{int(f['percent_encoded_count'])} adet %xx kodlaması var.", 5)
    if f["has_port"]:
        _add(out, "url_port", "Standart dışı port kullanımı", "", 5)
    if not f["is_https"]:
        _add(out, "url_no_https", "Şifresiz bağlantı (HTTP)",
             "Bağlantı şifrelenmiyor. Not: HTTPS olması da sitenin güvenli olduğunu göstermez.", 5)
    return out


def page_rules(f: Dict[str, float], ctx: Dict, url_f: Dict[str, float], reg: str) -> List[Dict]:
    """Sayfa (DOM) özelliklerinden kural bulguları."""
    out: List[Dict] = []
    has_pw = f["has_password_field"] > 0
    has_other_sensitive = (ctx.get("card_field_count", 0) + ctx.get("identity_field_count", 0)) > 0
    ext_forms = ctx.get("external_form_domains", [])
    if has_pw and ext_forms:
        _add(out, "page_external_login_form", "Farklı alan adına gönderilen giriş formu",
             f"Parola içeren form verileri '{ext_forms[0]}' adresine gönderiliyor (sayfa: {reg}).", 35)
    elif has_other_sensitive and ext_forms:
        _add(out, "page_external_payment_form", "Kart/kimlik bilgisi farklı alan adına gönderiliyor",
             f"Kart veya kimlik alanı içeren form '{ext_forms[0]}' adresine gönderiliyor (sayfa: {reg}).", 35)
    elif ext_forms:
        _add(out, "page_external_form", "Form farklı bir alan adına gönderiyor",
             f"Hedef: {ext_forms[0]}", 10)
    if has_pw and not url_f.get("is_https", 1):
        _add(out, "page_password_http", "Şifresiz bağlantıda parola alanı",
             "Parola alanı HTTP üzerinden sunuluyor.", 25)
    if has_pw and ctx.get("suspicious_form_action_count", 0) > 0:
        _add(out, "page_suspicious_action", "Şüpheli form hedefi",
             "Parola formu javascript:/data:/mailto: gibi olağan dışı bir hedefe gönderiyor.", 20)
    elif has_pw and ctx.get("empty_form_action_count", 0) > 0:
        _add(out, "page_empty_action", "Boş form hedefi",
             "Parola formunun action değeri boş (modern sitelerde de görülebilir).", 5)
    if ctx.get("title_brands"):
        w = 30 if (has_pw or has_other_sensitive) else 15
        _add(out, "page_title_brand", "Marka taklidi belirtisi (sayfa başlığı)",
             f"Başlık '{ctx['title_brands'][0]}' markasını anıyor ancak alan adı ({reg}) markaya ait değil.", w)
    if ctx.get("invisible_iframe_count", 0) > 0:
        _add(out, "page_invisible_iframe", "Görünmez iframe",
             f"{ctx['invisible_iframe_count']} adet görünmez iframe var.", 10)
    if ctx.get("meta_refresh_external"):
        _add(out, "page_meta_refresh_external", "Başka siteye otomatik yönlendirme",
             "Sayfa meta refresh ile farklı bir alan adına yönlendiriyor.", 15)
    if ctx.get("redirect_count", 0) >= 3:
        _add(out, "page_redirect_chain", "Uzun yönlendirme zinciri",
             f"Sayfaya {ctx['redirect_count']} yönlendirme ile ulaşıldı.", 10)
    if has_pw and ctx.get("external_resource_ratio", 0) > 0.8:
        _add(out, "page_external_resources", "Kaynakların çoğu başka sitelerden",
             f"Görsel/script/stil kaynaklarının %{ctx['external_resource_ratio']*100:.0f}'i harici.", 10)
    total_ref = f["self_ref_count"] + f["empty_ref_count"] + f["external_ref_count"]
    if total_ref >= 10 and f["external_ref_ratio"] > 0.8:
        _add(out, "page_external_links", "Bağlantıların çoğu harici",
             f"Bağlantıların %{f['external_ref_ratio']*100:.0f}'i başka alan adlarına gidiyor.", 5)
    if has_pw and not f["has_title"]:
        _add(out, "page_login_no_title", "Başlıksız giriş sayfası", "", 5)
    if has_pw and total_ref >= 5 and f["empty_ref_count"] / max(total_ref, 1) > 0.5:
        _add(out, "page_empty_links", "Bağlantıların çoğu boş",
             "Taklit sayfalarda bağlantılar çoğunlukla '#' veya boştur.", 8)
    if ctx.get("hidden_element_count", 0) > 50:
        _add(out, "page_hidden_elements", "Çok sayıda gizli öğe",
             f"{ctx['hidden_element_count']} gizli HTML öğesi var.", 5)
    return out


def domain_age_rules(age: Dict) -> List[Dict]:
    """RDAP sonucu: çok yeni alan adları güçlü bir phishing sinyalidir."""
    out: List[Dict] = []
    days = age.get("age_days") if age else None
    if days is None:
        return out
    if days < 7:
        _add(out, "domain_very_new", "Çok yeni alan adı", f"Alan adı {days} gün önce kaydedilmiş.", 35)
    elif days < 30:
        _add(out, "domain_new", "Yeni alan adı", f"Alan adı {days} gün önce kaydedilmiş.", 20)
    return out


# Tek başına "kesin" sayılan bulgular: bunlar varsa sayfa içeriği beklenmeden
# engelleme yapılabilir ve hassas alan olmasa da uyarı gösterilir.
STRONG_FINDINGS = {
    "url_brand_lookalike", "url_homograph", "url_brand_subdomain",
    "page_external_login_form", "page_external_payment_form", "page_suspicious_action",
    "domain_very_new",
}
_BRAND_FINDINGS = {"url_brand_mismatch", "url_brand_path", "url_brand_subdomain", "url_brand_lookalike"}


def has_strong_evidence(findings: List[Dict], blacklisted: bool) -> bool:
    ids = {f["id"] for f in findings}
    if blacklisted or ids & STRONG_FINDINGS:
        return True
    if "url_ip_host" in ids and ids & _BRAND_FINDINGS:            # IP + marka adı
        return True
    return any(f["id"] == "page_title_brand" and f["weight"] >= 30 for f in findings)  # başlıkta marka + parola


def decide_action(level: str, s: SettingsModel, *, stage: str, strong: bool,
                  sensitive: Optional[bool]) -> tuple:
    """
    Eylem kararı (görüntülenen puan/seviye DEĞİŞMEZ; yalnızca ne yapılacağı):
      * Kesin kanıt varsa -> ayarlara göre normal eylem (engelle/uyar).
      * URL aşamasında kesin kanıt yoksa -> sayfayı bekle (izin ver).
      * Sayfa aşamasında parola/kart/kimlik alanı yoksa -> uyarı gösterme.
    Gerekçe: phishing'in zarar verdiği an, kullanıcının bu alanlara bilgi
    girdiği andır. Haber, video, maç sitelerinde gereksiz uyarı yanlış alarm
    yorgunluğu yaratır ve kullanıcı gerçek uyarıları da görmezden gelir.
    """
    base = action_for(level, s)
    if not s.protection_enabled or base == "allow" or strong or not s.warn_only_on_sensitive_pages:
        return base, ""
    if stage == "url":
        return "allow", "Kesin kanıt yok; karar sayfa içeriği analizine bırakıldı."
    if sensitive:
        return base, ""
    return "allow", "Sayfada parola, kart veya kimlik alanı yok; uyarı gösterilmedi."


def rule_score(findings: List[Dict]) -> float:
    return float(min(100, sum(x["weight"] for x in findings)))


# ---------------------------------------------------------------------------
# Puanlama ve karar
# ---------------------------------------------------------------------------

def scale_probability(p: float, thresholds: Dict) -> float:
    """
    Kalibre model skorunu 0-100 puana parçalı doğrusal olarak ölçekler:
    p = eşik_şüpheli -> 30, p = eşik_yüksek -> 60, p = eşik_kritik -> 80.
    Eşikler doğrulama verisinden seçildiği için bant sınırları veriyle belirlenir.
    """
    pts = [(0.0, 0.0),
           (float(thresholds.get("suspicious", 0.30)), float(LEVEL_BANDS["suspicious"])),
           (float(thresholds.get("high", 0.60)), float(LEVEL_BANDS["high"])),
           (float(thresholds.get("critical", 0.80)), float(LEVEL_BANDS["critical"])),
           (1.0, 100.0)]
    p = min(max(p, 0.0), 1.0)
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        if p <= x1:
            if x1 <= x0:
                return y1
            return round(y0 + (p - x0) * (y1 - y0) / (x1 - x0), 2)
    return 100.0


def level_for(score: float) -> str:
    if score >= LEVEL_BANDS["critical"]:
        return "critical"
    if score >= LEVEL_BANDS["high"]:
        return "high"
    if score >= LEVEL_BANDS["suspicious"]:
        return "suspicious"
    return "low"


def action_for(level: str, s: SettingsModel) -> str:
    if not s.protection_enabled:
        return "allow"
    if level == "critical":
        return "block" if s.auto_block else "warn"
    if level == "high":
        return "block" if (s.auto_block and s.block_level == "high") else "warn"
    if level == "suspicious":
        return "warn" if s.warn_on_suspicious else "allow"
    return "allow"


def combine(ml_score: Optional[float], rules_score: float, blacklisted: bool,
            allowlisted: bool) -> tuple:
    """(final_puan, açıklama_notu) döndürür."""
    if allowlisted:
        return 0.0, "Alan adı kullanıcının güvenilir listesinde."
    if blacklisted:
        return 100.0, "Kara liste eşleşmesi."
    if ml_score is None:
        return (round(min(RULES_ONLY_MAX_SCORE, rules_score * 0.9), 2),
                "ML modeli kullanılamadı; puan yalnızca kural tabanlı bulgulardan hesaplandı.")
    m = ml_score / 100.0
    r = 0.9 * rules_score / 100.0
    return round(100.0 * (1 - (1 - m) * (1 - r)), 2), ""


def is_allowlisted(host: str, registered: str, s: SettingsModel) -> bool:
    for d in s.allowlist:
        if host == d or registered == d or host.endswith("." + d):
            return True
    return False
