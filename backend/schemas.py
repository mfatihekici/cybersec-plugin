"""
Pydantic şemaları: eklenti <-> backend arasındaki ORTAK API SÖZLEŞMESİ.
Bu dosya değiştiğinde extension/background.js ve docs/02_api_sozlesmesi.md
birlikte güncellenmelidir.
"""

from __future__ import annotations

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

RiskLevel = Literal["low", "suspicious", "high", "critical", "unknown"]
Action = Literal["allow", "warn", "block"]

_HOST_MAX = 253


def _check_http_url(v: str) -> str:
    v = v.strip()
    low = v.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        raise ValueError("Yalnızca http:// ve https:// adresleri analiz edilir")
    return v


def _clean_hosts(hosts: List[str]) -> List[str]:
    out = []
    for h in hosts:
        h = (h or "").strip().lower()[:_HOST_MAX]
        if h:
            out.append(h)
    return out


class PageFeaturesIn(BaseModel):
    """
    Content script'in gönderdiği SAYISAL/KATEGORİK sayfa özellikleri.
    Kullanıcının girdiği hiçbir değer (parola, kart, form içeriği), çerez
    veya oturum bilgisi bu şemada YOKTUR; fazladan alan gönderilirse istek
    reddedilir (extra="forbid").
    """
    model_config = ConfigDict(extra="forbid")

    title: str = Field("", max_length=200, description="E-posta/rakam maskelenmiş sayfa başlığı")
    form_count: int = Field(0, ge=0, le=10_000)
    login_form_count: int = Field(0, ge=0, le=10_000)
    password_field_count: int = Field(0, ge=0, le=10_000)
    card_field_count: int = Field(0, ge=0, le=10_000, description="Kart no/CVV/son kullanma alanı (yalnızca öznitelikten)")
    identity_field_count: int = Field(0, ge=0, le=10_000, description="TC kimlik/IBAN alanı (yalnızca öznitelikten)")
    hidden_input_count: int = Field(0, ge=0, le=100_000)
    has_submit_button: bool = False
    form_action_hosts: List[str] = Field(default_factory=list, max_length=20)
    empty_form_action_count: int = Field(0, ge=0, le=10_000)
    suspicious_form_action_count: int = Field(0, ge=0, le=10_000)
    iframe_count: int = Field(0, ge=0, le=10_000)
    invisible_iframe_count: int = Field(0, ge=0, le=10_000)
    hidden_element_count: int = Field(0, ge=0, le=1_000_000)
    link_hosts: Dict[str, int] = Field(default_factory=dict, max_length=100)
    relative_link_count: int = Field(0, ge=0, le=1_000_000)
    empty_link_count: int = Field(0, ge=0, le=1_000_000)
    resource_hosts: Dict[str, int] = Field(default_factory=dict, max_length=100)
    relative_resource_count: int = Field(0, ge=0, le=1_000_000)
    img_count: int = Field(0, ge=0, le=1_000_000)
    css_count: int = Field(0, ge=0, le=100_000)
    js_count: int = Field(0, ge=0, le=100_000)
    has_favicon: bool = False
    has_description: bool = False
    has_copyright: bool = False
    has_social_net: bool = False
    has_bank_kw: bool = False
    has_pay_kw: bool = False
    has_crypto_kw: bool = False
    meta_refresh: bool = False
    meta_refresh_external: bool = False
    js_redirect_hint_count: int = Field(0, ge=0, le=100_000)
    popup_hint_count: int = Field(0, ge=0, le=100_000)

    @field_validator("form_action_hosts")
    @classmethod
    def _v_hosts(cls, v):
        return _clean_hosts(v)

    @field_validator("link_hosts", "resource_hosts")
    @classmethod
    def _v_host_map(cls, v):
        return {k.strip().lower()[:_HOST_MAX]: max(0, min(int(c), 1_000_000))
                for k, c in v.items() if k and k.strip()}


class AnalyzeUrlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=8, max_length=2048)
    visit_id: Optional[str] = Field(None, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        return _check_http_url(v)


class AnalyzePageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=8, max_length=2048)
    visit_id: Optional[str] = Field(None, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    redirect_count: int = Field(0, ge=0, le=50)
    page: PageFeaturesIn

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        return _check_http_url(v)


class Finding(BaseModel):
    id: str
    title: str
    detail: str = ""
    severity: Literal["info", "low", "medium", "high"]
    weight: int


class MLFeatureExplanation(BaseModel):
    feature: str
    label: str
    value: float
    value_text: str
    baseline_text: str = ""
    contribution: float
    direction: Literal["risk_artirdi", "risk_azaltti"]


class MLComponent(BaseModel):
    available: bool
    model_name: Optional[str] = None
    feature_set: Optional[str] = None
    probability: Optional[float] = Field(None, description="Kalibre edilmiş model skoru (0-1)")
    score: Optional[float] = Field(None, description="Eşiklere göre ölçeklenmiş 0-100 puan")
    adjusted_score: Optional[float] = Field(None, description="İtibar (popülerlik) indirimi sonrası puan")
    explainer: Optional[str] = None
    top_features: List[MLFeatureExplanation] = Field(default_factory=list)


class RulesComponent(BaseModel):
    score: float
    findings: List[Finding] = Field(default_factory=list)


class ReputationComponent(BaseModel):
    available: bool
    rank: Optional[int] = None
    tier: Optional[str] = None
    factor: float = 1.0
    shared_hosting: bool = False
    note: str = ""


class DomainAgeComponent(BaseModel):
    checked: bool = False
    age_days: Optional[int] = None
    created: Optional[str] = None
    error: Optional[str] = None
    note: str = ""


class BlacklistComponent(BaseModel):
    matched: bool
    source: Optional[str] = None
    entry: Optional[str] = None


class AnalysisResponse(BaseModel):
    analysis_id: Optional[int] = None
    stage: Literal["url", "page"]
    host: str
    domain: str
    risk_score: float = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    action: Action
    score_kind: str = "risk_skoru"
    score_note: str = ""
    allowlisted: bool = False
    ml: MLComponent
    rules: RulesComponent
    blacklist: BlacklistComponent
    reputation: ReputationComponent
    domain_age: DomainAgeComponent = DomainAgeComponent()
    sensitive_inputs: Optional[bool] = Field(None, description="Sayfada parola/kart/kimlik alanı var mı (yalnız sayfa aşaması)")
    strong_evidence: bool = False
    decision_note: str = ""
    duration_ms: float
    cached: bool = False


class SettingsModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    protection_enabled: bool = True
    auto_block: bool = True
    block_level: Literal["high", "critical"] = "high"
    warn_on_suspicious: bool = True
    analyze_pages: bool = True
    history_enabled: bool = True
    warn_only_on_sensitive_pages: bool = True
    domain_age_lookup: bool = False
    allowlist: List[str] = Field(default_factory=list, max_length=500)

    @field_validator("allowlist")
    @classmethod
    def _v_allow(cls, v):
        cleaned = []
        for d in v:
            d = (d or "").strip().lower()
            for prefix in ("https://", "http://"):
                if d.startswith(prefix):
                    d = d[len(prefix):]
            d = d.split("/")[0].strip(".")
            if d and len(d) <= _HOST_MAX and d not in cleaned:
                cleaned.append(d)
        return cleaned


class FeedbackIn(BaseModel):
    """
    Kullanıcı geri bildirimi. Yalnızca adres ve tür alınır; serbest metin yoktur
    (kişisel veri girilmesin diye). Geçmişte yalnızca host/alan adı saklanır.
    """
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=8, max_length=2048)
    kind: Literal["phishing", "false_positive"]
    add_to_allowlist: bool = False
    risk_score: Optional[float] = Field(None, ge=0, le=100)

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        return _check_http_url(v)
