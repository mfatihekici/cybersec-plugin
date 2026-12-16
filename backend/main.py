"""
PhishGuard AI - FastAPI backend

Çalıştırma (proje kök klasöründen):
    uvicorn backend.main:app --host 127.0.0.1 --port 8000

Güvenlik önlemleri:
  * Yalnızca 127.0.0.1'e bağlanır (start.bat / __main__).
  * Host başlığı denetimi (DNS rebinding'e karşı).
  * Origin denetimi: web sitelerinden gelen istekler reddedilir; yalnızca
    moz-extension:// kökenine CORS izni verilir.
  * İstek gövdesi boyut sınırı, hız sınırı, tahmin zaman aşımı.
  * Backend hiçbir URL'yi ziyaret etmez (SSRF yok).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from backend import config
from backend.blacklist import Blacklist
from backend.database import Database
from backend.feature_extractor import (
    TEXT_FEATURE,
    URLParseError,
    extract_page_features,
    extract_url_features,
    page_context,
    parse_url,
    url_context,
)
from backend.domain_age import DomainAge
from backend.prediction import ModelManager
from backend.reputation import Reputation
from backend.risk_engine import (
    combine,
    decide_action,
    domain_age_rules,
    has_strong_evidence,
    is_allowlisted,
    level_for,
    page_rules,
    rule_score,
    scale_probability,
    url_rules,
)
from backend.schemas import (
    AnalysisResponse,
    AnalyzePageRequest,
    AnalyzeUrlRequest,
    FeedbackIn,
    SettingsModel,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("phishguard")

SCORE_NOTE = ("Bu değer doğrulama verisiyle ayarlanmış bir RİSK SKORUDUR; gerçek dünyada "
              "sitenin phishing olma olasılığı olarak yorumlanmamalıdır.")


# ---------------------------------------------------------------------------
# Basit TTL önbellek (yalnızca URL aşaması için)
# ---------------------------------------------------------------------------

class TTLCache:
    def __init__(self, max_items: int, ttl_s: int):
        self.max_items, self.ttl_s = max_items, ttl_s
        self._data: "OrderedDict[str, tuple]" = OrderedDict()

    def get(self, key: str):
        item = self._data.get(key)
        if not item:
            return None
        ts, value = item
        if time.monotonic() - ts > self.ttl_s:
            self._data.pop(key, None)
            return None
        self._data.move_to_end(key)
        return value

    def set(self, key: str, value) -> None:
        self._data[key] = (time.monotonic(), value)
        self._data.move_to_end(key)
        while len(self._data) > self.max_items:
            self._data.popitem(last=False)

    def clear(self) -> None:
        self._data.clear()


class AppState:
    def __init__(self):
        self.started = time.time()
        self.db = Database(config.DB_PATH)
        self.models = ModelManager(config.MODELS_DIR)
        self.blacklist = Blacklist(config.BLACKLIST_FILES, user_file=config.BLACKLIST_USER_FILE)
        self.reputation = Reputation(config.TRANCO_PATH, config.SHARED_HOSTING_PATH,
                                     config.TRANCO_MAX_RANK)
        self.domain_age = DomainAge(config.DB_PATH)
        self.settings: SettingsModel = self.db.get_settings()
        self.cache = TTLCache(config.CACHE_MAX_ITEMS, config.CACHE_TTL_S)
        self.requests: deque = deque()


state: Optional[AppState] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global state
    state = AppState()
    log.info("PhishGuard AI hazır | modeller: %s | kara liste kaydı: %d",
             list(state.models.models), state.blacklist.size)
    yield


app = FastAPI(title=config.APP_NAME, version=config.APP_VERSION, lifespan=lifespan,
              docs_url="/docs", redoc_url=None)

# --- Ara katmanlar (son eklenen ilk çalışır) ---------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=config.ALLOWED_ORIGIN_REGEX,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type"],
    allow_credentials=False,
    max_age=600,
)

_ORIGIN_RE = re.compile(config.ALLOWED_ORIGIN_REGEX)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # 1) Origin denetimi: tarayıcıdaki bir web sayfası API'ye erişemez
    origin = request.headers.get("origin")
    # İzin verilenler: eklenti sayfaları ve backend'in kendi kökeni (/docs "Try it out")
    own_origins = {f"http://{h}:{config.PORT}" for h in config.ALLOWED_HOSTS}
    if origin and not _ORIGIN_RE.match(origin) and origin not in own_origins:
        return JSONResponse({"detail": "Bu kökenden erişime izin verilmiyor"}, status_code=403)
    # 2) Gövde boyutu
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > config.MAX_BODY_BYTES:
        return JSONResponse({"detail": "İstek gövdesi çok büyük"}, status_code=413)
    # 3) Hız sınırı (kayan pencere; tüm istemciler yerel olduğu için genel sayaç)
    if state is not None and request.method != "OPTIONS":
        now = time.monotonic()
        q = state.requests
        while q and now - q[0] > config.RATE_LIMIT_WINDOW_S:
            q.popleft()
        if len(q) >= config.RATE_LIMIT_REQUESTS:
            return JSONResponse({"detail": "Çok fazla istek, lütfen bekleyin"}, status_code=429,
                                headers={"Retry-After": str(int(config.RATE_LIMIT_WINDOW_S))})
        q.append(now)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.ALLOWED_HOSTS)


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    errors = [{"alan": ".".join(str(x) for x in e.get("loc", [])[1:]), "mesaj": e.get("msg")}
              for e in exc.errors()][:10]
    return JSONResponse({"detail": "Geçersiz istek", "errors": errors}, status_code=422)


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    log.exception("Beklenmeyen hata: %s", exc)
    return JSONResponse({"detail": "Sunucu hatası"}, status_code=500)


# ---------------------------------------------------------------------------
# Analiz servisleri
# ---------------------------------------------------------------------------

def _ml_component(stage: str, features: Dict[str, float]) -> Dict:
    model = state.models.get(stage)
    if model is None:
        return {"available": False}
    pred = model.predict(features)
    score = scale_probability(pred["probability"], model.thresholds)
    top = pred["top_features"]
    if score < config.LEVEL_BANDS["suspicious"]:
        # Model riski düşük bulduysa "riski artıran" satırlar yanıltıcıdır; yalnızca güven verenler
        top = [t for t in top if t["contribution"] < 0]
    return {"available": True, "model_name": model.model_name, "feature_set": stage,
            "probability": round(pred["probability"], 4), "score": score,
            "explainer": pred["explainer"], "top_features": top}


def _finalize(stage: str, p, findings: List[Dict], ml: Dict, bl, t0: float,
              visit_id: Optional[str], sensitive: Optional[bool] = None,
              age: Optional[Dict] = None) -> Dict:
    s = state.settings
    allow = is_allowlisted(p.host_no_www, p.registered_domain, s)
    rep = state.reputation.lookup(p.host_no_www, p.registered_domain)
    if ml.get("available"):
        # Popüler alan adlarında yalnızca ML puanı indirilir (kurallar/kara liste aynen geçerli)
        ml["adjusted_score"] = round(ml["score"] * rep["factor"], 2)
    r_score = rule_score(findings)
    final, note = combine(ml.get("adjusted_score") if ml.get("available") else None, r_score,
                          bl.matched, allow)
    level = level_for(final)
    strong = has_strong_evidence(findings, bl.matched) and not allow
    action, decision_note = decide_action(level, s, stage=stage, strong=strong, sensitive=sensitive)
    duration = (time.perf_counter() - t0) * 1000
    result = {
        "stage": stage, "host": p.host, "domain": p.registered_domain,
        "risk_score": final, "risk_level": level, "action": action,
        "score_note": (note + " " + SCORE_NOTE).strip(), "allowlisted": allow,
        "ml": ml, "rules": {"score": r_score, "findings": findings},
        "blacklist": {"matched": bl.matched, "source": bl.source, "entry": bl.entry},
        "reputation": rep, "domain_age": age or {}, "sensitive_inputs": sensitive,
        "strong_evidence": strong, "decision_note": decision_note,
        "duration_ms": round(duration, 2), "cached": False,
    }
    if s.history_enabled:
        factors = list(findings)
        if bl.matched:
            factors.insert(0, {"id": "blacklist", "title": "Kara liste eşleşmesi"})
        factors += [{"id": "ml:" + t["feature"], "title": t["label"]}
                    for t in ml.get("top_features", []) if t["contribution"] > 0][:3]
        result["analysis_id"] = state.db.save_analysis(
            visit_id=visit_id, stage=stage, host=p.host, domain=p.registered_domain,
            risk_score=final, risk_level=level, action=action, factors=factors,
            duration_ms=duration, model_name=ml.get("model_name"))
    return result


def _domain_age(p, rep: Dict, sensitive: bool) -> Dict:
    """RDAP yalnızca: ayar açık + hassas alan var + popüler değil + gerçek alan adı."""
    s = state.settings
    if not s.domain_age_lookup:
        return {"note": "Alan adı yaşı sorgusu ayarlardan kapalı."}
    if not sensitive:
        return {"note": "Sayfada hassas alan olmadığı için sorgulanmadı."}
    if p.is_ip or p.suffix in ("localhost", "test", "example", "invalid", "local"):
        return {"note": "IP veya yerel test adresi; sorgulanmadı."}
    if rep.get("rank") and rep["rank"] <= 100_000 and not rep.get("shared_hosting"):
        return {"note": "Popüler alan adı; sorgulanmadı."}
    return state.domain_age.lookup(p.registered_domain)


def analyze_url_sync(req: AnalyzeUrlRequest) -> Dict:
    t0 = time.perf_counter()
    p = parse_url(req.url)
    key = hashlib.sha256((p.normalized + "|" + state.settings.model_dump_json()).encode()).hexdigest()
    cached = state.cache.get(key)
    if cached is not None:
        out = dict(cached)
        out["cached"] = True
        out["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        if state.settings.history_enabled:
            out["analysis_id"] = state.db.save_analysis(
                visit_id=req.visit_id, stage="url", host=out["host"], domain=out["domain"],
                risk_score=out["risk_score"], risk_level=out["risk_level"], action=out["action"],
                factors=out["rules"]["findings"], duration_ms=out["duration_ms"],
                model_name=out["ml"].get("model_name"))
        return out
    feats = extract_url_features(p)
    ctx = url_context(p)
    findings = url_rules(feats, ctx)
    ml = _ml_component("url", {**feats, TEXT_FEATURE: p.registered_domain})
    bl = state.blacklist.check(req.url)
    result = _finalize("url", p, findings, ml, bl, t0, req.visit_id)
    state.cache.set(key, {k: v for k, v in result.items() if k != "analysis_id"})
    return result


def analyze_page_sync(req: AnalyzePageRequest) -> Dict:
    t0 = time.perf_counter()
    p = parse_url(req.url)
    url_f = extract_url_features(p)
    page = req.page.model_dump()
    page["redirect_count"] = req.redirect_count
    page_f = extract_page_features(p, page)
    uctx = url_context(p)
    pctx = page_context(p, page)
    findings = url_rules(url_f, uctx) + page_rules(page_f, pctx, url_f, p.registered_domain)
    url_in = {**url_f, TEXT_FEATURE: p.registered_domain}
    if not state.settings.analyze_pages:
        ml = _ml_component("url", url_in)
    else:
        ml = _ml_component("page", {**url_in, **page_f})
        if not ml["available"]:          # sayfa modeli yoksa URL modeline düş
            ml = _ml_component("url", url_in)
    bl = state.blacklist.check(req.url)
    sensitive = (req.page.password_field_count + req.page.card_field_count
                 + req.page.identity_field_count) > 0
    age = _domain_age(p, state.reputation.lookup(p.host_no_www, p.registered_domain), sensitive)
    findings += domain_age_rules(age)
    return _finalize("page", p, findings, ml, bl, t0, req.visit_id, sensitive=sensitive, age=age)


async def _run_with_timeout(fn, req):
    try:
        return await asyncio.wait_for(run_in_threadpool(fn, req), timeout=config.PREDICT_TIMEOUT_S)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Analiz zaman aşımına uğradı")
    except URLParseError as exc:
        raise HTTPException(status_code=400, detail=f"Geçersiz URL: {exc}")


# ---------------------------------------------------------------------------
# Endpoint'ler
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "app": config.APP_NAME, "version": config.APP_VERSION,
            "uptime_s": round(time.time() - state.started, 1),
            "models": {s: s in state.models.models for s in ("url", "page")},
            "blacklist_entries": state.blacklist.size,
            "reputation_entries": len(state.reputation.ranks)}


@app.post("/analyze/url", response_model=AnalysisResponse)
async def analyze_url(req: AnalyzeUrlRequest):
    return await _run_with_timeout(analyze_url_sync, req)


@app.post("/analyze/page", response_model=AnalysisResponse)
async def analyze_page(req: AnalyzePageRequest):
    return await _run_with_timeout(analyze_page_sync, req)


@app.get("/history")
def get_history(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
    return state.db.history(limit, offset)


@app.delete("/history")
def delete_history():
    n = state.db.clear_history()
    state.cache.clear()
    return {"deleted": n}


@app.get("/statistics")
def statistics(days: int = Query(14, ge=1, le=90)):
    return state.db.statistics(days)


@app.get("/model/info")
def model_info():
    return {"models": state.models.info(), "score_note": SCORE_NOTE,
            "level_bands": config.LEVEL_BANDS}


@app.post("/feedback")
def post_feedback(fb: FeedbackIn):
    """
    Kullanıcı geri bildirimi:
      * phishing       -> host kullanıcı kara listesine eklenir (blacklist_user.txt)
      * false_positive -> kaydedilir; add_to_allowlist=true ise alan adı güvenilir listeye eklenir
    Kayıtlar yeniden eğitim / hata analizi için /feedback ile okunabilir.
    """
    try:
        p = parse_url(fb.url)
    except URLParseError as exc:
        raise HTTPException(status_code=400, detail=f"Geçersiz URL: {exc}")
    state.db.save_feedback(p.host_no_www, p.registered_domain, fb.kind, fb.risk_score)
    out = {"ok": True, "host": p.host_no_www, "domain": p.registered_domain,
           "blacklisted": False, "allowlisted": False}
    if fb.kind == "phishing":
        state.blacklist.add_user_entry(p.host_no_www)     # zaten varsa tekrar eklenmez
        out["blacklisted"] = True
        if p.registered_domain in state.settings.allowlist:   # çelişkiyi önle
            state.settings = state.db.save_settings(state.settings.model_copy(update={
                "allowlist": [d for d in state.settings.allowlist if d != p.registered_domain]}))
    elif fb.add_to_allowlist and p.registered_domain not in state.settings.allowlist:
        new = state.settings.model_copy(update={"allowlist": state.settings.allowlist + [p.registered_domain]})
        state.settings = state.db.save_settings(SettingsModel(**new.model_dump()))
        out["allowlisted"] = True
    elif fb.add_to_allowlist:
        out["allowlisted"] = True
    state.cache.clear()
    return out


@app.get("/feedback")
def get_feedback(limit: int = Query(200, ge=1, le=1000)):
    return {"items": state.db.feedback(limit), "counts": state.db.feedback_counts()}


@app.get("/settings", response_model=SettingsModel)
def get_settings():
    return state.settings


@app.put("/settings", response_model=SettingsModel)
def put_settings(new: SettingsModel):
    state.settings = state.db.save_settings(new)
    state.cache.clear()
    return state.settings


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("backend.main:app", host=config.HOST, port=config.PORT, reload=False)
