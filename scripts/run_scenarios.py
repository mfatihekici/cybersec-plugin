"""
Güvenlik senaryo testleri (Bölüm 12) - beklenen / gerçekleşen / başarılı-başarısız tablosu.

Kullanım (proje kökünden, backend ÇALIŞIRKEN):
    python -m scripts.run_scenarios                       # http://127.0.0.1:8000
    python -m scripts.run_scenarios --inprocess           # backend'i süreç içinde başlatır
    python -m scripts.run_scenarios --out docs/senaryo_sonuclari.md

Sayfa özellikleri tests/fixtures/demo_page_features.json dosyasından gelir
(extension/content.js'in demo sayfalarındaki GERÇEK çıktısı).
Gerçek zararlı sitelere hiçbir istek yapılmaz.

NOT: Sonuçlar yüklü modele bağlıdır. Rapora yazmadan önce gerçek veriyle
eğitilmiş modellerin yüklü olduğundan emin olun (GET /health -> models).
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = json.loads((ROOT / "tests" / "fixtures" / "demo_page_features.json")
                      .read_text(encoding="utf-8"))["pages"]
RISKY = {"suspicious", "high", "critical"}
BLOCKING = {"high", "critical"}

# (ad, açıklama, istek türü, yük, beklenen seviye kümesi)
SCENARIOS = [
    ("normal", "Normal internet sitesi", "page", FIXTURES["normal"], {"low"}),
    ("long_url", "Uzun ve karmaşık URL (meşru sitede)", "url",
     {"url": "http://kutuphane.localhost:8080/normal.html?kampanya=2026&ref=aHR0cHM6Ly9vcm5law"
             "&utm_source=bulten&utm_medium=eposta&utm_campaign=kis&session=a8f3c9e1b2d4f6a7c8e9d0b1"
             "&redir=%2F%2Fbaska%2Fsayfa%3Fx%3D1%26y%3D2"}, {"low", "suspicious"}),
    ("brand_subdomain", "Şüpheli alt alan adı (marka alt alan adında)", "page",
     FIXTURES["brand_subdomain"], BLOCKING),
    ("ip_host", "IP adresi içeren URL + giriş formu", "page", FIXTURES["ip_host"], RISKY),
    ("lookalike", "Markaya benzeyen alan adı (n0vabank)", "page", FIXTURES["lookalike"], BLOCKING),
    ("suspicious_login", "Şüpheli giriş formu + marka taklidi", "page",
     FIXTURES["suspicious_login"], BLOCKING),
    ("external_form", "Farklı alan adına gönderen parola formu", "page",
     FIXTURES["external_form"], RISKY),
    ("https_risky", "HTTPS kullanan fakat riskli site", "url",
     {"url": "https://novabank.giris-dogrulama-merkezi.xyz/hesap/dogrula"}, RISKY),
    ("blacklisted", "Kara listedeki test adresi", "url",
     {"url": "http://kara-liste-demo.localhost:8080/normal.html"}, {"critical"}),
    ("not_blacklisted", "Kara listede olmayan riskli adres", "page",
     FIXTURES["not_blacklisted_risky"], RISKY),
    ("false_positive_check", "Resmi demo adresinde giriş formu (yanlış pozitif kontrolü)", "page",
     FIXTURES["legit_login"], {"low", "suspicious"}),
    ("hidden_iframe", "Görünmez iframe içeren sayfa", "page", FIXTURES["hidden_iframe"], RISKY),
    ("card_payment", "Parola yok, kart bilgisi isteyen sahte ödeme sayfası", "page",
     FIXTURES["card_payment"], RISKY),
]


def make_client(args):
    if args.inprocess:
        from fastapi.testclient import TestClient

        from backend.main import app
        tc = TestClient(app, base_url="http://127.0.0.1")
        tc.__enter__()
        return tc
    import httpx
    return httpx.Client(base_url=args.server, timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    ap.add_argument("--inprocess", action="store_true")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    c = make_client(args)

    health = c.get("/health").json()
    rows = []
    for sid, desc, kind, payload, expected in SCENARIOS:
        t0 = time.perf_counter()
        r = c.post(f"/analyze/{kind}", json=payload)
        ms = (time.perf_counter() - t0) * 1000
        if r.status_code != 200:
            rows.append((desc, "/".join(sorted(expected)), f"HTTP {r.status_code}", "BAŞARISIZ", ms))
            continue
        b = r.json()
        ok = b["risk_level"] in expected
        top = ", ".join(f["title"] for f in b["rules"]["findings"][:2]) or "-"
        if b.get("decision_note"):
            top += f" [{b['decision_note']}]"
        rows.append((desc, "/".join(sorted(expected)),
                     f"{b['risk_level']} ({b['risk_score']:.0f}) · {b['action']} · {top}",
                     "BAŞARILI" if ok else "BAŞARISIZ", ms))

    # API düzeyinde dayanıklılık senaryoları
    r = c.post("/analyze/url", json={"url": "ftp://gecersiz"})
    rows.append(("Geçersiz API isteği", "HTTP 422", f"HTTP {r.status_code}",
                 "BAŞARILI" if r.status_code == 422 else "BAŞARISIZ", 0.0))
    t0 = time.perf_counter()
    codes = [c.post("/analyze/url", json={"url": f"http://yuk-testi-{i}.example.org/"}).status_code
             for i in range(100)]
    ms = (time.perf_counter() - t0) * 1000 / 100
    rows.append(("Çok sayıda analiz isteği (100 ardışık)", "hepsi 200 veya kontrollü 429",
                 f"200: {codes.count(200)}, 429: {codes.count(429)}, ort {ms:.1f} ms",
                 "BAŞARILI" if set(codes) <= {200, 429} else "BAŞARISIZ", ms))

    lines = [f"# Senaryo test sonuçları ({datetime.now():%Y-%m-%d %H:%M})", "",
             f"Backend: modeller {health['models']}, kara liste {health['blacklist_entries']} kayıt.",
             "Uyarı: modeller yüklü değilse sonuçlar yalnızca kural + kara listeyi yansıtır.", "",
             "| Senaryo | Beklenen | Gerçekleşen | Durum | Süre (ms) |", "|---|---|---|---|---|"]
    lines += [f"| {d} | {e} | {g} | {s} | {m:.1f} |" for d, e, g, s, m in rows]
    passed = sum(1 for r in rows if r[3] == "BAŞARILI")
    lines += ["", f"**Toplam: {passed}/{len(rows)} başarılı.**", "",
              "Manuel senaryolar (tarayıcıda): backend bağlantısının kesilmesi, sayfalar arasında hızlı geçiş "
              "- bkz. docs/03_test_plani.md"]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"[kaydedildi] {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
