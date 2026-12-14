"""
Bir URL listesini tarayıcıda AÇMADAN backend'e analiz ettirir.

Gerçek phishing adreslerini test etmenin güvenli yolu budur: backend URL'yi
ziyaret etmez, yalnızca metninden özellik çıkarır. (Sayfa/HTML analizi
yapılmaz; sonuçlar "yalnızca URL aşaması" içindir.)

Kullanım (backend çalışırken, proje kökünden):
    python -m scripts.check_urls feed.txt
    python -m scripts.check_urls feed.txt --limit 300 --out machine_learning\\reports\\feed_sonuc.csv
    python -m scripts.check_urls --url "http://paypa1-giris.xyz/login"

Liste biçimi: her satırda bir URL (ör. OpenPhish topluluk feed'i: feed.txt).
Not: Feed'deki adresler kara listeye ALINMAMIŞ olmalı; aksi halde sonuç
"kara liste" olur ve modelin başarısını ölçmez.
"""

from __future__ import annotations

import argparse
import csv
import sys
import time
from collections import Counter
from pathlib import Path

import httpx

LEVELS = ["low", "suspicious", "high", "critical"]
TR = {"low": "Düşük", "suspicious": "Şüpheli", "high": "Yüksek", "critical": "Kritik"}


def read_urls(path: Path, limit: int):
    out = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        u = line.strip()
        if u.lower().startswith(("http://", "https://")) and len(u) <= 2048:
            out.append(u)
        if len(out) >= limit:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?", help="URL listesi (her satırda bir URL)")
    ap.add_argument("--url", action="append", default=[], help="Tek URL (birden çok kez verilebilir)")
    ap.add_argument("--limit", type=int, default=500)
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    ap.add_argument("--out", default="", help="Sonuçları CSV olarak kaydet")
    args = ap.parse_args()

    urls = list(args.url)
    if args.file:
        urls += read_urls(Path(args.file), args.limit)
    if not urls:
        print("URL verilmedi. Örnek: python -m scripts.check_urls feed.txt", file=sys.stderr)
        return 1

    c = httpx.Client(base_url=args.server, timeout=10)
    try:
        health = c.get("/health").json()
    except httpx.HTTPError:
        print("Backend'e ulaşılamadı. Önce start.bat'ı çalıştırın.", file=sys.stderr)
        return 1
    print(f"Modeller: {health['models']} | {len(urls)} URL analiz ediliyor (ziyaret EDİLMEDEN)...\n")

    rows, levels, sources = [], Counter(), Counter()
    for i, u in enumerate(urls, 1):
        r = c.post("/analyze/url", json={"url": u})
        if r.status_code == 429:          # hız sınırı: biraz bekle, tekrar dene
            time.sleep(2)
            r = c.post("/analyze/url", json={"url": u})
        if r.status_code != 200:
            rows.append({"url": u, "level": f"HATA {r.status_code}", "score": "", "ml": "", "rules": "", "top": ""})
            continue
        b = r.json()
        levels[b["risk_level"]] += 1
        if b["blacklist"]["matched"]:
            sources["kara liste"] += 1
        top = "; ".join(f["title"] for f in b["rules"]["findings"][:2])
        rows.append({"url": u, "level": b["risk_level"], "score": round(b["risk_score"]),
                     "ml": round(b["ml"]["score"]) if b["ml"].get("available") else "-",
                     "rules": round(b["rules"]["score"]), "top": top})
        if len(urls) <= 30:
            print(f"{TR.get(b['risk_level'], '?'):8} {b['risk_score']:5.0f}  ML={rows[-1]['ml']:>3}  "
                  f"Kural={rows[-1]['rules']:>3}  {u[:90]}")
        time.sleep(0.02)

    n = sum(levels.values())
    print("\n=== Özet ===")
    for lv in LEVELS:
        print(f"{TR[lv]:8}: {levels[lv]:5}  (%{100 * levels[lv] / max(n, 1):.1f})")
    risky = levels["suspicious"] + levels["high"] + levels["critical"]
    blocked = levels["high"] + levels["critical"]
    print(f"\nEn az şüpheli: %{100 * risky / max(n, 1):.1f} | Engellenecek (yüksek+kritik): %{100 * blocked / max(n, 1):.1f}")
    if sources["kara liste"]:
        print(f"Uyarı: {sources['kara liste']} adres kara listeden yakalandı (model başarısı sayılmaz).")
    print("Not: Bu yalnızca URL aşamasıdır; tarayıcıda sayfa içeriği analizi ek kanıt sağlar.")

    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=["url", "level", "score", "ml", "rules", "top"])
            w.writeheader()
            w.writerows(rows)
        print(f"[kaydedildi] {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
