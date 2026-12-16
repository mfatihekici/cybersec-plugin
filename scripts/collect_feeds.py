"""
Gerçek dünya PHISHING test seti için feed toplayıcı.

Ücretsiz, herkese açık feed'leri indirir ve her URL'yi İLK GÖRÜLDÜĞÜ zamanla
birlikte data/realworld/phishing_feed.csv dosyasına ekler (tekrarları atlar).
Sitelerin KENDİSİNE bağlanılmaz; yalnızca URL listesi (düz metin) indirilir.

Kaynaklar:
  * OpenPhish Community Feed  (12 saatte bir güncellenir, ticari olmayan kullanım)
  * phishunt.io feed.txt      (son 24 saat, CC0)

Kullanım (proje kökünden; 3-4 gün boyunca günde 2 kez çalıştırın):
    python -m scripts.collect_feeds
    python -m scripts.collect_feeds --stats      # yalnızca özet

Windows'ta otomatik çalıştırma (her 12 saatte bir) için README > "Feed toplama".

Ayrıca son 7 günün adresleri backend kara listesine (blacklist_feed.txt) aktarılır;
istemiyorsanız --no-blacklist. Not: scripts.check_urls bu adreslerde artık
"kara liste" sonucu verir; modelin başarısını ölçmek için evaluate_realworld
kullanın (kendi zamansal kara listesini kurar, backend listesini kullanmaz).
"""

from __future__ import annotations

import argparse
import csv
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "data" / "realworld"
OUT = OUT_DIR / "phishing_feed.csv"
FEEDS = {
    "openphish": "https://openphish.com/feed.txt",
    "phishunt": "https://phishunt.io/feed.txt",
}
FIELDS = ["url", "source", "first_seen"]


def fetch(url: str, timeout: int = 60) -> list:
    req = urllib.request.Request(url, headers={"User-Agent": "PhishGuard-AI-student-research"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec - sabit feed adresleri
        text = resp.read(20_000_000).decode("utf-8", errors="ignore")
    return [l.strip() for l in text.splitlines()
            if l.strip().lower().startswith(("http://", "https://")) and len(l.strip()) <= 2048]


def load_existing() -> dict:
    if not OUT.exists():
        return {}
    with open(OUT, newline="", encoding="utf-8") as f:
        return {r["url"]: r for r in csv.DictReader(f)}


def stats(rows: dict) -> None:
    by_src = Counter(r["source"] for r in rows.values())
    by_day = Counter(r["first_seen"][:10] for r in rows.values())
    print(f"Toplam benzersiz phishing URL: {len(rows):,}")
    for s, n in by_src.items():
        print(f"  {s:10} {n:,}")
    for d in sorted(by_day):
        print(f"  {d}: {by_day[d]:,} yeni")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--no-blacklist", action="store_true",
                    help="Toplanan adresleri backend kara listesine aktarma")
    args = ap.parse_args()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = load_existing()
    if args.stats:
        stats(rows)
        return 0
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    added = 0
    for name, url in FEEDS.items():
        try:
            urls = fetch(url)
        except Exception as exc:
            print(f"[uyarı] {name} indirilemedi: {exc}", file=sys.stderr)
            continue
        new = [u for u in urls if u not in rows]
        for u in new:
            rows[u] = {"url": u, "source": name, "first_seen": now}
        added += len(new)
        print(f"[{name}] {len(urls):,} URL, {len(new):,} yeni")
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(sorted(rows.values(), key=lambda r: r["first_seen"]))
    print(f"[tamam] {added:,} yeni URL eklendi -> {OUT}")
    if not args.no_blacklist:
        # Son 7 günde görülen adresler canlı kara listeye aktarılır (eski kampanyalar
        # genellikle kapanmış olur; liste gereksiz büyümez).
        from datetime import timedelta
        from scripts.import_blacklist import to_entries, write_feed
        since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(timespec="seconds")
        recent = [r["url"] for r in rows.values() if r["first_seen"] >= since]
        entries, _ = to_entries(recent)
        write_feed(entries, f"collect_feeds (son 7 gün, {now})")
        print(f"[kara liste] {len(entries):,} kayıt -> backend/data/blacklist_feed.txt "
              "(çalışan backend ~5 sn içinde otomatik yükler)")
    stats(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
