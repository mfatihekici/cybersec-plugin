"""
Gerçek dünya MEŞRU test seti oluşturucu.

PhiUSIIL'deki meşru örnekler yalnızca ana sayfalardır. Gerçek gezinmede ise
derin bağlantılar (ürün, makale, giriş sayfaları) görülür. Bu betik Tranco
listesinden iki grup alan adı seçer ve her birinin ana sayfasından aynı
alan adına ait 2 derin bağlantı toplar:

  * top  : sıra 1 - 10.000       (çok popüler siteler)
  * tail : sıra 200.001 - 1.000.000  (backend'in itibar listesinde OLMAYAN,
           az bilinen siteler -> itibar sinyali yardım edemez; adil test)

Yalnızca ana sayfa HTML'i indirilir (JavaScript çalıştırılmaz). Phishing
feed'inde geçen alan adları dışlanır.

Ön koşul: python -m scripts.download_tranco
Kullanım:  python -m scripts.build_legit_set --top 300 --tail 300
Çıktı:     data/realworld/legit_urls.csv  (url, domain, rank, group, kind)

Not: Uzun kuyruktaki (tail) sitelerin tamamının meşru olduğu GARANTİ
değildir; raporda bu etiket gürültüsü belirtilmelidir.
"""

from __future__ import annotations

import argparse
import csv
import random
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from backend.feature_extractor import registered_domain_of_host

ROOT = Path(__file__).resolve().parent.parent
TRANCO = ROOT / "backend" / "data" / "tranco.csv"
SHARED = ROOT / "backend" / "data" / "shared_hosting.txt"
FEED = ROOT / "data" / "realworld" / "phishing_feed.csv"
OUT = ROOT / "data" / "realworld" / "legit_urls.csv"
SKIP_EXT = (".pdf", ".zip", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".mp4", ".mp3", ".exe", ".dmg", ".xml", ".rss")


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href)


def fetch_deep_links(domain: str, per_domain: int, rng: random.Random):
    """Ana sayfayı indirir; aynı kayıtlı alan adına ait derin bağlantıları döndürür."""
    url = f"https://{domain}/"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (PhishGuard-AI student research)"})
    with urllib.request.urlopen(req, timeout=8) as resp:  # nosec - Tranco'daki meşru alan adları
        final = resp.geturl()
        if "html" not in (resp.headers.get("Content-Type") or ""):
            return final, []
        html = resp.read(1_500_000).decode("utf-8", errors="ignore")
    p = LinkParser()
    p.feed(html)
    reg = registered_domain_of_host(urlsplit(final).hostname or domain)
    deep = set()
    for href in p.links:
        absu = urljoin(final, href.strip())
        parts = urlsplit(absu)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        if registered_domain_of_host(parts.hostname) != reg:
            continue
        if len(parts.path) <= 1 or parts.path.lower().endswith(SKIP_EXT) or "logout" in absu.lower():
            continue
        deep.add(absu.split("#")[0][:2048])
    deep = sorted(deep)
    rng.shuffle(deep)
    return final, deep[:per_domain]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=300)
    ap.add_argument("--tail", type=int, default=300)
    ap.add_argument("--per-domain", type=int, default=2)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    if not TRANCO.exists():
        print("Önce: python -m scripts.download_tranco")
        return 1
    rng = random.Random(args.seed)
    shared = {l.strip() for l in SHARED.read_text(encoding="utf-8").splitlines()
              if l.strip() and not l.startswith("#")}
    phish_domains = set()
    if FEED.exists():
        with open(FEED, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                host = urlsplit(r["url"]).hostname or ""
                phish_domains.add(registered_domain_of_host(host))
    ranks = {}
    with open(TRANCO, encoding="utf-8") as f:
        for line in f:
            r, _, d = line.strip().partition(",")
            if r.isdigit():
                ranks[d] = int(r)

    def ok(d):
        return d not in phish_domains and not any(d == s or d.endswith("." + s) for s in shared)
    top = [d for d, r in ranks.items() if r <= 10_000 and ok(d)]
    tail = [d for d, r in ranks.items() if r > 200_000 and ok(d)]
    picks = [(d, "top") for d in rng.sample(top, min(args.top * 2, len(top)))] + \
            [(d, "tail") for d in rng.sample(tail, min(args.tail * 3, len(tail)))]

    rows, got = [], {"top": 0, "tail": 0}
    want = {"top": args.top, "tail": args.tail}
    with ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(fetch_deep_links, d, args.per_domain, random.Random(rng.random())): (d, g)
                for d, g in picks}
        for fut in as_completed(futs):
            d, g = futs[fut]
            if got[g] >= want[g]:
                continue
            try:
                home, deep = fut.result()
            except Exception:
                continue                     # erişilemeyen site: atla
            got[g] += 1
            rows.append({"url": home, "domain": d, "rank": ranks[d], "group": g, "kind": "home"})
            rows += [{"url": u, "domain": d, "rank": ranks[d], "group": g, "kind": "deep"} for u in deep]
            if got[g] % 50 == 0:
                print(f"  {g}: {got[g]} alan adı")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["url", "domain", "rank", "group", "kind"])
        w.writeheader()
        w.writerows(rows)
    print(f"[tamam] {len(rows):,} meşru URL ({got['top']} popüler + {got['tail']} az bilinen alan adı) -> {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
