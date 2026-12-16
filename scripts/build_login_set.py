"""
Gerçek MEŞRU giriş sayfası seti oluşturucu (sayfa modelinin yanlış alarm testi için).

Neden? Sayfa modeli PhiUSIIL testinde F1 ≈ 0,99 veriyor; ancak o veri setindeki
meşru sayfaların hepsi ANA SAYFA. Model "parola alanı var = phishing" öğrenmiş
olabilir. Bunu ölçmek için gerçek sitelerin gerçek giriş sayfaları gerekir.

Yöntem (liste elle uydurulmaz, veriden bulunur):
  1. data/realworld/legit_urls.csv içindeki alan adlarının ana sayfası indirilir.
  2. Aynı alan adına giden "giriş / login / sign in / oturum / hesabım" bağlantısı aranır.
  3. O sayfa indirilir; STATİK HTML'de parola alanı varsa sete eklenir.
     (JavaScript ile çizilen giriş formları statik HTML'de görünmez; bunlar atlanır ve
     sayısı raporlanır.)

Yalnızca meşru (Tranco) sitelerin HTML'i indirilir; JavaScript çalıştırılmaz,
hiçbir forma veri gönderilmez.

Ön koşul: python -m scripts.build_legit_set
Kullanım:  python -m scripts.build_login_set --max 300
Çıktı:     data/realworld/login_pages/*.html ve data/realworld/login_pages.csv
"""

from __future__ import annotations

import argparse
import csv
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from backend.feature_extractor import registered_domain_of_host
from scripts.build_legit_set import LinkParser

ROOT = Path(__file__).resolve().parent.parent
LEGIT = ROOT / "data" / "realworld" / "legit_urls.csv"
OUT_DIR = ROOT / "data" / "realworld" / "login_pages"
OUT_CSV = ROOT / "data" / "realworld" / "login_pages.csv"
UA = "Mozilla/5.0 (PhishGuard-AI student research)"
RE_LOGIN = re.compile(r"(log[-_ ]?in|sign[-_ ]?in|giri[sş]|oturum[-_ ]?a[cç]|hesab[iı]m|my[-_ ]?account|"
                      r"account/login|uye[-_]?giris|member|auth)", re.I)
RE_PASSWORD = re.compile(r"<input[^>]+type\s*=\s*['\"]?password", re.I)


class AnchorParser(LinkParser):
    """href ve bağlantı metnini birlikte toplar."""

    def __init__(self):
        super().__init__()
        self.anchors = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.anchors.append((self._href, " ".join(self._text).strip()))
            self._href = None


def get(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=8) as resp:  # nosec - meşru Tranco siteleri
        if "html" not in (resp.headers.get("Content-Type") or ""):
            return resp.geturl(), ""
        return resp.geturl(), resp.read(1_500_000).decode("utf-8", errors="ignore")


def find_login(home_url: str):
    final, html = get(home_url)
    if RE_PASSWORD.search(html):
        return final, html, "home"
    p = AnchorParser()
    p.feed(html)
    reg = registered_domain_of_host(urlsplit(final).hostname or "")
    for href, text in p.anchors:
        if not href or not (RE_LOGIN.search(href) or RE_LOGIN.search(text)):
            continue
        u = urljoin(final, href.strip())
        parts = urlsplit(u)
        if parts.scheme not in ("http", "https") or registered_domain_of_host(parts.hostname or "") != reg:
            continue
        if "logout" in u.lower() or "signout" in u.lower():
            continue
        lfinal, lhtml = get(u.split("#")[0])
        if registered_domain_of_host(urlsplit(lfinal).hostname or "") != reg:
            return None, None, "login başka alan adına yönlendiriyor (SSO)"
        if RE_PASSWORD.search(lhtml):
            return lfinal, lhtml, "link"
        return None, None, "statik HTML'de parola alanı yok (JS ile çiziliyor olabilir)"
    return None, None, "giriş bağlantısı bulunamadı"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max", type=int, default=300)
    args = ap.parse_args()
    if not LEGIT.exists():
        print("Önce: python -m scripts.build_legit_set")
        return 1
    with open(LEGIT, encoding="utf-8") as f:
        homes = {}
        for r in csv.DictReader(f):
            if r["kind"] == "home" and r["domain"] not in homes:
                homes[r["domain"]] = r
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows, reasons = [], {}
    with ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(find_login, r["url"]): r for r in homes.values()}
        for fut in as_completed(futs):
            r = futs[fut]
            try:
                url, html, how = fut.result()
            except Exception:
                url, html, how = None, None, "erişilemedi"
            if not url:
                reasons[how] = reasons.get(how, 0) + 1
                continue
            if len(rows) >= args.max:
                continue
            fname = OUT_DIR / f"{len(rows):04d}_{r['domain'].replace('.', '_')}.html"
            fname.write_text(html, encoding="utf-8")
            rows.append({"url": url, "domain": r["domain"], "rank": r["rank"], "group": r["group"],
                         "found": how, "file": str(fname.relative_to(ROOT))})
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["url", "domain", "rank", "group", "found", "file"])
        w.writeheader()
        w.writerows(rows)
    print(f"[tamam] {len(rows)} meşru giriş sayfası -> {OUT_CSV}")
    print("Bulunamayanlar:", reasons)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
