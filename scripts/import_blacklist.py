"""
Elle indirilmiş bir phishing feed'ini yerel kara listeye aktarır.

Desteklenen biçimler:
  * Düz metin: her satırda bir URL (ör. OpenPhish topluluk feed'i)
  * CSV: 'url' sütunu olan dosya (ör. PhishTank verified_online.csv)

Kullanım:
    python -m scripts.import_blacklist indirilen_dosya.csv
    python -m scripts.import_blacklist feed.txt --limit 20000

Çıktı: backend/data/blacklist_feed.txt (çalışan backend dosyayı ~5 sn içinde kendisi yeniden yükler).
Backend çalışırken internetten liste indirmez; bu betik de yalnızca yerel
dosya okur.
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from backend.feature_extractor import URLParseError, parse_url

OUT = Path(__file__).resolve().parent.parent / "backend" / "data" / "blacklist_feed.txt"


def read_urls(path: Path):
    if path.suffix.lower() == ".csv":
        with open(path, newline="", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            col = next((c for c in reader.fieldnames or [] if c.lower() == "url"), None)
            if not col:
                raise SystemExit("CSV'de 'url' sütunu bulunamadı")
            for row in reader:
                yield row[col]
    else:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip() and not line.startswith("#"):
                yield line.strip()


def to_entries(urls, limit: int = 50000):
    """URL'leri kara liste girdisine çevirir (sorgu parametreleri atılır). Dönüş: (girdiler, geçersiz)"""
    seen, bad = set(), 0
    for raw in urls:
        try:
            p = parse_url(raw)
        except URLParseError:
            bad += 1
            continue
        seen.add(f"{p.scheme}://{p.host}{p.path}" if p.path else f"{p.scheme}://{p.host}/")
        if len(seen) >= limit:
            break
    return seen, bad


def write_feed(entries, source_note: str) -> None:
    """backend/data/blacklist_feed.txt dosyasını yazar (backend 5 sn içinde kendisi yeniden yükler)."""
    OUT.write_text(f"# Kaynak: {source_note}\n" + "\n".join(sorted(entries)) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("--limit", type=int, default=50000)
    args = ap.parse_args()
    src = Path(args.source)
    if not src.exists():
        print(f"Dosya yok: {src}", file=sys.stderr)
        return 1
    # Sorgu parametreleri atılır (kişisel veri/oturum anahtarı içerebilir)
    seen, bad = to_entries(read_urls(src), args.limit)
    write_feed(seen, src.name)
    print(f"{len(seen):,} kayıt yazıldı -> {OUT} (geçersiz: {bad})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
