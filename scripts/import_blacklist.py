"""
Elle indirilmiş bir phishing feed'ini yerel kara listeye aktarır.

Desteklenen biçimler:
  * Düz metin: her satırda bir URL (ör. OpenPhish topluluk feed'i)
  * CSV: 'url' sütunu olan dosya (ör. PhishTank verified_online.csv)

Kullanım:
    python -m scripts.import_blacklist indirilen_dosya.csv
    python -m scripts.import_blacklist feed.txt --limit 20000

Çıktı: backend/data/blacklist_feed.txt (backend yeniden başlatılınca yüklenir).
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("--limit", type=int, default=50000)
    args = ap.parse_args()
    src = Path(args.source)
    if not src.exists():
        print(f"Dosya yok: {src}", file=sys.stderr)
        return 1
    seen, bad = set(), 0
    for raw in read_urls(src):
        try:
            p = parse_url(raw)
        except URLParseError:
            bad += 1
            continue
        # Sorgu parametreleri atılır (kişisel veri/oturum anahtarı içerebilir)
        entry = f"{p.scheme}://{p.host}{p.path}" if p.path else f"{p.scheme}://{p.host}/"
        seen.add(entry)
        if len(seen) >= args.limit:
            break
    OUT.write_text(f"# Kaynak: {src.name}\n" + "\n".join(sorted(seen)) + "\n", encoding="utf-8")
    print(f"{len(seen):,} kayıt yazıldı -> {OUT} (geçersiz: {bad})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
