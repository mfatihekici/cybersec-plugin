"""
Tranco popülerlik listesini BİR KEZ indirir (backend çalışırken internete çıkmaz).

Tranco, web güvenliği araştırmalarında kullanılan, manipülasyona karşı
güçlendirilmiş "en popüler 1 milyon alan adı" listesidir.
Atıf: Le Pochat vd., "Tranco: A Research-Oriented Top Sites Ranking
Hardened Against Manipulation", NDSS 2019.

Kullanım (proje kökünden):
    python -m scripts.download_tranco

Çıktı:
    backend/data/tranco.csv        (rank,domain; 1 milyon satır, ~22 MB)
    backend/data/tranco_meta.json  (indirme tarihi; rapora liste tarihini yazın)
"""

from __future__ import annotations

import io
import json
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

URL = "https://tranco-list.eu/top-1m.csv.zip"
DATA = Path(__file__).resolve().parent.parent / "backend" / "data"


def main() -> int:
    DATA.mkdir(parents=True, exist_ok=True)
    print(f"[indir] {URL}")
    try:
        req = urllib.request.Request(URL, headers={"User-Agent": "PhishGuard-AI-student-research"})
        with urllib.request.urlopen(req, timeout=120) as resp:  # nosec - sabit adres
            payload = resp.read()
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            name = next(n for n in zf.namelist() if n.endswith(".csv"))
            text = zf.read(name).decode("utf-8", errors="ignore")
    except Exception as exc:
        print(f"[HATA] {exc}\nTarayıcıyla {URL} indirip içindeki CSV'yi {DATA / 'tranco.csv'} "
              "olarak kaydedebilirsiniz.", file=sys.stderr)
        return 1
    lines = [l for l in text.splitlines() if "," in l]
    (DATA / "tranco.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    meta = {"source": URL, "downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "entries": len(lines)}
    (DATA / "tranco_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[tamam] {len(lines):,} alan adı -> {DATA / 'tranco.csv'}")
    print("Backend'i yeniden başlatın (start.bat).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
