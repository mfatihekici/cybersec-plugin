"""
PhiUSIIL Phishing URL Dataset indirme betiği.

Kullanım (proje kök klasöründen):
    python -m machine_learning.download_dataset

Veri seti: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
Lisans  : CC BY 4.0  (Prasad & Chandra, Computers & Security, 2024)

Dosya machine_learning/data/PhiUSIIL_Phishing_URL_Dataset.csv olarak kaydedilir.
İnternet erişimi olmayan ortamlarda dosyayı tarayıcıyla indirip aynı yere
elle koyabilirsiniz; betik var olan dosyayı tekrar indirmez.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
CSV_NAME = "PhiUSIIL_Phishing_URL_Dataset.csv"
ZIP_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
EXPECTED_ROWS = 235_795  # UCI sayfasında belirtilen örnek sayısı


def download(force: bool = False, timeout: int = 120) -> Path:
    """ZIP dosyasını indirir, CSV'yi çıkarır ve yolunu döndürür."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    target = DATA_DIR / CSV_NAME
    if target.exists() and not force:
        print(f"[bilgi] Veri seti zaten mevcut: {target}")
        return target

    print(f"[indir] {ZIP_URL}")
    req = urllib.request.Request(ZIP_URL, headers={"User-Agent": "PhishGuard-AI-student-project"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec - sabit, güvenilir adres
        payload = resp.read()
    print(f"[indir] {len(payload) / 1e6:.1f} MB indirildi")

    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        names = [n for n in zf.namelist() if n.lower().endswith(".csv")]
        if not names:
            raise RuntimeError("ZIP içinde CSV bulunamadı")
        with zf.open(names[0]) as src, open(target, "wb") as dst:
            dst.write(src.read())

    sha = hashlib.sha256(target.read_bytes()).hexdigest()
    print(f"[tamam] {target}  (sha256={sha[:16]}...)")
    return target


def verify(path: Path) -> None:
    """Satır sayısını ve beklenen sütunları kontrol eder."""
    import pandas as pd

    df = pd.read_csv(path, nrows=5)
    required = {"URL", "label", "Title", "HasPasswordField", "NoOfExternalRef"}
    missing = required - set(df.columns)
    if missing:
        raise RuntimeError(f"Beklenen sütunlar eksik: {missing}")
    with open(path, "rb") as f:
        n_rows = sum(1 for _ in f) - 1
    status = "OK" if n_rows == EXPECTED_ROWS else "UYARI (farklı sürüm olabilir)"
    print(f"[doğrulama] satır={n_rows:,}  beklenen={EXPECTED_ROWS:,}  -> {status}")


def main() -> int:
    ap = argparse.ArgumentParser(description="PhiUSIIL veri setini indirir")
    ap.add_argument("--force", action="store_true", help="Var olsa bile yeniden indir")
    args = ap.parse_args()
    try:
        path = download(force=args.force)
        verify(path)
    except Exception as exc:  # ağ hatası vb.
        print(f"[HATA] {exc}", file=sys.stderr)
        print("Dosyayı tarayıcıyla indirip şu konuma koyabilirsiniz:", DATA_DIR / CSV_NAME,
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
