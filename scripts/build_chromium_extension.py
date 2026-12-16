"""
Firefox eklentisinden (extension/) Chromium (Brave / Chrome / Edge) MV3 paketi üretir.

Kullanım:
    python -m scripts.build_chromium_extension

Çıktı:
    extension_chromium/   (brave://extensions -> Geliştirici modu -> Paketlenmemiş öğe yükle)
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "extension"
DST = ROOT / "extension_chromium"

SW_JS = (
    '/* PhishGuard AI - Chromium (Brave/Chrome/Edge) MV3 service worker girişi */\n'
    '"use strict";\n'
    'importScripts("common.js", "background.js");\n'
)


def build(src: Path = SRC, dst: Path = DST) -> Path:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)

    manifest_path = dst / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Firefox'a özgü alanları kaldır
    manifest.pop("browser_specific_settings", None)

    # Chromium MV3 engelleyici webRequest iznini desteklemez
    perms = [p for p in manifest.get("permissions", []) if p != "webRequestBlocking"]
    manifest["permissions"] = perms

    # Chromium MV3 arka plan betiği service_worker olmalıdır
    manifest["background"] = {"service_worker": "sw.js"}

    # Chromium MV3 extension_pages CSP'si
    manifest["content_security_policy"] = {
        "extension_pages": "script-src 'self'; object-src 'none'"
    }

    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (dst / "sw.js").write_text(SW_JS, encoding="utf-8")
    return dst


if __name__ == "__main__":
    out = build()
    print(f"Chromium/Brave eklentisi hazır: {out}")
