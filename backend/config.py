"""
Backend yapılandırması. Değerler ortam değişkenleriyle değiştirilebilir
(ör. PowerShell:  $env:PHISHGUARD_PORT="8001").
"""

from __future__ import annotations

import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent
DATA_DIR = BACKEND_DIR / "data"

APP_NAME = "PhishGuard AI"
APP_VERSION = "0.1.0"

# Ağ: varsayılan olarak YALNIZCA yerel makineden erişilebilir.
HOST = os.getenv("PHISHGUARD_HOST", "127.0.0.1")
PORT = int(os.getenv("PHISHGUARD_PORT", "8000"))

# DNS rebinding saldırılarına karşı izin verilen Host başlıkları
ALLOWED_HOSTS = [h.strip() for h in os.getenv(
    "PHISHGUARD_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]

# Yalnızca Firefox ve Chromium (Brave/Chrome/Edge) eklenti sayfalarından gelen isteklere izin verilir.
ALLOWED_ORIGIN_REGEX = r"^(?:moz|chrome)-extension://[0-9a-zA-Z-]{8,64}$"

# Dosya yolları
MODELS_DIR = Path(os.getenv("PHISHGUARD_MODELS_DIR", ROOT_DIR / "machine_learning" / "models"))
DB_PATH = Path(os.getenv("PHISHGUARD_DB_PATH", DATA_DIR / "phishguard.db"))
BLACKLIST_FILES = [DATA_DIR / "blacklist.txt", DATA_DIR / "blacklist_feed.txt"]
BLACKLIST_USER_FILE = Path(os.getenv("PHISHGUARD_USER_BLACKLIST", DATA_DIR / "blacklist_user.txt"))
TRANCO_PATH = Path(os.getenv("PHISHGUARD_TRANCO_PATH", DATA_DIR / "tranco.csv"))
TRANCO_MAX_RANK = int(os.getenv("PHISHGUARD_TRANCO_MAX_RANK", "200000"))  # bellek: ~25 MB
SHARED_HOSTING_PATH = DATA_DIR / "shared_hosting.txt"

# Performans / dayanıklılık
PREDICT_TIMEOUT_S = float(os.getenv("PHISHGUARD_PREDICT_TIMEOUT", "2.0"))
CACHE_TTL_S = int(os.getenv("PHISHGUARD_CACHE_TTL", "600"))
CACHE_MAX_ITEMS = int(os.getenv("PHISHGUARD_CACHE_MAX", "5000"))
MAX_BODY_BYTES = int(os.getenv("PHISHGUARD_MAX_BODY", str(64 * 1024)))
RATE_LIMIT_REQUESTS = int(os.getenv("PHISHGUARD_RATE_LIMIT", "300"))
RATE_LIMIT_WINDOW_S = float(os.getenv("PHISHGUARD_RATE_WINDOW", "10"))

# Model yoksa kural tabanlı skorun üst sınırı (yalnız kurallarla kesin karar verilmez)
RULES_ONLY_MAX_SCORE = 90

# Risk seviyesi bantları (görüntülenen 0-100 puan üzerinde).
# Model olasılığı, doğrulama verisinden seçilen eşikler bu sınırlara
# denk gelecek şekilde ölçeklenir (bkz. risk_engine.scale_probability).
LEVEL_BANDS = {"suspicious": 30, "high": 60, "critical": 80}
