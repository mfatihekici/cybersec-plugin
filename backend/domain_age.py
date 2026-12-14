"""
Alan adı yaşı (RDAP) - İSTEĞE BAĞLI, varsayılan KAPALI.

Phishing alan adlarının büyük kısmı kampanyadan birkaç gün önce kaydedilir;
alan adı yaşı URL metninden çok daha güçlü bir sinyaldir.

GİZLİLİK VE AĞ ERİŞİMİ (kullanıcı ayarlarında açıkça yazılır):
  * Açıksa backend, alan adını (yalnızca kayıtlı alan adı, ör. "ornek.com";
    yol/sorgu ASLA) rdap.org aracılığıyla ilgili kayıt otoritesine sorar.
    Bu, ziyaret ettiğiniz bazı alan adlarının üçüncü tarafa iletilmesi demektir.
  * Bu yüzden yalnızca: sayfada parola/kart/kimlik alanı VARSA, alan adı
    popüler DEĞİLSE ve IP / yerel test adresi değilse sorgu yapılır.
  * Analiz edilen SİTEYE bağlanılmaz (SSRF yok); hedef sabit: https://rdap.org.
  * Sonuçlar SQLite'ta 7 gün önbelleklenir.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, Optional

log = logging.getLogger("phishguard.domain_age")

RDAP_URL = "https://rdap.org/domain/{}"
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
CACHE_TTL = timedelta(days=7)


def _rdap_fetch(domain: str, timeout: float) -> Optional[datetime]:
    """RDAP yanıtındaki 'registration' olayının tarihini döndürür."""
    req = urllib.request.Request(RDAP_URL.format(domain),
                                 headers={"Accept": "application/rdap+json",
                                          "User-Agent": "PhishGuard-AI-student-project"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec - sabit RDAP adresi
        data = json.loads(resp.read(512_000).decode("utf-8", errors="ignore"))
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            return datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
    return None


class DomainAge:
    def __init__(self, db_path: Path, fetcher: Optional[Callable] = None, timeout: float = 1.2):
        self.db_path = Path(db_path)
        self.fetch = fetcher or _rdap_fetch
        self.timeout = timeout
        self._lock = threading.Lock()
        with sqlite3.connect(self.db_path) as c:
            c.execute("CREATE TABLE IF NOT EXISTS domain_age (domain TEXT PRIMARY KEY, "
                      "created TEXT, checked_at TEXT NOT NULL)")

    def lookup(self, domain: str) -> Dict:
        """Dönüş: {checked, age_days, created, error}"""
        domain = (domain or "").lower()
        if not _DOMAIN_RE.match(domain):
            return {"checked": False, "age_days": None, "created": None, "error": "geçersiz alan adı"}
        now = datetime.now(timezone.utc)
        with self._lock, sqlite3.connect(self.db_path) as c:
            row = c.execute("SELECT created, checked_at FROM domain_age WHERE domain=?", (domain,)).fetchone()
        if row and now - datetime.fromisoformat(row[1]) < CACHE_TTL:
            created = datetime.fromisoformat(row[0]) if row[0] else None
            return self._result(created, now, cached=True)
        try:
            created = self.fetch(domain, self.timeout)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {"checked": False, "age_days": None, "created": None, "error": f"RDAP sorgusu başarısız: {exc}"}
        with self._lock, sqlite3.connect(self.db_path) as c:
            c.execute("INSERT OR REPLACE INTO domain_age VALUES (?,?,?)",
                      (domain, created.isoformat() if created else None, now.isoformat()))
        return self._result(created, now, cached=False)

    @staticmethod
    def _result(created: Optional[datetime], now: datetime, cached: bool) -> Dict:
        if created is None:
            return {"checked": True, "age_days": None, "created": None, "cached": cached,
                    "error": "Kayıt tarihi RDAP yanıtında yok"}
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return {"checked": True, "age_days": max(0, (now - created).days),
                "created": created.date().isoformat(), "cached": cached, "error": None}
