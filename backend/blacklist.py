"""
Yerel kara liste kontrolü.

Dosya biçimi (backend/data/blacklist.txt ve blacklist_feed.txt):
    # yorum satırı
    domain:kotu-ornek.test          -> bu host ve tüm alt alan adları
    http://ornek.test/giris/        -> bu host + yol öneki
    ornek2.test                     -> yalnızca bu host (alt alan adları hariç)

Neden kayıtlı alan adının (eTLD+1) tamamını engellemiyoruz?
Phishing sayfaları sık sık paylaşımlı barındırma servislerinde (ör.
sites.google.com/..., *.github.io) bulunur. Feed'deki bir URL yüzünden tüm
google.com'u kara listeye almak büyük yanlış pozitiflere yol açar.

Çalışma anında internetten liste İNDİRİLMEZ. Güncel feed'i elle indirip
scripts/import_blacklist.py ile içe aktarabilirsiniz.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Set, Tuple

from backend.feature_extractor import URLParseError, parse_url


@dataclass
class BlacklistMatch:
    matched: bool
    source: Optional[str] = None
    entry: Optional[str] = None


class Blacklist:
    RELOAD_CHECK_S = 5.0   # dosyalar en fazla 5 sn'de bir kontrol edilir

    def __init__(self, files: Iterable[Path], user_file: Optional[Path] = None):
        self.files = [Path(f) for f in files]
        self.user_file = Path(user_file) if user_file else None
        if self.user_file and self.user_file not in self.files:
            self.files.append(self.user_file)
        self._lock = threading.Lock()
        self._mtimes: dict = {}
        self._last_check = 0.0
        self.domain_rules: dict = {}             # host -> kaynak (alt alan adları dahil)
        self.host_rules: dict = {}               # host -> kaynak (yalnızca host)
        self.url_rules: dict = {}                # host -> [(yol_öneki, kaynak)]
        self.reload()

    def _current_mtimes(self) -> dict:
        return {str(f): (f.stat().st_mtime if f.exists() else None) for f in self.files}

    def maybe_reload(self) -> None:
        """
        Dosyalar değiştiyse (ör. collect_feeds yeni feed yazdı) backend'i yeniden
        başlatmadan listeyi yeniler. Her istekte değil, en fazla 5 sn'de bir bakılır.
        """
        now = time.monotonic()
        if now - self._last_check < self.RELOAD_CHECK_S:
            return
        self._last_check = now
        if self._current_mtimes() != self._mtimes:
            self.reload()

    def add_user_entry(self, host: str) -> bool:
        """Kullanıcının 'phishing olarak bildir' dediği host'u kullanıcı kara listesine ekler."""
        host = (host or "").strip().lower().strip(".")
        if not host or not self.user_file:
            return False
        with self._lock:
            if host in self.host_rules:
                return False
            self.user_file.parent.mkdir(parents=True, exist_ok=True)
            new_file = not self.user_file.exists()
            with open(self.user_file, "a", encoding="utf-8") as f:
                if new_file:
                    f.write("# Kullanıcının PhishGuard AI üzerinden bildirdiği adresler\n")
                f.write(host + "\n")
        self.reload()
        return True

    def reload(self) -> int:
        domain_rules, host_rules, url_rules = {}, {}, {}
        for f in self.files:
            if not f.exists():
                continue
            src = f.name
            for raw in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.lower().startswith("domain:"):
                    host = line[7:].strip().lower().strip(".")
                    if host:
                        domain_rules[host] = src
                    continue
                if "://" in line:
                    try:
                        p = parse_url(line)
                    except URLParseError:
                        continue
                    host = p.host[4:] if p.host.startswith("www.") else p.host
                    if p.path:
                        url_rules.setdefault(host, []).append((p.path.rstrip("/"), src))
                    else:
                        host_rules[host] = src
                    continue
                host_rules[line.lower().strip(".")] = src
        with self._lock:
            self.domain_rules, self.host_rules, self.url_rules = domain_rules, host_rules, url_rules
        self._mtimes = self._current_mtimes()
        return self.size

    @property
    def size(self) -> int:
        return len(self.domain_rules) + len(self.host_rules) + sum(len(v) for v in self.url_rules.values())

    def check(self, url: str) -> BlacklistMatch:
        self.maybe_reload()
        try:
            p = parse_url(url)
        except URLParseError:
            return BlacklistMatch(False)
        host = p.host_no_www
        with self._lock:
            # 1) domain: kuralları - host'un kendisi veya üst alan adlarından biri
            labels = host.split(".")
            for i in range(len(labels) - 1):
                candidate = ".".join(labels[i:])
                if candidate in self.domain_rules:
                    return BlacklistMatch(True, self.domain_rules[candidate], f"domain:{candidate}")
            # 2) yalnızca host kuralı
            if host in self.host_rules:
                return BlacklistMatch(True, self.host_rules[host], host)
            # 3) host + yol öneki
            for prefix, src in self.url_rules.get(host, []):
                if p.path == prefix or p.path.startswith(prefix + "/"):
                    return BlacklistMatch(True, src, host + prefix)
        return BlacklistMatch(False)
