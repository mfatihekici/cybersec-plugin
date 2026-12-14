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
    def __init__(self, files: Iterable[Path]):
        self.files = [Path(f) for f in files]
        self._lock = threading.Lock()
        self.domain_rules: dict = {}             # host -> kaynak (alt alan adları dahil)
        self.host_rules: dict = {}               # host -> kaynak (yalnızca host)
        self.url_rules: dict = {}                # host -> [(yol_öneki, kaynak)]
        self.reload()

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
        return self.size

    @property
    def size(self) -> int:
        return len(self.domain_rules) + len(self.host_rules) + sum(len(v) for v in self.url_rules.values())

    def check(self, url: str) -> BlacklistMatch:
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
