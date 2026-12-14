"""
Alan adı itibarı (popülerlik) - Tranco listesi.

Neden? URL modeli yalnızca alan adının YAZIMINA bakar; "kitap-yurdu2.com" ile
gerçek bir phishing adresi yazım olarak benzeyebilir. Milyonlarca kullanıcının
uzun süredir ziyaret ettiği bir alan adının phishing için yeni açılmış olması
çok düşük olasılıktır. Bu yüzden popüler alan adlarında ML puanı indirilir.

Önemli sınırlar:
  * Yalnızca ML puanı indirilir; kural bulguları ve kara liste aynen geçerlidir
    (ele geçirilmiş popüler bir sitede açık bir taklit formu yine yakalanır).
  * Paylaşımlı barındırma servislerinde (sites.google.com, *.github.io,
    *.firebaseapp.com ...) indirim UYGULANMAZ; buralarda herkes sayfa açabilir.
  * Liste çalışma anında indirilmez; scripts/download_tranco.py ile bir kez alınır.
  * Bu fikir veri setindeki URLSimilarityIndex'e benzer; fark şu: o sütun
    eğitimde etiketi sızdırıyordu, burada listeyi canlıda GERÇEKTEN kullanıyoruz
    ve modele özellik olarak vermiyoruz (sızıntı yok).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Dict, Iterable, Optional

log = logging.getLogger("phishguard.reputation")

# (en kötü sıra, ML puanı çarpanı, etiket)
TIERS = (
    (10_000, 0.25, "Çok popüler alan adı (ilk 10 bin)"),
    (100_000, 0.50, "Popüler alan adı (ilk 100 bin)"),
    (1_000_000, 0.80, "Bilinen alan adı (ilk 1 milyon)"),
)


class Reputation:
    def __init__(self, tranco_path: Path, shared_hosting_path: Path, max_rank: int = 200_000):
        self.max_rank = max_rank
        self.ranks: Dict[str, int] = {}
        self.shared = self._load_shared(shared_hosting_path)
        self.path = Path(tranco_path)
        if self.path.exists():
            with open(self.path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    rank_s, _, dom = line.strip().partition(",")
                    if not rank_s.isdigit():
                        continue
                    rank = int(rank_s)
                    if rank > max_rank:
                        break
                    self.ranks[dom.lower()] = rank
            log.info("Tranco yüklendi: %d alan adı (ilk %d)", len(self.ranks), max_rank)
        else:
            log.warning("Tranco listesi yok (%s). İtibar sinyali kapalı. "
                        "Kurmak için: python -m scripts.download_tranco", self.path)

    @staticmethod
    def _load_shared(path: Path) -> set:
        if not Path(path).exists():
            return set()
        return {l.strip().lower() for l in Path(path).read_text(encoding="utf-8").splitlines()
                if l.strip() and not l.startswith("#")}

    @property
    def available(self) -> bool:
        return bool(self.ranks)

    def is_shared_hosting(self, host: str) -> bool:
        host = host.lower()
        return any(host == s or host.endswith("." + s) for s in self.shared)

    def lookup(self, host: str, registered_domain: str) -> Dict:
        """Dönüş: {available, rank, tier, factor, shared_hosting, note}"""
        out = {"available": self.available, "rank": None, "tier": None, "factor": 1.0,
               "shared_hosting": False, "note": ""}
        if not self.available:
            out["note"] = "Popülerlik listesi yüklü değil."
            return out
        rank: Optional[int] = self.ranks.get(registered_domain.lower())
        out["rank"] = rank
        if self.is_shared_hosting(host):
            out["shared_hosting"] = True
            out["note"] = "Paylaşımlı barındırma servisi: herkes sayfa açabildiği için popülerlik indirimi uygulanmadı."
            return out
        if rank is None:
            out["note"] = f"Alan adı popülerlik listesinin ilk {self.max_rank:,} sırasında değil."
            return out
        for limit, factor, label in TIERS:
            if rank <= limit:
                out.update(tier=label, factor=factor,
                           note=f"{label}, sıra {rank:,}. Model puanı %{round((1 - factor) * 100)} indirildi.")
                break
        return out
