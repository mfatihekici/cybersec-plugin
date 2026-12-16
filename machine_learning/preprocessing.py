"""
Veri ön işleme, keşifsel veri analizi (EDA) ve grup tabanlı veri bölme.

Temel ilke: Modelin gördüğü HER özellik, canlı sistemde de hesaplanabilmeli.
Bu yüzden veri setindeki hazır URL sütunlarını kullanmıyoruz; URL özelliklerini
ham "URL" sütunundan backend/feature_extractor.py ile YENİDEN hesaplıyoruz.
HTML özellikleri için veri setinde ham HTML olmadığından, content script'in
birebir üretebildiği sütunları eşliyoruz (eşleme tablosu aşağıda).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from backend.feature_extractor import (
    FEATURE_GROUPS,
    PAGE_MODEL_FEATURES,
    URLParseError,
    extract_url_features,
    parse_url,
    title_domain_match,
)

# PhiUSIIL sütunu -> bizim özellik adımız (content script aynı tanımla sayar)
PAGE_COLUMN_MAP: Dict[str, str] = {
    "HasPasswordField": "has_password_field",
    "HasHiddenFields": "has_hidden_fields",
    "HasSubmitButton": "has_submit_button",
    "HasExternalFormSubmit": "has_external_form_submit",
    "NoOfiFrame": "iframe_count",
    "NoOfImage": "img_count",
    "NoOfCSS": "css_count",
    "NoOfJS": "js_count",
    "NoOfSelfRef": "self_ref_count",
    "NoOfEmptyRef": "empty_ref_count",
    "NoOfExternalRef": "external_ref_count",
    "HasTitle": "has_title",
    "HasFavicon": "has_favicon",
    "HasDescription": "has_description",
    "HasCopyrightInfo": "has_copyright",
    "HasSocialNet": "has_social_net",
    "Bank": "has_bank_kw",
    "Pay": "has_pay_kw",
    "Crypto": "has_crypto_kw",
}

# Bilinçli olarak KULLANILMAYAN sütunlar ve nedenleri (rapora girer)
EXCLUDED_COLUMNS: Dict[str, str] = {
    "URLSimilarityIndex": "Dış bir 'en popüler 10M URL' listesine göre hesaplanmış; canlıda aynı liste yok ve neredeyse etiketi ele veriyor (veri sızıntısı).",
    "TLDLegitimateProb": "Tüm veri setinin istatistiğinden türetilmiş; test kümesinin bilgisini taşır (sızıntı).",
    "URLCharProb": "Tüm veri setinin karakter dağılımından türetilmiş (sızıntı).",
    "CharContinuationRate": "Türetilmiş özellik; tanımı yeniden üretilebilir değil.",
    "DomainTitleMatchScore": "Yerine aynı fonksiyonla eğitimde ve canlıda hesaplanan title_domain_match kullanılır.",
    "URLTitleMatchScore": "title_domain_match ile aynı bilgiyi taşır.",
    "Robots": "robots.txt indirmeyi gerektirir; backend URL ziyaret etmez (SSRF önlemi).",
    "IsResponsive": "Sayfanın render edilip ölçülmesini gerektirir; güvenilir eşleme yok.",
    "LineOfCode": "Ham HTML ile canlı DOM satır sayısı farklıdır (dağılım kayması).",
    "LargestLineLength": "Ham HTML'e bağlı; canlı DOM'da karşılığı yok.",
    "NoOfURLRedirect": "Tanımı belirsiz; yalnızca kural motorunda yönlendirme sinyali olarak kullanılır.",
    "NoOfSelfRedirect": "Tanımı belirsiz; kural motorunda kullanılır.",
    "NoOfPopup": "Tanımı belirsiz; kural motorunda kullanılır.",
    "FILENAME": "Kimlik/dosya adı; anlamsal bilgi yok.",
    "Domain": "Ham metin; özellikler URL'den yeniden hesaplanır.",
    "TLD": "Ham metin; tld_length/suspicious_tld olarak yeniden hesaplanır.",
    "Title": "Ham metin; yalnızca title_domain_match hesabında kullanılır.",
    "URLLength / DomainLength / NoOf... (URL sütunları)": "Hepsi feature_extractor ile ham URL'den yeniden hesaplanır (eğitim-canlı uyumu).",
}

# Veri setinde: 1 = meşru, 0 = phishing (UCI sayfası). Biz is_phishing = 1 - label kullanırız.
LEGIT_LABEL_VALUE = 1


@dataclass
class PreparedData:
    X_url: pd.DataFrame
    X_page: pd.DataFrame
    y: np.ndarray                 # 1 = phishing
    groups: np.ndarray            # kayıtlı alan adı (eTLD+1)
    urls: pd.Series
    report: Dict = field(default_factory=dict)


def load_raw(path: str | Path) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    if "URL" not in df.columns or "label" not in df.columns:
        raise ValueError("Beklenen 'URL' ve 'label' sütunları yok")
    return df


def run_eda(df: pd.DataFrame, out_dir: Optional[Path] = None) -> Dict:
    """
    Keşifsel veri analizi. Özellikle veri seti ARTEFAKTLARINI ölçer:
    meşru ve phishing URL'lerinde yol / www / https oranları çok farklıysa
    model gerçek dünyada geçerli olmayan kısa yollar öğrenebilir.
    """
    is_phish = (df["label"] != LEGIT_LABEL_VALUE)
    url = df["URL"].astype(str)
    after_scheme = url.str.split("://", n=1).str[-1]
    has_path = after_scheme.str.contains(r"/.", regex=True)
    has_query = url.str.contains(r"\?", regex=True)
    has_www = after_scheme.str.lower().str.startswith("www.")
    is_https = url.str.lower().str.startswith("https://")

    def _has_sub(u: str) -> bool:
        try:
            return bool(parse_url(u).subdomain)   # www. hariç alt alan adı
        except URLParseError:
            return False
    has_sub = url.map(_has_sub)

    def rate(mask, cls):
        sel = mask[is_phish] if cls == "phishing" else mask[~is_phish]
        return round(float(sel.mean()), 4) if len(sel) else None

    report = {
        "n_rows": int(len(df)),
        "n_columns": int(df.shape[1]),
        "missing_values_total": int(df.isna().sum().sum()),
        "missing_by_column": {k: int(v) for k, v in df.isna().sum().items() if v},
        "duplicate_rows": int(df.duplicated().sum()),
        "duplicate_urls": int(url.duplicated().sum()),
        "class_counts": {"legitimate": int((~is_phish).sum()), "phishing": int(is_phish.sum())},
        "artifact_check": {
            "has_path_rate": {"legitimate": rate(has_path, "legit"), "phishing": rate(has_path, "phishing")},
            "has_query_rate": {"legitimate": rate(has_query, "legit"), "phishing": rate(has_query, "phishing")},
            "www_prefix_rate": {"legitimate": rate(has_www, "legit"), "phishing": rate(has_www, "phishing")},
            "https_rate": {"legitimate": rate(is_https, "legit"), "phishing": rate(is_https, "phishing")},
            "has_subdomain_rate": {"legitimate": rate(has_sub, "legit"), "phishing": rate(has_sub, "phishing")},
        },
        "sample_urls": {
            "legitimate": url[~is_phish].head(5).tolist(),
            "phishing": url[is_phish].head(5).tolist(),
        },
    }
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(out_dir / "eda_report.json", "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
    return report


# Her özellik grubunu "ele veren" yapısal özellik (EDA anahtarı)
_GROUP_ARTIFACT_KEY = {"host": "has_subdomain_rate", "scheme": "https_rate", "path": "has_path_rate"}
_GROUP_NAME_TR = {"host": "alt alan adı", "scheme": "HTTPS", "path": "yol"}


def decide_feature_groups(eda: Dict, mode: str = "auto", const_tol: float = 0.05,
                          min_gap: float = 0.10) -> Tuple[List[str], List[str]]:
    """
    Hangi URL özellik gruplarının modele gireceğine karar verir.

    Kural (auto): bir grubun dayandığı yapısal özellik (alt alan adı var mı,
    HTTPS mi, yol var mı) bir sınıfta NEREDEYSE SABİTSE (oran <= %5 veya >= %95)
    ve diğer sınıfla arasında >= 10 puan fark varsa, model bu grubu kullanarak
    "meşru siteler hiç X yapmaz" gibi gerçek dünyada YANLIŞ bir kural öğrenir.
    Bu grup modelden çıkarılır; sinyal kural motorunda kullanılmaya devam eder.

    PhiUSIIL'de meşru URL'lerin tamamı "https://www.<alanadı>" biçimindedir;
    bu yüzden auto modunda yalnızca DOMAIN grubu kalır. (İlk denemede tolerans
    %1'di; meşru alt alan adı oranı %2,9 çıktığı için HOST grubu modele girdi ve
    login.microsoftonline.com gibi adresler yüksek risk aldı -> %5'e çıkarıldı.)

    Dönüş: (gruplar, gerekçeler)
    """
    if mode == "all":
        return list(FEATURE_GROUPS), ["Kullanıcı tercihi: tüm gruplar dahil (artefakt kontrolü kapalı)."]
    groups, reasons = ["domain"], ["domain: yalnızca kayıtlı alan adından hesaplanır, her zaman dahil."]
    for g in ("host", "scheme", "path"):
        r = eda["artifact_check"][_GROUP_ARTIFACT_KEY[g]]
        legit, phish = r.get("legitimate") or 0.0, r.get("phishing") or 0.0
        constant = any(v <= const_tol or v >= 1 - const_tol for v in (legit, phish))
        if constant and abs(legit - phish) >= min_gap:
            reasons.append(f"{g}: meşru URL'lerin %{legit*100:.1f}'inde, phishing'lerin %{phish*100:.1f}'inde "
                           f"{_GROUP_NAME_TR[g]} var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti "
                           "artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.")
        else:
            groups.append(g)
            reasons.append(f"{g}: oranlar (meşru %{legit*100:.1f}, phishing %{phish*100:.1f}) sabit değil; dahil.")
    return groups, reasons


def drop_correlated(X: pd.DataFrame, threshold: float = 0.95) -> Tuple[List[str], List[Dict]]:
    """
    Birbirinin neredeyse kopyası olan özellikleri ayıklar (|Pearson r| > 0.95).
    Listede önce gelen özellik tutulur (DOMAIN grubu önce gelir). Gerekçe:
    kopya özellikler doğrusal modellerde ters işaretli, anlamsız açıklamalar
    üretir (ör. "host uzunluğu riski artırdı, alan adı uzunluğu azalttı").
    Yalnızca EĞİTİM kümesinde hesaplanır (sızıntı olmaması için).
    """
    std = X.std()
    cols = [c for c in X.columns if std[c] > 0]          # sabit sütunlar da çıkar
    dropped = [{"feature": c, "reason": "eğitim kümesinde sabit"} for c in X.columns if c not in cols]
    corr = X[cols].corr().abs()
    keep: List[str] = []
    for c in cols:
        dup = next((k for k in keep if corr.loc[c, k] > threshold), None)
        if dup:
            dropped.append({"feature": c, "reason": f"{dup} ile |r|={corr.loc[c, dup]:.3f}"})
        else:
            keep.append(c)
    return keep, dropped


def platform_domains(shared_path: Path, tranco_path: Path, top: int = 10_000) -> Tuple[set, str]:
    """
    URL (alan adı) modelinin eğitiminden çıkarılacak PLATFORM alan adları.

    Neden? PhiUSIIL'de google.com'a ait 782 URL'nin TAMAMI phishing etiketlidir
    (Google Forms/Sites üzerinde barındırılan sayfalar); firebaseapp.com (5.594),
    github.io, weebly.com, wixsite.com, ipfs.io için de durum aynı. Bu etiketler
    alan adına değil platformdaki İÇERİĞE aittir. Alan adı metnine bakan bir
    model bunları "google.com = phishing" diye ezberler (ilk n-gram eğitiminde
    google.com araması 0,993 risk aldı).

    Kapsam: paylaşımlı barındırma listesi (backend/data/shared_hosting.txt) +
    Tranco ilk 10.000. Yalnızca URL modeli için çıkarılır; sayfa modeli bu
    satırlarla eğitilmeye devam eder (sayfa içeriği etiketle uyumludur).
    """
    out, notes = set(), []
    if Path(shared_path).exists():
        for line in Path(shared_path).read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                from backend.feature_extractor import registered_domain_of_host
                out.add(registered_domain_of_host(line))
        notes.append(f"paylaşımlı barındırma listesi ({len(out)} alan adı)")
    if Path(tranco_path).exists():
        n = 0
        with open(tranco_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                r, _, d = line.strip().partition(",")
                if not r.isdigit():
                    continue
                if int(r) > top:
                    break
                out.add(d.lower())
                n += 1
        notes.append(f"Tranco ilk {n:,}")
    else:
        notes.append("Tranco listesi YOK (yalnızca paylaşımlı barındırma listesi kullanıldı)")
    return out, " + ".join(notes)


def url_feature_list(groups: List[str]) -> List[str]:
    return [f for g in FEATURE_GROUPS if g in groups for f in FEATURE_GROUPS[g]]


def _page_features_from_row(row: pd.Series, domain_label: str) -> Dict[str, float]:
    f = {ours: float(row[col]) for col, ours in PAGE_COLUMN_MAP.items()}
    total = f["self_ref_count"] + f["empty_ref_count"] + f["external_ref_count"]
    f["external_ref_ratio"] = round(f["external_ref_count"] / total, 4) if total else 0.0
    title = row.get("Title", "")
    f["title_domain_match"] = title_domain_match("" if pd.isna(title) else str(title), domain_label)
    return {k: f[k] for k in PAGE_MODEL_FEATURES}


def prepare(df: pd.DataFrame, verbose: bool = True) -> PreparedData:
    """
    1) Tekrarlanan / çelişkili URL'leri ayıklar,
    2) URL özelliklerini ham URL'den yeniden hesaplar,
    3) HTML sütunlarını ortak şemaya eşler,
    4) Grup (kayıtlı alan adı) bilgisini çıkarır.
    """
    report: Dict = {}
    df = df.copy()
    df["URL"] = df["URL"].astype(str).str.strip()
    n0 = len(df)

    # Aynı URL farklı etiketlerle geçiyorsa (çelişki) tamamen çıkar
    conflict = df.groupby("URL")["label"].nunique()
    conflicted = set(conflict[conflict > 1].index)
    df = df[~df["URL"].isin(conflicted)]
    df = df.drop_duplicates(subset="URL", keep="first")
    report["dropped_conflicting_urls"] = len(conflicted)
    report["dropped_duplicates"] = n0 - len(df) - len(conflicted)

    missing_page_cols = [c for c in PAGE_COLUMN_MAP if c not in df.columns]
    if missing_page_cols:
        raise ValueError(f"Veri setinde HTML sütunları eksik: {missing_page_cols}")

    url_rows, page_rows, groups, keep_idx = [], [], [], []
    bad = 0
    for idx, row in df.iterrows():
        try:
            p = parse_url(row["URL"])
        except URLParseError:
            bad += 1
            continue
        url_rows.append(extract_url_features(p))
        page_rows.append(_page_features_from_row(row, p.domain_label))
        groups.append(p.registered_domain)
        keep_idx.append(idx)
    report["unparseable_urls"] = bad

    kept = df.loc[keep_idx]
    y = (kept["label"].values != LEGIT_LABEL_VALUE).astype(int)
    X_url = pd.DataFrame(url_rows, index=kept.index)
    X_page = pd.DataFrame(page_rows, index=kept.index)
    report["n_after_cleaning"] = int(len(kept))
    report["n_groups"] = int(len(set(groups)))
    report["phishing_ratio"] = round(float(y.mean()), 4)
    if verbose:
        print(f"[ön işleme] {n0:,} -> {len(kept):,} satır, {report['n_groups']:,} farklı alan adı, "
              f"phishing oranı={report['phishing_ratio']}")
    return PreparedData(X_url=X_url.reset_index(drop=True), X_page=X_page.reset_index(drop=True),
                        y=y, groups=np.array(groups), urls=kept["URL"].reset_index(drop=True),
                        report=report)


def group_split(y: np.ndarray, groups: np.ndarray, test_size: float = 0.15,
                val_size: float = 0.15, seed: int = 42) -> Dict[str, np.ndarray]:
    """
    Grup tabanlı bölme: aynı kayıtlı alan adına (ör. *.example.com) ait bütün
    URL'ler YALNIZCA tek bir kümede bulunur. Böylece test, modelin daha önce
    görmediği alan adları üzerinde yapılır (Deney 4).
    """
    idx = np.arange(len(y))
    gss1 = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    trval, test = next(gss1.split(idx, y, groups))
    rel_val = val_size / (1 - test_size)
    gss2 = GroupShuffleSplit(n_splits=1, test_size=rel_val, random_state=seed)
    tr_rel, val_rel = next(gss2.split(trval, y[trval], groups[trval]))
    train, val = trval[tr_rel], trval[val_rel]
    # Güvenlik kontrolü: kümeler arasında ortak alan adı olmamalı
    g_tr, g_val, g_te = set(groups[train]), set(groups[val]), set(groups[test])
    assert not (g_tr & g_te) and not (g_tr & g_val) and not (g_val & g_te), "Grup sızıntısı!"
    return {"train": train, "val": val, "test": test}


def random_split(y: np.ndarray, test_size: float = 0.15, val_size: float = 0.15,
                 seed: int = 42) -> Dict[str, np.ndarray]:
    """Karşılaştırma için klasik rastgele bölme (Deney 4: sızıntının etkisi)."""
    from sklearn.model_selection import train_test_split
    idx = np.arange(len(y))
    trval, test = train_test_split(idx, test_size=test_size, stratify=y, random_state=seed)
    train, val = train_test_split(trval, test_size=val_size / (1 - test_size),
                                  stratify=y[trval], random_state=seed)
    return {"train": train, "val": val, "test": test}
