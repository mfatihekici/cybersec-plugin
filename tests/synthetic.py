"""
YALNIZCA TEST AMAÇLI sentetik veri üreticisi.

PhiUSIIL ile aynı sütun adlarına sahip küçük, yapay bir veri seti üretir.
Amaç eğitim hattının ve backend'in uçtan uca çalıştığını doğrulamaktır.
Bu veriyle elde edilen metrikler HİÇBİR raporda başarı oranı olarak
kullanılmamalıdır.
"""

from __future__ import annotations

import random

import pandas as pd

from machine_learning.preprocessing import PAGE_COLUMN_MAP

WORDS = ["kitap", "haber", "okul", "spor", "muzik", "yemek", "seyahat", "teknoloji",
         "bilim", "sanat", "oyun", "film", "doga", "saglik", "ekonomi", "tarih",
         "harita", "hava", "araba", "moda", "ev", "bahce", "kodlama", "veri"]
TLDS = ["com", "com.tr", "org", "net", "edu.tr", "io"]
BAD_TLDS = ["xyz", "tk", "top", "com", "info", "online"]
KW = ["login", "verify", "secure", "account", "update", "giris", "dogrula"]
BRANDS = ["paypal", "garanti", "amazon", "netflix", "akbank"]


def _legit(rng: random.Random, i: int) -> dict:
    name = rng.choice(WORDS) + rng.choice(WORDS) + str(i % 50 if rng.random() < 0.1 else "")
    url = f"https://www.{name}.{rng.choice(TLDS)}"
    if rng.random() < 0.3:
        url += "/" + rng.choice(WORDS)
    return {"URL": url, "label": 1, "Title": f"{name.title()} - Ana Sayfa",
            "HasPasswordField": int(rng.random() < 0.15), "HasHiddenFields": int(rng.random() < 0.5),
            "HasSubmitButton": int(rng.random() < 0.6), "HasExternalFormSubmit": int(rng.random() < 0.05),
            "NoOfiFrame": rng.randint(0, 3), "NoOfImage": rng.randint(5, 80), "NoOfCSS": rng.randint(1, 10),
            "NoOfJS": rng.randint(3, 30), "NoOfSelfRef": rng.randint(20, 200), "NoOfEmptyRef": rng.randint(0, 5),
            "NoOfExternalRef": rng.randint(0, 40), "HasTitle": 1, "HasFavicon": int(rng.random() < 0.9),
            "HasDescription": int(rng.random() < 0.8), "HasCopyrightInfo": int(rng.random() < 0.8),
            "HasSocialNet": int(rng.random() < 0.7), "Bank": int(rng.random() < 0.05),
            "Pay": int(rng.random() < 0.2), "Crypto": int(rng.random() < 0.02)}


def _phish(rng: random.Random, i: int) -> dict:
    brand = rng.choice(BRANDS)
    style = rng.random()
    if style < 0.25:
        host = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    elif style < 0.5:
        host = f"{brand}.{rng.choice(KW)}-{rng.choice(WORDS)}{i % 97}.{rng.choice(BAD_TLDS)}"
    elif style < 0.75:
        host = f"{brand.replace('a', '4', 1)}-{rng.choice(KW)}.{rng.choice(BAD_TLDS)}"
    else:
        host = f"{rng.choice(WORDS)}{rng.randint(10, 9999)}.{rng.choice(BAD_TLDS)}"
    scheme = "https" if rng.random() < 0.6 else "http"
    path = "/" + "/".join(rng.choice(KW + WORDS) for _ in range(rng.randint(0, 3)))
    url = f"{scheme}://{host}{path}" + (f"?id={rng.randint(1, 99999)}" if rng.random() < 0.4 else "")
    return {"URL": url, "label": 0, "Title": rng.choice([f"{brand.title()} Giriş", "", "Hesabınızı doğrulayın"]),
            "HasPasswordField": int(rng.random() < 0.6), "HasHiddenFields": int(rng.random() < 0.6),
            "HasSubmitButton": int(rng.random() < 0.7), "HasExternalFormSubmit": int(rng.random() < 0.3),
            "NoOfiFrame": rng.randint(0, 4), "NoOfImage": rng.randint(0, 15), "NoOfCSS": rng.randint(0, 4),
            "NoOfJS": rng.randint(0, 10), "NoOfSelfRef": rng.randint(0, 30), "NoOfEmptyRef": rng.randint(0, 20),
            "NoOfExternalRef": rng.randint(0, 20), "HasTitle": int(rng.random() < 0.7),
            "HasFavicon": int(rng.random() < 0.4), "HasDescription": int(rng.random() < 0.3),
            "HasCopyrightInfo": int(rng.random() < 0.3), "HasSocialNet": int(rng.random() < 0.2),
            "Bank": int(rng.random() < 0.3), "Pay": int(rng.random() < 0.4), "Crypto": int(rng.random() < 0.1)}


def make_synthetic(n: int = 3000, seed: int = 7, noise: float = 0.04) -> pd.DataFrame:
    rng = random.Random(seed)
    rows = [(_phish if rng.random() < 0.43 else _legit)(rng, i) for i in range(n)]
    for r in rows:  # etiket gürültüsü: model mükemmel olmasın
        if rng.random() < noise:
            r["label"] = 1 - r["label"]
    df = pd.DataFrame(rows)
    # PhiUSIIL'de bulunup bizim kullanmadığımız birkaç sütun (dışlama mantığını test etmek için)
    df["URLSimilarityIndex"] = [100 if l == 1 else rng.uniform(0, 100) for l in df["label"]]
    df["FILENAME"] = [f"{i}.txt" for i in range(len(df))]
    assert set(PAGE_COLUMN_MAP) <= set(df.columns)
    return df
