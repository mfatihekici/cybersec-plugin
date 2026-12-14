# Eğitim özeti (otomatik üretildi)

- Tarih: 2026-12-13T16:26:43+00:00
- Veri: PhiUSIIL_Phishing_URL_Dataset.csv
- Satır (temizlik sonrası): 235,370
- Farklı kayıtlı alan adı: 175,509
- URL özellik grubu kararları:
  - domain: yalnızca kayıtlı alan adından hesaplanır, her zaman dahil.
  - host: meşru URL'lerin %2.9'inde, phishing'lerin %54.4'inde alt alan adı var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.
  - scheme: meşru URL'lerin %100.0'inde, phishing'lerin %48.7'inde HTTPS var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.
  - path: meşru URL'lerin %0.0'inde, phishing'lerin %28.4'inde yol var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.

## URL modeli

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | Eğitim (s) | Tekil tahmin (ms) |
|---|---|---|---|---|---|---|---|---|---|
| LogisticRegression | 0.6812 | 0.5571 | 0.5658 | 0.5614 | 0.6962 | 0.2537 | 0.4342 | 0.34 | 1.679 |
| DecisionTree | 0.7271 | 0.7491 | 0.3654 | 0.4912 | 0.7056 | 0.0690 | 0.6346 | 0.32 | 0.785 |
| RandomForest | 0.7041 | 0.7274 | 0.2866 | 0.4112 | 0.7188 | 0.0606 | 0.7134 | 16.96 | 17.729 |
| LinearSVM | 0.6922 | 0.6345 | 0.3448 | 0.4468 | 0.6959 | 0.1120 | 0.6552 | 1.33 | 6.221 |
| XGBoost | 0.7428 | 0.7657 | 0.4129 | 0.5365 | 0.7269 | 0.0712 | 0.5871 | 1.83 | 1.995 |

Seçilen: **XGBoost**. Eşikler (doğrulamadan): şüpheli=0.6888, yüksek=0.8521, kritik=0.883.
Kalibrasyon (sigmoid): Brier 0.1869 → 0.2248

**Gerçek gezinme sağlık kontrolü:** 50 elle seçilmiş meşru adresten 0 tanesi yüksek (%0), 9 tanesi en az şüpheli (%18) → **OK**. (Bilimsel metrik değildir; artefakt alarmıdır.)

Ayıklanan kopya/sabit özellikler: `domain_mixed_script` (eğitim kümesinde sabit), `domain_label_length` (domain_length ile |r|=0.976)

Eşiklerde doğrulama tespit oranı: şüpheli %16.9, yüksek %9.2, kritik %7.8

## PAGE modeli

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | Eğitim (s) | Tekil tahmin (ms) |
|---|---|---|---|---|---|---|---|---|---|
| LogisticRegression | 0.9868 | 0.9784 | 0.9850 | 0.9817 | 0.9988 | 0.0122 | 0.0150 | 1.47 | 2.04 |
| DecisionTree | 0.9891 | 0.9888 | 0.9809 | 0.9848 | 0.9941 | 0.0063 | 0.0191 | 0.84 | 0.9 |
| RandomForest | 0.9928 | 0.9950 | 0.9849 | 0.9899 | 0.9995 | 0.0028 | 0.0151 | 12.0 | 9.833 |
| LinearSVM | 0.9874 | 0.9792 | 0.9859 | 0.9825 | 0.9988 | 0.0118 | 0.0141 | 2.62 | 6.789 |
| XGBoost | 0.9933 | 0.9928 | 0.9887 | 0.9907 | 0.9993 | 0.0040 | 0.0113 | 6.45 | 2.742 |

Seçilen: **XGBoost**. Eşikler (doğrulamadan): şüpheli=0.02, yüksek=0.1014, kritik=0.9832.
Kalibrasyon (sigmoid): Brier 0.0057 → 0.0060

Ayıklanan kopya/sabit özellikler: `domain_mixed_script` (eğitim kümesinde sabit), `domain_label_length` (domain_length ile |r|=0.976), `title_domain_match` (has_title ile |r|=0.968)

Eşiklerde doğrulama tespit oranı: şüpheli %100.0, yüksek %99.8, kritik %98.8

## Deney 4 - Rastgele bölme vs grup bölme (görülmemiş alan adları)

| Bölme | Accuracy | F1 | ROC-AUC | FPR | FNR |
|---|---|---|---|---|---|
| random_split | 0.7724 | 0.6793 | 0.8125 | 0.0724 | 0.4357 |
| group_split | 0.7428 | 0.5365 | 0.7269 | 0.0712 | 0.5871 |
