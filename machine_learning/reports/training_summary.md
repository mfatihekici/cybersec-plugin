# Eğitim özeti (otomatik üretildi)

- Tarih: 2026-12-16T15:58:58+00:00
- Veri: PhiUSIIL_Phishing_URL_Dataset.csv
- Satır (temizlik sonrası): 235,370
- Farklı kayıtlı alan adı: 175,509
- URL özellik grubu kararları:
  - domain: yalnızca kayıtlı alan adından hesaplanır, her zaman dahil.
  - host: meşru URL'lerin %2.9'inde, phishing'lerin %54.4'inde alt alan adı var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.
  - scheme: meşru URL'lerin %100.0'inde, phishing'lerin %48.7'inde HTTPS var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.
  - path: meşru URL'lerin %0.0'inde, phishing'lerin %28.4'inde yol var/kullanılıyor. Bir sınıfta sabit olduğu için veri seti artefaktı sayıldı; modelden çıkarıldı, kural motorunda kullanılıyor.
- URL modeli eğitiminden çıkarılan platform satırları: 34,735 (%90.1'i phishing; kaynak: paylaşımlı barındırma listesi (56 alan adı) + Tranco ilk 10,000). En çok: web.app (5718), firebaseapp.com (5546), repl.co (3746), ipfs.io (1552), workers.dev (1423), square.site (1187), dweb.link (959), pantheonsite.io (891)
  - Gerekçe: bu alan adlarındaki phishing etiketi platformda barındırılan içeriğe aittir, alan adına değil.

## URL modeli

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | Eğitim (s) | Tekil tahmin (ms) |
|---|---|---|---|---|---|---|---|---|---|
| LogisticRegression | 0.7441 | 0.7975 | 0.2739 | 0.4078 | 0.6646 | 0.0330 | 0.7261 | 0.11 | 0.892 |
| DecisionTree | 0.7468 | 0.7954 | 0.2866 | 0.4214 | 0.6671 | 0.0350 | 0.7134 | 0.16 | 0.456 |
| RandomForest | 0.7478 | 0.7967 | 0.2901 | 0.4253 | 0.7009 | 0.0351 | 0.7099 | 9.5 | 12.457 |
| LinearSVM | 0.7426 | 0.7692 | 0.2855 | 0.4165 | 0.6637 | 0.0406 | 0.7145 | 0.53 | 4.657 |
| XGBoost | 0.7479 | 0.7930 | 0.2927 | 0.4275 | 0.6952 | 0.0362 | 0.7073 | 1.43 | 1.442 |
| CharNgram-LR | 0.8145 | 0.7629 | 0.6143 | 0.6806 | 0.8524 | 0.0905 | 0.3857 | 26.73 | 2.895 |

Seçilen: **CharNgram-LR**. Eşikler (doğrulamadan): şüpheli=0.54, yüksek=0.7683, kritik=0.9246.
Kalibrasyon (sigmoid): Brier 0.1350 → 0.1318

**Gerçek gezinme sağlık kontrolü:** 50 elle seçilmiş meşru adresten 0 tanesi yüksek (%0), 2 tanesi en az şüpheli (%4) → **OK**. (Bilimsel metrik değildir; artefakt alarmıdır.)

Ayıklanan kopya/sabit özellikler: `domain_mixed_script` (eğitim kümesinde sabit), `domain_label_length` (domain_length ile |r|=0.974)

Eşiklerde doğrulama tespit oranı: şüpheli %53.6, yüksek %41.0, kritik %30.8

## PAGE modeli

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR | Eğitim (s) | Tekil tahmin (ms) |
|---|---|---|---|---|---|---|---|---|---|
| LogisticRegression | 0.9868 | 0.9784 | 0.9850 | 0.9817 | 0.9988 | 0.0122 | 0.0150 | 0.46 | 0.845 |
| DecisionTree | 0.9891 | 0.9888 | 0.9809 | 0.9848 | 0.9941 | 0.0063 | 0.0191 | 0.81 | 0.577 |
| RandomForest | 0.9928 | 0.9950 | 0.9849 | 0.9899 | 0.9995 | 0.0028 | 0.0151 | 5.95 | 6.205 |
| LinearSVM | 0.9874 | 0.9792 | 0.9859 | 0.9825 | 0.9988 | 0.0118 | 0.0141 | 1.94 | 5.001 |
| XGBoost | 0.9933 | 0.9928 | 0.9887 | 0.9907 | 0.9993 | 0.0040 | 0.0113 | 3.21 | 1.837 |

Seçilen: **XGBoost**. Eşikler (doğrulamadan): şüpheli=0.02, yüksek=0.1014, kritik=0.9832.
Kalibrasyon (sigmoid): Brier 0.0057 → 0.0060

Ayıklanan kopya/sabit özellikler: `domain_mixed_script` (eğitim kümesinde sabit), `domain_label_length` (domain_length ile |r|=0.976), `title_domain_match` (has_title ile |r|=0.968)

Eşiklerde doğrulama tespit oranı: şüpheli %100.0, yüksek %99.8, kritik %98.8

## Deney 4 - Rastgele bölme vs grup bölme (görülmemiş alan adları)

| Bölme | Accuracy | F1 | ROC-AUC | FPR | FNR |
|---|---|---|---|---|---|
| random_split | 0.8473 | 0.7692 | 0.9001 | 0.0951 | 0.2622 |
| group_split | 0.8106 | 0.6598 | 0.8454 | 0.0923 | 0.4063 |
