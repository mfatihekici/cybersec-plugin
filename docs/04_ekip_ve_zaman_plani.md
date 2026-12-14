# 4. Görev dağılımı, Git stratejisi ve 10 günlük plan

## 4.1 Mevcut durum (1. gün sonu)

Tamamlanan ve test edilen: ortak özellik modülü, eğitim hattı (sentetik veriyle uçtan uca doğrulandı), 9 uç noktalı backend, eklentinin tüm sayfaları (popup, uyarı, ayarlar, panel), demo sayfaları, 71 otomatik test, senaryo betiği, Colab notebook'u.

**Henüz yapılmayan:** gerçek veriyle eğitim ve sonuçlar, Deney 3/5/7, tarayıcıda uçtan uca deneme, rapor ve sunum. Raporda hiçbir metrik, gerçek eğitim çalıştırılmadan yazılmamalıdır.

## 4.2 Görev dağılımı

| Üye | Sorumluluk | Sahip olduğu dosyalar | İlk iş |
|---|---|---|---|
| **1 – ML** | Veri seti, EDA, model karşılaştırma, kalibrasyon, Deney 1/2/4/6 | `machine_learning/*`, `training.ipynb` | Colab'da tam eğitimi çalıştırmak, EDA artefakt sonucunu ekiple paylaşmak |
| **2 – Eklenti** | WebExtensions, URL/DOM analizi, engelleme akışı | `extension/background.js`, `content.js`, `manifest.json` | Eklentiyi about:debugging ile yükleyip 14 senaryoyu tarayıcıda denemek |
| **3 – Backend** | FastAPI, risk motoru, kara liste, SQLite, model entegrasyonu, Deney 3/5 | `backend/*`, `scripts/*` | Gerçek modeli yükleyip `run_scenarios` çalıştırmak, kural ağırlıklarını doğrulamak |
| **4 – UI / Test / Rapor** | Popup, uyarı, panel, ayarlar, güvenlik testleri, rapor, sunum, Deney 7 | `extension/*.html`, `style.css`, `popup.js`, `dashboard.js`, `settings.js`, `warning.js`, `docs/*` | Manuel test listesini (docs/03) uygulayıp ekran görüntüsü toplamak |

**Ortak sözleşme (1. gün donduruldu):** `backend/schemas.py`, `feature_extractor.py` içindeki özellik listeleri ve `docs/02_api_sozlesmesi.md`. Bu sayede:
- Üye 1 modeli eğitirken backend model olmadan (yalnızca kural + kara liste) çalışmaya devam eder,
- Üye 2 ve 4, backend'in gerçek yanıt biçimiyle geliştirme yapar,
- Testler sentetik modelle çalıştığından kimse gerçek modeli beklemez.

## 4.3 Görev bağımlılıkları

```
feature_extractor + schemas (TAMAM) ─┬─► Üye 1: gerçek eğitim ──► modeller ──► Üye 3: entegrasyon ──► Deney 3, 5
                                     ├─► Üye 3: backend (TAMAM, sertleştirme sürüyor)
                                     ├─► Üye 2: eklenti ──► tarayıcı testleri ──► Deney 5 (tarayıcı gecikmesi)
                                     └─► Üye 4: UI ──► manuel testler ──► rapor + sunum ◄── tüm deney sonuçları
```

Kritik yol: **gerçek eğitim → eşikler → senaryo testleri → rapor**. Eğitim 2. günde tamamlanmazsa diğer her şey kayar.

## 4.4 GitHub branch yapısı ve birleştirme stratejisi

- `main`: her zaman çalışan sürüm. Doğrudan push yasak (Settings > Branches > koruma kuralı). Yalnızca `develop`'tan, etiketli sürümlerle birleşir.
- `develop`: entegrasyon dalı. Her gün sonunda çalışır durumda olmalı.
- Özellik dalları: `feature/ml-egitim`, `feature/ext-spa-destegi`, `feature/backend-deney3`, `feature/ui-panel` gibi; `develop`'tan açılır.
- **Pull request kuralları:** en az 1 ekip üyesinin onayı; `python -m pytest tests` geçmeli; sözleşme dosyalarına dokunan PR'lar tüm üyelere bildirilir.
- **Birleştirme:** "Squash and merge" (her özellik `develop`'ta tek, okunur bir commit). Çakışmayı azaltmak için herkes yalnızca kendi dosyalarını düzenler; ortak dosyalar (schemas, feature_extractor) yalnızca PR ile değişir.
- **Sürümler:** 5. gün `v0.1-mvp`, 9. gün `v1.0` etiketi.
- Model dosyaları (`*.joblib`, birkaç MB) depoya eklenebilir; büyükse GitHub Release'e yüklenir. Veri seti depoya **eklenmez**.

İlk kurulum (bir kişi yapar):
```
git init
git add .
git commit -m "Faz 1: mimari, ortak şema, MVP iskeleti"
git branch -M main
git remote add origin https://github.com/KULLANICI/PhishGuard-AI.git
git push -u origin main
git checkout -b develop && git push -u origin develop
```
Diğer üyeler:
```
git clone https://github.com/KULLANICI/PhishGuard-AI.git
git checkout develop
git checkout -b feature/benim-isim
```

## 4.5 10 günlük çalışma planı

| Gün | Faz | Üye 1 (ML) | Üye 2 (Eklenti) | Üye 3 (Backend) | Üye 4 (UI/Test/Rapor) | Gün sonu kontrolü |
|---|---|---|---|---|---|---|
| 1 | 1 | Ortam, notebook'u dene | Ortam, eklentiyi yükle | Ortam, testleri çalıştır | Ortam, belgeleri oku | Herkeste `pytest` geçiyor, eklenti yükleniyor ✅ |
| 2 | 2 | **Tam eğitim**, EDA artefakt kararı | Demo senaryoları tarayıcıda | Gerçek modeli yükle, gecikme ölç | Manuel testler, ekran görüntüleri | `/health` → models true |
| 3 | 3 | Hiperparametre/eşik incelemesi, Deney 4 | SPA desteği (MutationObserver) | Deney 3 betiği (kural/kara liste/hibrit) | Panel ve popup iyileştirmeleri | Senaryo betiği gerçek modelle çalıştı |
| 4 | 4–5 | Deney 2 ve 6 grafikleri | Hızlı geçiş, hata durumları | Kural ağırlıklarını doğrulama verisinde değerlendir | Rapor iskeleti (giriş, yöntem) | Deney 1, 2, 4, 6 sonuçları hazır |
| 5 | 5 | Sonuç tablolarını dondur | **Entegrasyon testi** | **Entegrasyon testi** | **Entegrasyon testi** | `v0.1-mvp` etiketi |
| 6 | 6 | SHAP grafikleri, hata analizi (yanlış pozitif örnekler) | Uyarı sayfası cilası | Deney 5 (API + tarayıcı gecikmesi) | Deney 7 (Firefox koruması) | XAI çıktıları raporda |
| 7 | 7 | Rapor: veri ve model bölümü | Güvenlik testleri | Güvenlik testleri, hata düzeltme | Senaryo sonuç tablosu | Tüm testler geçiyor |
| 8 | 8 | Rapor gözden geçirme | README, kurulum videosu | API belgeleri | **Rapor yazımı** | Rapor taslağı tamam |
| 9 | 8 | Sunum: ML slaytları | Sunum: canlı demo provası | Sunum: mimari | **Sunum taslağı** | `v1.0` etiketi |
| 10 | – | Tampon gün: hata düzeltme, prova | | | | |

Her fazın sonunda: `python -m pytest tests` + `python -m scripts.run_scenarios`. Bir faz çalışmadan sonrakine geçilmez.
