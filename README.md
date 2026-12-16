# PhishGuard AI

Firefox için yapay zekâ destekli phishing (oltalama) tespit ve önleme sistemi. Bilgisayar Mühendisliği 4. sınıf siber güvenlik dersi projesi.

- Sayfa yüklenmeden **önce** URL analizi, DOM hazır olunca **sayfa içeriği** analizi
- Kara liste + kural tabanlı tespit + makine öğrenmesi (5 algoritma karşılaştırması) birleşimi
- 0–100 risk puanı, renkli seviye, SHAP ile açıklama, ayarlanabilir engelleme
- Tamamen yerel: ücretli API yok, bulut yok, backend yalnızca `127.0.0.1`

> Bu sistem tüm phishing sitelerini tespit edemez. Puan, doğrulama verisiyle ayarlanmış bir **risk skorudur**; gerçek dünyadaki olasılık değildir.

## Klasör yapısı

```
PhishGuard-AI/
├── extension/            Firefox eklentisi (MV3)
│   ├── manifest.json     izinler, CSP, gecko id
│   ├── common.js         ortak yardımcılar (API, tema, renkler)
│   ├── background.js     engelleyici URL analizi, sekme durumu, mesajlaşma
│   ├── content.js        DOM özellikleri (input değerleri OKUNMAZ)
│   ├── popup.*           risk göstergesi, bulgular, yeniden tara
│   ├── warning.*         engelleme / uyarı sayfası
│   ├── dashboard.*       istatistik paneli ve geçmiş
│   ├── settings.*        koruma ayarları, güvenilir siteler
│   ├── style.css         açık/koyu tema
│   └── icons/
├── backend/              FastAPI
│   ├── main.py           uç noktalar + güvenlik ara katmanları
│   ├── config.py         ayarlar (ortam değişkenleri)
│   ├── schemas.py        ORTAK API SÖZLEŞMESİ (Pydantic)
│   ├── feature_extractor.py  ORTAK ÖZELLİK MODÜLÜ (eğitim + canlı)
│   ├── prediction.py     model yükleme ve tahmin
│   ├── risk_engine.py    kurallar + hibrit birleştirme
│   ├── blacklist.py      yerel kara liste
│   ├── explainability.py SHAP
│   ├── database.py       SQLite
│   └── data/             brands.json, blacklist.txt
├── machine_learning/
│   ├── training.ipynb    Google Colab notebook'u
│   ├── download_dataset.py, preprocessing.py, train.py, evaluate.py
│   ├── models/           url_model.joblib, page_model.joblib (eğitim sonrası)
│   └── reports/          grafikler ve eğitim özeti (eğitim sonrası)
├── tests/                pytest + sözleşme testi fixture'ları
├── scripts/              run_scenarios.py, import_blacklist.py
├── demo_pages/           kurgusal, işlevsiz demo sayfaları
├── docs/                 mimari, API sözleşmesi, test planı, ekip planı
├── requirements.txt
├── start.bat             backend'i başlatır
└── start_demo_pages.bat  demo sayfalarını sunar
```

## Kurulum (Windows 11)

Gereksinimler: Python 3.11–3.13 (python.org'dan, "Add to PATH" işaretli), Firefox 142+, Git.

> Projeyi **OneDrive dışında** bir klasöre koymanız önerilir (ör. `C:\projeler\PhishGuard-AI`). OneDrive, `.venv` içindeki binlerce dosyayı senkronize etmeye çalışır ve SQLite dosyasını kilitleyebilir.

```bat
cd C:\projeler\PhishGuard-AI
start.bat
```
İlk çalıştırmada `.venv` oluşturulur ve bağımlılıklar kurulur. Beklenen çıktı:
```
[baslat] http://127.0.0.1:8000  (API belgeleri: http://127.0.0.1:8000/docs)
INFO ... PhishGuard AI hazır | modeller: ['url', 'page'] | kara liste kaydı: 3
```
Model henüz eğitilmediyse uyarı görürsünüz ve backend yalnızca kural + kara liste ile çalışır.

Kontrol (ikinci bir terminalde):
```bat
curl http://127.0.0.1:8000/health
```
Beklenen: `{"status":"ok", ..., "models":{"url":true,"page":true}, "blacklist_entries":3}`

## Model eğitimi

**Seçenek A – Google Colab (önerilen):** `machine_learning/training.ipynb` dosyasını Colab'da açın, hücreleri sırayla çalıştırın. Son hücre `phishguard_models_reports.zip` indirir; içindeki `machine_learning/models` ve `machine_learning/reports` klasörlerini projenize kopyalayın.

**Seçenek B – Yerel:**
```bat
.venv\Scripts\activate
python -m machine_learning.download_dataset
python -m machine_learning.train
```
`--fast` ile birkaç dakikalık deneme eğitimi yapılabilir (sonuçlar rapora konmaz).

Çıktılar: `machine_learning/reports/training_summary.md` (tüm metrik tabloları), `*_roc.png`, `*_confusion.png`, `*_comparison.png`, `*_feature_importance.png`, `*_shap_importance.png`, `*_calibration.png`, `*_thresholds.png`, `eda_report.json`.

## Eklentiyi yükleme

1. Firefox'ta adres çubuğuna `about:debugging#/runtime/this-firefox` yazın.
2. **Geçici Eklenti Yükle…** → `extension/manifest.json` dosyasını seçin.
3. Ayarlar sayfası "Site erişim izni gerekli" derse **İzin ver**'e tıklayın.
4. Araç çubuğundaki kalkan simgesine tıklayın: "Backend bağlı" görmelisiniz.

Geçici eklentiler Firefox kapanınca kaldırılır; her oturumda 2. adımı tekrarlayın. Kod değişikliğinden sonra about:debugging'de **Yeniden yükle**'ye basın.

### Brave / Chrome / Edge (Chromium MV3)

```bat
.venv\Scripts\python.exe -m scripts.build_chromium_extension
```
1. Tarayıcıda `brave://extensions` (veya `chrome://extensions`) adresini açın ve sağ üstten **Geliştirici modu**nu etkinleştirin.
2. **Paketlenmemiş öğe yükle** → oluşturulan `extension_chromium/` klasörünü seçin.
3. Chromium MV3 engelleyici `webRequestBlocking` desteklemediğinden yüksek riskli sitelerde engelleme, sekmenin anında uyarı sayfasına yönlendirilmesiyle yapılır. `extension/` içinde kod değişikliği yapıldığında yukarıdaki betiği yeniden çalıştırın.

## Demo

```bat
start_demo_pages.bat
```
Firefox'ta `http://kutuphane.localhost:8080/index.html` adresini açın. Firefox `*.localhost` adlarını otomatik olarak 127.0.0.1'e çözer, hosts dosyası ayarı gerekmez. Tüm sayfalar kurgusaldır, formlar hiçbir veri göndermez.

## Testler

```bat
.venv\Scripts\activate
python -m pytest tests -v
```
Beklenen: `102 passed` (Node.js ve `tests/js` içinde `npm install` yoksa 1 test atlanır). Testler internete veya gerçek veri setine ihtiyaç duymaz; model gerektiren testler küçük, yapay bir veriyle eğitilen geçici modelleri kullanır.

Senaryo testleri (backend çalışırken):
```bat
python -m scripts.run_scenarios --out docs\senaryo_sonuclari.md
```

## Gerçek dünya iyileştirmeleri (v0.2) - önerilen sıra

Model eğitimi EN SONA bırakılır; çünkü gerçek dünya test seti birkaç gün içinde birikir.

**1. Feed toplamaya hemen başlayın (3-4 gün, günde 2 kez):**
```bat
collect_feeds.bat
```
Bu yalnızca OpenPhish ve phishunt'ın URL listelerini (düz metin) indirir; sitelere bağlanmaz. Otomatik çalıştırmak için Windows **Görev Zamanlayıcı** > Temel Görev Oluştur > Günlük, her 12 saatte bir tekrarla > Program: `collect_feeds.bat` (Başlangıç klasörü: proje klasörü). Durum: `python -m scripts.collect_feeds --stats`

**2. Popülerlik listesi:** `backend/data/tranco.csv` depoda hazır gelir (indirme tarihi `tranco_meta.json`'da). Güncellemek isterseniz:
```bat
python -m scripts.download_tranco
```
ve backend'i yeniden başlatın. Güncellenen listeyi depoya gönderirseniz ekipteki herkes aynı listeyi kullanır. Popüler alan adlarında yalnızca URL modelinin puanı indirilir; paylaşımlı barındırma servislerinde (`backend/data/shared_hosting.txt`) indirim uygulanmaz.

**3. Meşru gerçek dünya setini oluşturun (bir kez, ~10 dk):**
```bat
python -m scripts.build_legit_set --top 300 --tail 300
```

**4. Model eğitimi (Colab, en son):** `training.ipynb` → yeni zip ile tüm hücreler. İsteğe bağlı son hücre karakter n-gram deneyini çalıştırır.

**5. Gerçek dünya değerlendirmesi + Deney 3:**
```bat
python -m scripts.evaluate_realworld
```
Çıktı: `machine_learning/reports/realworld_eval.md` (kural / kara liste / ML / ML+itibar / hibrit karşılaştırması, popüler ve az bilinen siteler ayrı, eşik tablosu).

**Uyarı mantığı:** Kesin kanıt (kara liste, marka taklidi, homograf, alt alan adında marka, başka alan adına gönderilen parola/kart formu, çok yeni alan adı) yoksa URL aşamasında engelleme yapılmaz ve uyarı **yalnızca parola, kart veya kimlik isteyen sayfalarda** gösterilir. Ayarlardan kapatılabilir.

**Alan adı yaşı (isteğe bağlı, varsayılan kapalı):** Ayarlar > "Yeni kaydedilmiş alan adlarını kontrol et". Açıkken yalnızca hassas alan isteyen ve popüler olmayan sitelerde kayıtlı alan adı rdap.org'a sorulur.

## v0.3 yenilikleri

| Özellik | Nerede | Not |
|---|---|---|
| **Karakter n-gram URL modeli** | `train.py`, depodaki `url_model.joblib` | Alan adını 2-5 harflik parçalara böler. Grup bölmeli testte ROC-AUC 0,852 (elle tasarlanmış özelliklerle 0,695). Popüler platform alan adları (google.com, firebaseapp.com…) URL modeli eğitiminden çıkarılır; ayrıntı `docs/01` bölüm 1.7 |
| **Sonradan açılan formlar / SPA** | `content.js` | Giriş modalı veya sayfa yenilenmeden değişen adres yeniden analiz edilir (sayfa başına en fazla 5 kez) |
| **Anlık koruma** | `content.js` | Riskli sayfada parola/kart alanına tıklanınca uyarı; başka alan adına giden hassas form ilk gönderimde durdurulur, ikinci gönderimde geçer. Değerler asla okunmaz |
| **Sağ tık → "PhishGuard AI ile bağlantıyı tara"** | `background.js`, `scan.html` | Bağlantı açılmadan yalnızca adres analiz edilir |
| **Güvenilir siteye ekle / Phishing bildir** | popup, uyarı sayfası, `POST /feedback` | Bildirilen adresler `backend/data/blacklist_user.txt`'e eklenir |
| **Feed'den otomatik kara liste** | `collect_feeds` | Son 7 günün adresleri `blacklist_feed.txt`'e yazılır; çalışan backend 5 sn içinde kendisi yükler |
| **Panel filtre, arama, CSV** | `dashboard.html` | CSV Türkçe Excel için `;` ayırıcılı |
| **Meşru giriş sayfası testi** | `build_login_set`, `evaluate_login_pages` | Sayfa modelinin gerçek yanlış alarm oranı (aşağıda) |
| **Chromium/Brave/Edge desteği** | `scripts/build_chromium_extension.py` | Berkay'ın katkısı; ayrıntılar yukarıda |

### Sayfa modeli yanlış alarm testi (Node.js gerekir)

Sayfa modeli PhiUSIIL'de F1 ≈ 0,99 veriyor, ancak o veri setindeki meşru sayfalar yalnızca ana sayfalar. Gerçek giriş sayfalarında ölçmek için:
```bat
cd tests\js && npm install && cd ..\..
python -m scripts.build_login_set
python -m scripts.evaluate_login_pages
```
Sayfa özellikleri eklentinin GERÇEK `content.js`'i ile çıkarılır. Sonuç: `machine_learning/reports/login_pages_eval.md`.

## Gerçek phishing adreslerini güvenle test etme

Gerçek phishing sitelerini tarayıcıda **açmayın**. Adres listesini backend'e ziyaret ettirmeden analiz ettirin:
```bat
python -m scripts.check_urls feed.txt --limit 300 --out machine_learning\reports\feed_sonuc.csv
python -m scripts.check_urls --url "http://paypa1-giris.xyz/login"
```
Tek bir adresi `http://127.0.0.1:8000/docs` → `POST /analyze/url` → **Try it out** ile de deneyebilirsiniz.

## Kara liste

`backend/data/blacklist.txt` kurgusal test girdileri içerir. Gerçek bir feed eklemek için dosyayı elle indirip (ör. OpenPhish topluluk feed'i, PhishTank CSV) içe aktarın:
```bat
python -m scripts.import_blacklist indirilen_feed.txt
```
Ardından backend'i yeniden başlatın. Backend çalışma sırasında internetten liste indirmez.

## Güvenlik ve gizlilik

- Eklenti input değerlerini, çerezleri ve oturum bilgilerini **okumaz**. Backend'e yalnızca sayısal özellikler, alan adları ve e-posta/rakamları maskelenmiş sayfa başlığı gönderilir.
- Geçmişte yalnızca host saklanır; tam URL, yol ve sorgu parametreleri saklanmaz.
- Backend URL ziyaret etmez (SSRF yok), yalnızca 127.0.0.1'e bağlanır, Host ve Origin başlıklarını denetler, yalnızca `moz-extension://` kökenine CORS izni verir.
- Firefox'un yerleşik korumaları devre dışı bırakılmaz.

## Belgeler

- `docs/01_uygulanabilirlik_ve_mimari.md`: Firefox kısıtları, veri seti özellik analizi, mimari, tasarım kararları
- `docs/02_api_sozlesmesi.md`: ortak API ve özellik şeması
- `docs/03_test_plani.md`: otomatik, senaryo ve manuel testler; deney durumu
- `docs/04_ekip_ve_zaman_plani.md`: görev dağılımı, Git stratejisi, 10 günlük plan

## Veri seti atfı

Prasad, A., & Chandra, S. (2024). PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning. *Computers & Security*, 136, 103545. Veri seti: UCI Machine Learning Repository, CC BY 4.0.
