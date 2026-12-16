# 1. Teknik uygulanabilirlik ve sistem mimarisi

Bu belge projenin başında yapılan uygulanabilirlik değerlendirmesini, verilen tasarım kararlarını ve bunların gerekçelerini içerir. Hocaya "neden böyle yaptınız?" sorusunun cevabı burada.

## 1.1 Sonuç: proje uygulanabilir, ancak 6 kritik noktaya dikkat gerekiyor

| # | Risk | Etki | Alınan önlem |
|---|---|---|---|
| 1 | Veri setinde **canlıda hesaplanamayan** ve **sızıntı yaratan** sütunlar var | Test sonuçları gerçekte olduğundan çok iyi çıkar, canlı sistemde tutmaz | Bu sütunlar kullanılmıyor; URL özellikleri ham URL'den **aynı kodla** yeniden hesaplanıyor |
| 2 | Meşru URL'ler ile phishing URL'leri arasında **yapısal artefakt** olabilir (www öneki, yol yokluğu) | Model "www yoksa phishing", "yol varsa phishing" öğrenir → gerçek gezinmede çok yanlış alarm | **Doğrulandı:** ilk eğitimde meşru URL'lerin %100'ü `https://www.<alanadı>` çıktı ve model github.com/… gibi adreslere 100/100 verdi. URL modeli artık yalnızca kayıtlı alan adı özelliklerini (DOMAIN grubu) kullanıyor; alt alan adı/yol/HTTPS kural motorunda. Eğitim ve backend açılışında 50 gerçek meşru adresle sağlık kontrolü yapılıyor |
| 3 | Veri setindeki HTML sayımları **ham HTML** üzerinden, eklentininki **canlı DOM** üzerinden | Sayfa modeli dağılım kayması yaşayabilir | Content script `document_end` anında çalışıyor (ham HTML'e en yakın an); URL ve sayfa modelleri ayrı; Deney 2 katkıyı ölçüyor |
| 4 | Firefox MV3'te site izinleri kurulumda verilmeyebilir; varsayılan CSP yerel HTTP isteklerini etkileyebilir | Eklenti sessizce çalışmaz | Kurulumda izin kontrolü + "İzin ver" sayfası; manifest'te özel CSP |
| 5 | Colab'da eğitilen `.joblib` dosyası Windows'ta farklı scikit-learn sürümüyle açılamayabilir | Backend modeli yükleyemez | scikit-learn / xgboost / joblib sürümleri `requirements.txt`'te sabit; paket içinde sürüm bilgisi saklanıyor |
| 6 | Proje klasörü **OneDrive** altında (`Masaüstü`) | `.venv` içindeki binlerce dosya senkronize edilir, SQLite dosyası kilitlenebilir | Projeyi OneDrive dışında bir klasöre (ör. `C:\projeler\PhishGuard-AI`) klonlamanız önerilir |

## 1.2 Firefox API kısıtlamaları (Aralık 2026 itibarıyla doğrulandı)

- **Manifest V3 + engelleyici webRequest:** Chrome MV3'te `webRequestBlocking` kaldırıldı, ancak Mozilla Firefox MV3'te engelleyici webRequest'i ve DOM tabanlı arka plan betiklerini (event page) desteklemeye devam ettiğini açıkladı. Bu sayede URL analizi **sayfa yüklenmeden önce** yapılıp istek iptal edilebiliyor (`background.js → onBeforeRequest`).
- **Arka plan = event page, service worker değil:** Firefox MV3 `background.scripts` kullanır. Event page boşta kalınca kapatılabilir; bu yüzden tüm dinleyiciler üst seviyede kayıtlı, sekme durumları `storage.session`'da tutuluyor.
- **Host izinleri:** MV3'te kullanıcı site izinlerini geri alabilir veya kurulumda verilmemiş olabilir. `onInstalled`'da `permissions.contains` ile kontrol edilip gerekirse ayarlar sayfası "İzin ver" düğmesiyle açılıyor (`permissions.request` yalnızca kullanıcı tıklamasıyla çağrılabilir).
- **Content script ağ erişimi:** MV3'te content script'ten yapılan fetch, sayfanın kendi isteği gibi CORS'a tabidir. Bu yüzden content script backend'e doğrudan istek atmaz; veriyi arka plan betiğine mesajla iletir.
- **CSP:** Uzak kaynaktan script yüklenemez (grafik kütüphanesi CDN'den alınamaz). Panel grafikleri saf SVG ile çiziliyor. Varsayılan CSP'deki `upgrade-insecure-requests`, `http://127.0.0.1` isteklerini etkileyebileceği için manifest'te bunu içermeyen kısıtlayıcı bir CSP tanımlandı.
- **Uyarı sayfası:** Engellenen istek `cancel` edilir ve sekme `tabs.update` ile `warning.html`'e yönlendirilir. `redirectUrl` + `web_accessible_resources` yöntemi, sitelerin eklentiyi tespit etmesine izin verdiği için tercih edilmedi.
- **data_collection_permissions:** Firefox 140+ yeni eklentilerde bu anahtarı istiyor. Veri cihazdan çıkmadığı (yalnızca 127.0.0.1) için `"none"` beyan edildi. `web-ext lint`: 0 hata, 0 uyarı.
- **Geçici yükleme:** `about:debugging` ile yüklenen eklenti Firefox kapanınca kaldırılır (her oturumda yeniden yüklenmeli).
- **Firefox'un kendi korumaları:** Eklenti Safe Browsing'i veya başka bir yerleşik korumayı devre dışı bırakmaz. Firefox'un kendi engellediği bir sayfaya istek zaten ulaşmaz (Deney 7'de incelenecek).

### Bilinen sınırlamalar (rapora yazılmalı)

- Tek sayfa uygulamalarında (SPA) `pushState` ile değişen sayfalar otomatik yeniden analiz edilmez. "Yeniden tara" düğmesi var; MutationObserver ile iyileştirme Faz 5'te.
- Sayfa yüklendikten sonra JavaScript ile eklenen giriş formları `document_end` anında görünmeyebilir.
- Backend kapalıyken gezinme engellenmez (tarayıcıyı kilitlememek için), ancak site **güvenli olarak işaretlenmez**; rozet gri "!" olur.
- `file://`, `about:`, `moz-extension://` sayfaları analiz edilmez.

## 1.3 Veri setindeki özelliklerin canlı çıkarılabilirliği

PhiUSIIL: 235.795 URL (134.850 meşru, 100.945 phishing), 54 özellik. **Etiket 1 = meşru, 0 = phishing** (UCI sayfası). Kodda `is_phishing = 1 - label` kullanılır.

| Veri seti sütunu | Kullanım | Canlı eşleşme güveni | Gerekçe |
|---|---|---|---|
| URL | Bütün URL özellikleri buradan **yeniden hesaplanır** | Yüksek (aynı kod) | `feature_extractor.extract_url_features` |
| URLLength, DomainLength, NoOf…InURL, IsHTTPS, IsDomainIP, NoOfSubDomain, TLDLength, ObfuscationRatio… | Kullanılmaz (yerine yeniden hesaplanır) | – | Tanım farklarını önlemek |
| URLSimilarityIndex | **Kullanılmaz** | Yok | Dış "top 10M" listeye göre hesaplanmış; neredeyse etiketi ele veriyor |
| TLDLegitimateProb, URLCharProb, CharContinuationRate | **Kullanılmaz** | Yok | Tüm veri setinin istatistiğinden türetilmiş → sızıntı |
| Title + DomainTitleMatchScore | Title ham metninden `title_domain_match` **aynı fonksiyonla** hesaplanır | Yüksek | Eklenti maskelenmiş başlığı gönderir |
| HasPasswordField, HasHiddenFields, HasSubmitButton, HasExternalFormSubmit | Kullanılır | Yüksek | DOM'da birebir sayılabilir |
| NoOfSelfRef, NoOfEmptyRef, NoOfExternalRef | Kullanılır | Orta | "Harici" tanımı: farklı kayıtlı alan adı (PSL ile backend'de) |
| NoOfImage, NoOfCSS, NoOfJS, NoOfiFrame | Kullanılır | Orta | Ham HTML ≠ canlı DOM; `document_end` ile yaklaşık |
| HasTitle, HasFavicon, HasDescription, HasCopyrightInfo, HasSocialNet | Kullanılır | Orta-yüksek | |
| Bank, Pay, Crypto | Kullanılır | Orta | Anahtar kelime listeleri birebir aynı değil |
| Robots, IsResponsive | **Kullanılmaz** | Yok | robots.txt indirmek SSRF riski; responsive ölçümü render gerektirir |
| LineOfCode, LargestLineLength | **Kullanılmaz** | Düşük | Ham HTML satır yapısı canlı DOM'da yok |
| NoOfURLRedirect, NoOfSelfRedirect, NoOfPopup | Modelde yok, **kural motorunda** sinyal | Düşük | Tanım belirsiz |

Sonuç: URL özellikleri 4 grupta hesaplanır (DOMAIN 14, HOST 14, SCHEME 1, PATH 15). PhiUSIIL'de meşru örneklerin tamamı `https://www.<alanadı>` olduğundan **URL modeli yalnızca DOMAIN grubunu (14 özellik)**, **sayfa modeli** buna ek 21 HTML özelliğini kullanır. Diğer gruplar kural motorunda değerlendirilir.

### İlk eğitimden öğrenilen ders (rapora yazılmalı)

İlk eğitimde (tüm URL grupları dahil) XGBoost test kümesinde %99,63 doğruluk verdi. Aynı model `https://github.com/python/cpython`, `https://tr.wikipedia.org/wiki/Ankara`, `https://www.odtu.edu.tr/tr/akademik` gibi adreslere 100/100 risk verdi. EDA: meşru URL'lerde yol %0, alt alan adı %0, HTTPS %100; phishing'de sırasıyla %28,4, ~%45 ve %48,7. Test kümesi aynı dağılımdan geldiği için bu hatayı **göstermedi**. Bu, "yüksek test doğruluğu ≠ gerçek dünyada kullanılabilirlik" bulgusunun somut örneğidir ve Deney 4'ü (görülmemiş alan adları) tamamlar.

### Beklenti yönetimi

Literatürde bu veri setiyle %99,9 doğruluk raporlanıyor; bunun büyük kısmı `URLSimilarityIndex` gibi sızıntılı sütunlardan geliyor. Bizim sonuçlarımız daha düşük ama **gerçekçi** olacak. Rapor, bu farkı bir zayıflık değil, metodolojik doğruluk olarak sunmalı. Deney 4, rastgele bölme ile grup bölme arasındaki farkı ölçerek bunu sayısal olarak gösterir.

## 1.4 Sistem mimarisi

```
┌──────────────────────── Firefox ─────────────────────────┐
│                                                           │
│  Gezinme ──► background.js (event page)                   │
│               │ 1) webRequest.onBeforeRequest (blocking)  │
│               │    POST /analyze/url  ──────────────┐     │
│               │    block → cancel + warning.html    │     │
│               │                                     │     │
│  content.js ──┤ 2) DOM hazır: sayısal özellikler    │     │
│  (document_end)    runtime.sendMessage              │     │
│               │    POST /analyze/page ─────────────┐│     │
│               │    warn → sayfada uyarı bandı      ││     │
│  popup / dashboard / settings  ── GET /history,    ││     │
│                                   /statistics ...  ││     │
└────────────────────────────────────────────────────┼┼─────┘
                                                     ▼▼  yalnızca 127.0.0.1:8000
┌──────────────────────── FastAPI backend ─────────────────┐
│ Host/Origin denetimi · boyut sınırı · hız sınırı · CORS  │
│                                                          │
│ feature_extractor.py  ◄── (eğitimde de AYNI modül)       │
│        │                                                 │
│        ├─► blacklist.py      (yerel dosya, ağ yok)       │
│        ├─► risk_engine.py    (kurallar + birleştirme)    │
│        ├─► prediction.py     (url_model / page_model)    │
│        │      └─► explainability.py (SHAP)               │
│        └─► database.py       (SQLite: geçmiş + ayarlar)  │
└──────────────────────────────────────────────────────────┘
        ▲
        │ .joblib modeller
┌───────┴──── machine_learning/ (Colab veya yerel) ─────────┐
│ download_dataset → preprocessing (EDA, temizlik, grup      │
│ bölme) → train (5 model, arama, seçim, kalibrasyon,        │
│ eşikler) → evaluate (metrikler, grafikler)                 │
└────────────────────────────────────────────────────────────┘
```

## 1.5 Temel tasarım kararları

1. **İki aşamalı, iki modelli tespit.** URL aşaması (sayfa yüklenmeden önce) yalnızca URL modeliyle; sayfa aşaması URL+HTML modeliyle değerlendirilir. Eksik HTML özelliklerini 0'la doldurmak modeli yanıltacağı için tek model kullanılmadı.
2. **Grup tabanlı bölme.** Aynı kayıtlı alan adının URL'leri yalnızca tek kümede bulunur. Böylece test, görülmemiş alan adları üzerinde yapılır.
3. **Model seçimi Accuracy'ye göre değil.** Doğrulama kümesinde yanlış alarm oranı ≤ %1 iken en yüksek yakalama oranı, tekil tahmin süresi ≤ 10 ms koşuluyla.
4. **Kalibrasyon + "risk skoru".** Seçilen model doğrulama kümesinin yarısında kalibre edilir (isotonic/sigmoid), Brier skoru öncesi/sonrası raporlanır. Kalibrasyon veri setindeki sınıf oranına (%43 phishing) göredir; gerçek internette phishing oranı çok daha düşük olduğundan arayüzde **olasılık değil risk skoru** ifadesi kullanılır.
5. **Veriyle belirlenen eşikler.** Doğrulama kümesinin diğer yarısında: şüpheli = phishing'lerin %95'ini yakalayan eşik, yüksek = FPR ≤ %1, kritik = FPR ≤ %0,2. Model skoru bu eşikler 30/60/80 puana denk gelecek şekilde parçalı doğrusal ölçeklenir; böylece arayüzdeki 0-29 / 30-59 / 60-79 / 80-100 bantları korunur ama sınırları veri belirler.
6. **Hibrit birleştirme.** Güvenilir liste → 0; kara liste → 100; aksi halde `final = 100·(1 − (1 − ML)·(1 − 0,9·Kural))`. Model yüklenemezse yalnızca kural puanı kullanılır (üst sınır 90) ve yanıtta açıkça belirtilir.
7. **HTTPS ve marka adı tek başına karar vermez.** HTTPS hiçbir "güvenli" puanı kazandırmaz. Yalnızca marka adı geçmesi (ör. `paypal-destek.com`) kural puanını 18'e çıkarır, bu da "düşük risk" bandındadır (bkz. `tests/test_risk_engine.py`).
8. **Gizlilik.** Content script hiçbir input değerini, çerezi veya oturum bilgisini okumaz. Backend'e yalnızca sayılar, bayraklar, alan adları ve e-posta/rakamları maskelenmiş sayfa başlığı gider. Şema `extra="forbid"` olduğundan fazladan alan reddedilir. Veri tabanında tam URL, yol ve sorgu parametreleri tutulmaz.
9. **SSRF yok.** Backend hiçbir URL'yi ziyaret etmez, DNS sorgusu yapmaz; PSL bile pakete gömülü kopyadan okunur.
10. **Yerel erişim güvenliği.** Backend yalnızca 127.0.0.1'e bağlanır. Host başlığı denetimi DNS rebinding'i, Origin denetimi ise kötü niyetli bir web sitesinin tarayıcı üzerinden API'ye erişmesini engeller. CORS yalnızca `moz-extension://` köklerine açıktır.

## 1.6 Gerçek dünya için yapılan iyileştirmeler (v0.2)

İkinci eğitimden sonra (artefaktlar temizlenince) URL modeli dürüst ama zayıf çıktı: ROC-AUC ≈ 0,81, phishing'lerin ~%60'ı. "Şüpheli" eşiği recall %95'e göre seçildiği için 0,175'e düştü ve 50 tanıdık meşru sitenin 36'sı sarı göründü. Yapılan değişiklikler ve gerekçeleri:

| Değişiklik | Gerekçe |
|---|---|
| Eşikler yanlış alarm oranına göre seçiliyor (şüpheli FPR ≤ %5, yüksek ≤ %1, kritik ≤ %0,2) | Uyarı bandının yanlış alarm oranı sınırsız olursa kullanıcı uyarıları görmezden gelir |
| Sağlık kontrolü sarı oranını da ölçüyor (> %25 → UYARI) | İlk kontrol yalnızca "yüksek"e bakıyordu, sarı enflasyonunu kaçırdı |
| Artefakt toleransı %1 → %5 | Meşru alt alan adı oranı %2,9 çıkınca HOST grubu modele girdi; `login.microsoftonline.com` yüksek risk aldı |
| Kopya/sabit özellik ayıklama (\|r\| > 0,95, yalnız eğitim kümesinde) | Doğrusal modelde ters işaretli, anlamsız açıklamalar ("host uzunluğu ▲, alan adı uzunluğu ▼") |
| Kalibrasyon: sigmoid ve isotonic denenir, Brier'i düşük olan seçilir | Isotonic basamaklı çıktı veriyordu (farklı siteler birebir aynı puan) |
| Tranco popülerlik sinyali (yalnız ML puanına çarpan; paylaşımlı barındırma hariç) | Yazım tabanlı model popüler sitelerde güvenilmez; popüler alan adının phishing için yeni açılmış olması çok düşük olasılık |
| Kesin kanıt yoksa yalnızca parola/kart/kimlik isteyen sayfalarda uyarı | Phishing'in zarar verdiği an bu alanlara bilgi girildiği an; yanlış alarm yorgunluğu önlenir |
| Kart/kimlik alanı tespiti (yalnız öznitelikten, değer okunmaz) + "kart bilgisi başka alan adına" kuralı | Parola istemeyen ödeme dolandırıcılıkları (sahte kargo/gümrük ücreti) |
| Alan adı yaşı (RDAP), isteğe bağlı, varsayılan kapalı | Güçlü sinyal ama üçüncü tarafa alan adı iletir; yalnız hassas alanlı ve popüler olmayan sitelerde |
| Açıklamalarda ortalama değer, küçük katkılar gizli | "Nokta sayısı: 1 ▲ RİSK" gibi bağlamsız satırlar |
| Gerçek dünya test seti (feed + Tranco derin bağlantıları) | PhiUSIIL testi gerçek gezinmeyi temsil etmiyor (bkz. 1.3) |

Bu karar zinciri raporda "yöntem" bölümünün bir parçası olarak anlatılabilir: her değişiklik ölçülen bir soruna karşılık geliyor.

## 1.7 Üçüncü eğitim: karakter n-gram ve platform alan adları (v0.3)

**Bulgu:** PhiUSIIL'de google.com'a ait 782 URL'nin **tamamı** phishing etiketlidir, meşru tek bir örnek yoktur. Bunlar Google Forms/Sites üzerinde barındırılan sayfalardır. Aynı durum firebaseapp.com (5.594), web.app (5.718), repl.co, ipfs.io, workers.dev, github.io, weebly, wixsite için de geçerlidir. Bu etiketler alan adına değil, platformda barındırılan **içeriğe** aittir.

**Etkisi:** Alan adı metnine bakan karakter n-gram modeli bunu ezberledi. İlk n-gram eğitiminde PhiUSIIL testinde en iyi model olmasına rağmen (ROC-AUC 0,866) google.com araması, Gmail, Google Docs ve GitHub gibi adreslere 0,95-0,99 risk verdi. Sağlık kontrolü bunu yakaladı (50 meşru adresin 8'i yüksek) ve backend modeli reddederdi.

**Çözüm:** URL modelinin eğitiminden paylaşımlı barındırma listesindeki ve Tranco ilk 10.000'deki alan adlarının satırları çıkarıldı (34.735 satır, %90,1'i phishing). Sayfa modeli bu satırlarla eğitilmeye devam eder; orada etiket sayfa içeriğiyle uyumludur. Canlıda bu platformlardaki phishing'i URL modeli değil, sayfa analizi ve kurallar yakalar. Örneğin `sites.google.com/view/...` URL aşamasında düşük risk alır.

**Sonuç (grup bölme, platform satırları hariç test kümesi):**

| URL modeli | ROC-AUC | Recall @ FPR %1 (doğrulama) | Sağlık kontrolü (50 meşru) |
|---|---|---|---|
| XGBoost (elle tasarlanmış alan adı özellikleri) | 0,695 | 0,241 | - |
| **CharNgram-LR (seçilen)** | **0,852** | **0,380** | 0 yüksek, 2 şüpheli → OK |

Deney 4 (aynı model): rastgele bölmede ROC-AUC 0,900, grup bölmede 0,845. Görülmemiş alan adlarında performans belirgin biçimde düşüyor; rastgele bölme sonuçları iyimser.

Not: Elle tasarlanmış modellerin bu tablodaki ROC-AUC'si (0,695), önceki eğitimden (0,723) düşük. Sebep, platform satırları çıkarıldığı için test kümesinin değişmesi; iki sayı doğrudan karşılaştırılamaz.
