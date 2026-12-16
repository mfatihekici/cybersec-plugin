# 3. Test planı

Gerçek zararlı sitelere **hiçbir aşamada** bağlanılmaz. Demo sayfaları kurgusaldır (NovaBank kurgusal bir markadır), formları işlevsizdir ve veri toplamaz. Yerel demo sayfaları, gerçek veri setindeki bağımsız test kümesi değerlendirmesinin yerine geçmez; ikisi ayrı raporlanır.

## 3.1 Otomatik testler (pytest)

```
python -m pytest tests -v
```

| Dosya | Kapsam |
|---|---|
| `test_features.py` | Özellik sırası, www/kök yol normalizasyonu, PSL (co.uk, com.tr), çevrimdışı PSL, IP (IPv4/IPv6/tamsayı), punycode/homograf, marka benzerliği, resmi alan adı, başlık uyumu, sayfa özellikleri, hız |
| `test_risk_engine.py` | Ölçekleme bağlantı noktaları ve monotonluk, seviye bantları, ayar→eylem, birleştirme, "HTTPS tek başına güvenli değil", "marka adı tek başına karar vermez", güvenilir liste |
| `test_prediction.py` | Sızıntılı sütunların dışlanması, etiket eşlemesi, grup bölmede sızıntı olmaması, yol özelliği kararı, eşik monotonluğu, metrik tanımları, model yükleme/tahmin/SHAP, eksik model |
| `test_v03_features.py` | Geri bildirim uç noktası, kullanıcı kara listesi, kara listenin kendiliğinden yenilenmesi, n-gram modelinin eğitimden yüklemeye kadar akışı, açıklama filtresi, content.js dinamik form ve gönderim koruması (jsdom) |
| `test_api.py` | 9 uç nokta, önbellek, geçersiz istekler, gizlilik (kullanıcı verisi alanı reddi, geçmişte sorgu/yol olmaması), 413, Origin 403, CORS, Host başlığı, kara liste, ayarların etkisi, yalnız-kural modu, hız sınırı, 100 ardışık istek, **content.js sözleşme testi** |

Model gerektiren testler `tests/synthetic.py` ile üretilen **yapay** veriyle eğitilen geçici modelleri kullanır. Bu modellerin metrikleri raporda kullanılmaz.

Sözleşme testi: `tests/fixtures/demo_page_features.json`, gerçek `extension/content.js`'in demo sayfalarında jsdom ile ürettiği çıktıdır. Yeniden üretmek için:
```
cd tests/js && npm install && cd ../..
node tests/js/content_harness.js demo_pages/novabank-login.html http://novabank-dogrulama.localhost:8080/novabank-login.html
```

## 3.2 Senaryo testleri (Bölüm 12)

```
start.bat                                   (1. terminal: backend)
python -m scripts.run_scenarios --out docs/senaryo_sonuclari.md   (2. terminal)
```

Betik her senaryo için beklenen seviye, gerçekleşen seviye/puan/eylem ve BAŞARILI/BAŞARISIZ yazar. **Sonuçları ancak gerçek veriyle eğitilmiş modeller yüklüyken rapora alın** (`/health` → `models`).

| # | Senaryo | Nasıl test edilir | Beklenen |
|---|---|---|---|
| 1 | Normal internet sitesi | demo `normal.html` | Düşük |
| 2 | Uzun ve karmaşık URL | meşru sitede uzun sorgu | Düşük/şüpheli (engelleme yok) |
| 3 | Şüpheli alt alan adı | `novabank.hesap-guvenlik-giris.localhost` | Yüksek/kritik |
| 4 | IP adresi içeren URL | `127.0.0.1:8080/novabank-login.html` | En az şüpheli |
| 5 | Marka benzerliği | `n0vabank.localhost` | Yüksek/kritik |
| 6 | Şüpheli giriş formu | `novabank-dogrulama.localhost` | Yüksek/kritik |
| 7 | Farklı alan adına form | `kargo-takip.localhost/external-form.html` | En az şüpheli |
| 8 | HTTPS ama riskli | API: `https://novabank.giris-dogrulama-merkezi.xyz/...` | En az şüpheli |
| 9 | Kara listede olmayan test adresi | `yeni-kampanya.localhost` | En az şüpheli |
| 10 | Yanlış pozitif kontrolü | `novabank.localhost/legit-login.html` | Düşük/şüpheli |
| 10b | Parola yok, kart isteyen sahte ödeme | `kargo-gumruk-odeme.localhost/kart-odeme.html` | En az şüpheli, uyarı |
| 11 | Backend bağlantısı kesik | Manuel (aşağıda) | Gri "!" rozet, "güvenli" yazmaz |
| 12 | Geçersiz API isteği | betik + pytest | 422 |
| 13 | Çok sayıda istek | betik (100 ardışık) + pytest (hız sınırı) | 200 veya kontrollü 429 |
| 14 | Hızlı sayfa geçişi | Manuel (aşağıda) | Eski sonuç yeni sekme durumunu ezmez |

Not: Demo sayfaları `:8080` portundan ve HTTP ile sunulduğu için her senaryoda "standart dışı port" ve "şifresiz bağlantı" bulguları da görünür. Bu, demo ortamının bir yan etkisidir ve raporda belirtilmelidir.

**Çalışma ortamındaki ilk deneme (model YOK, yalnızca kural + kara liste):** 14 senaryonun 13'ü beklenen sonucu verdi. "Görünmez iframe" senaryosu düşük risk (18) çıktı: kurallar görünmez iframe'i tek başına güçlü bir sinyal saymıyor. Bu, modelle tekrar ölçülmeli; beklenti sonuca uydurulmamalıdır.

**Chrome'da otomatik doğrulama (v0.3, çalışma ortamında Playwright ile):** Chromium paketi gerçek Chrome'a yüklendi. Marka taklidi sayfası uyarı sayfasına yönlendirildi (96/100). Normal sayfa düşük riskle açık kaldı. Riskli sayfada parola alanına tıklayınca uyarı bandı çıktı; başka alan adına giden form ilk gönderimde durduruldu, ikincide geçti. Sonradan eklenen parola formu yeniden analiz edildi. Bağlantı tarama penceresi, panel filtresi, CSV indirme ve ayarlar sayfası JS hatası vermedi. Firefox bu ortamda yok; Firefox'ta manuel deneme gerekli.

## 3.3 Manuel tarayıcı testleri

1. **Backend kesintisi:** Backend'i durdurun (Ctrl+C) → yeni bir siteye gidin → rozet gri "!" olmalı, popup "Bu site GÜVENLİ olarak işaretlenmedi" demeli, panel "Backend'e ulaşılamadı" göstermeli. Backend'i yeniden başlatıp "Yeniden tara"ya basın.
2. **Hızlı geçiş:** İki riskli demo bağlantısını ve normal sayfayı 1 saniye içinde art arda açın; son sayfanın rozeti doğru olmalı (her istek `visit_id` ile eşleştirilir, eski yanıtlar yok sayılır).
3. **Uyarı sayfası:** "Güvenli sayfaya dön" önceki sayfaya dönmeli; "Riski anlıyorum" iki tıklamayla siteye 30 dk geçiş izni vermeli.
4. **Ayarlar:** Otomatik engellemeyi kapatın → yüksek riskli sayfa engellenmemeli, bant gösterilmeli. Güvenilir listeye ekleyin → puan 0.
5. **Gizlilik:** Demo giriş formuna değer yazın, ardından `backend/data/phishguard.db` içinde ve ağ isteklerinde (F12 > Ağ) bu değerlerin bulunmadığını gösterin.
6. **Sağ tık tarama:** Demo dizinindeki bir bağlantıya sağ tıklayıp "PhishGuard AI ile bağlantıyı tara" → küçük pencerede sonuç.
7. **Geri bildirim:** Popup'ta "Phishing olarak bildir" (iki tıklama) → sayfayı yenileyince kara liste eşleşmesi; "Güvenilir siteye ekle" → puan 0.
8. **Anlık koruma:** Ayarlardan otomatik engellemeyi kapatıp `novabank-dogrulama.localhost` demo sayfasını açın; parola alanına tıklayınca bant çıkmalı, "Giriş"e basınca gönderim durdurulmalı.
9. **İzin:** about:addons > PhishGuard AI > İzinler'den site erişimini kapatın → ayarlar sayfasında uyarı ve "İzin ver" düğmesi görünmeli.

## 3.4 Akademik deneyler (Bölüm 13) - durum

| Deney | Nerede | Durum |
|---|---|---|
| 1 Algoritma karşılaştırması | `train.py` → `*_comparison.png`, `training_summary.md` | Kod hazır, gerçek veriyle çalıştırılacak |
| 2 URL vs URL+HTML | `url_*` ve `page_*` raporları aynı test kümesinde | Kod hazır |
| 3 Kural / kara liste / ML / itibar / hibrit | `scripts/evaluate_realworld.py` (zamansal kara liste bölmesi) | Kod hazır; feed ve meşru set toplanınca çalıştırılacak |
| 4 Görülmemiş alan adları | grup bölme + `experiment_split` (rastgele vs grup) | Kod hazır |
| 5 Gerçek zamanlı gecikme | API `duration_ms` + tarayıcı ölçümü | Faz 7 |
| 6 Eşiklerin etkisi | `*_thresholds.png` (PhiUSIIL) + `realworld_eval.md` eşik tablosu (gerçek dünya) | Kod hazır |
| Ek: karakter n-gram | `machine_learning/experiment_char_ngram.py` | PhiUSIIL'de yapıldı: ROC-AUC 0,855 vs 0,723. Gerçek dünya setinde tekrarlanacak; `train.py`'de aday model |
| Ek: sayfa modeli yanlış alarmı | `scripts/evaluate_login_pages.py` | Kod hazır; giriş sayfası seti toplanınca çalıştırılacak |
| 7 Firefox korumasıyla karşılaştırma | nitel inceleme + demo | Faz 7 |
