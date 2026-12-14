"""
Gerçek gezinme SAĞLIK KONTROLÜ için meşru adres listesi.

Neden var? PhiUSIIL'deki meşru URL'lerin tamamı "https://www.<alanadı>"
biçimindedir. Test kümesi de aynı dağılımdan geldiği için, modelin gerçek
kullanımdaki adreslere (alt alan adı, derin yol, sorgu parametresi) nasıl
davrandığını göstermez. İlk eğitimde model test kümesinde %99,6 doğruluk
verirken github.com/python/cpython gibi adreslere 100/100 risk vermişti.

Bu liste bilimsel bir test kümesi DEĞİLDİR (küçük ve elle seçilmiştir);
yalnızca "model gerçek gezinmede kullanılabilir mi?" sorusu için alarm
mekanizmasıdır. Sonuç eğitim raporuna yazılır.
"""

LEGIT_REAL_URLS = [
    "https://www.google.com/search?q=hava+durumu+ankara",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOp/edit",
    "https://github.com/python/cpython",
    "https://github.com/pallets/flask/issues/5000",
    "https://stackoverflow.com/questions/231767/what-does-the-yield-keyword-do",
    "https://tr.wikipedia.org/wiki/Ankara",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://outlook.live.com/mail/0/",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://www.linkedin.com/in/ornek-kullanici/",
    "https://x.com/home",
    "https://www.instagram.com/explore/",
    "https://www.amazon.com.tr/s?k=klavye",
    "https://www.hepsiburada.com/laptop-c-98",
    "https://www.trendyol.com/sr?q=mont",
    "https://www.sahibinden.com/kategori/emlak",
    "https://www.turkiye.gov.tr/giris",
    "https://giris.turkiye.gov.tr/Giris/",
    "https://www.garantibbva.com.tr/kredi-kartlari",
    "https://www.isbank.com.tr/bireysel",
    "https://www.ziraatbank.com.tr/tr/bireysel",
    "https://www.akbank.com/tr-tr/sayfalar/default.aspx",
    "https://www.odtu.edu.tr/tr/akademik",
    "https://obs.itu.edu.tr/ogrenci/",
    "https://www.yok.gov.tr/universiteler/universitelerimiz",
    "https://scholar.google.com/scholar?q=phishing+detection",
    "https://arxiv.org/abs/1706.03762",
    "https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://pypi.org/project/fastapi/",
    "https://www.npmjs.com/package/jsdom",
    "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
    "https://colab.research.google.com/drive/1abcDEF",
    "https://www.bbc.com/news/technology",
    "https://www.ntv.com.tr/teknoloji",
    "https://www.netflix.com/browse",
    "https://open.spotify.com/playlist/37i9dQZF1DXcBWIGoYBM5M",
    "https://www.paypal.com/signin",
    "https://appleid.apple.com/sign-in",
    "https://store.steampowered.com/app/730/",
    "https://www.dropbox.com/home",
    "https://web.whatsapp.com/",
    "https://www.reddit.com/r/netsec/",
    "https://news.ycombinator.com/item?id=1",
    "https://www.ptt.gov.tr/kargo-takip",
    "https://www.mgm.gov.tr/tahmin/il-ve-ilceler.aspx?il=Ankara",
    "https://maps.google.com/?q=Kizilay+Ankara",
    "https://www.booking.com/searchresults.tr.html?ss=Antalya",
]
