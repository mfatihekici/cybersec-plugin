# Deney: karakter n-gram vs elle tasarlanmış alan adı özellikleri

Her iki yöntem de yalnızca kayıtlı alan adını görür; grup tabanlı bölme.

| Model | Küme | ROC-AUC | Recall @FPR1% | Recall @FPR5% | FPR @0.5 | Eğitim (s) |
|---|---|---|---|---|---|---|
| CharNgram-LR (alan adı metni) | PhiUSIIL test | 0.8553 | 0.411 | 0.555 | 0.050 | 18.4 |
| DOMAIN özellikleri - LR | PhiUSIIL test | 0.6964 | 0.227 | 0.289 | 0.095 | 0.3 |
| DOMAIN özellikleri - XGBoost | PhiUSIIL test | 0.7234 | 0.181 | 0.291 | 0.081 | 3.5 |
