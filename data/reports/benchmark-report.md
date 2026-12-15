# QRGuard — Yöntem A / B / C Karşılaştırmalı Ölçüm Raporu

* **Üretim Zamanı (UTC):** 2026-12-09T13:00:12.8094078+00:00
* **Veri Seti:** `/home/user/work/qr/data/models/qrguard-url-model.test.csv`
* **ML Model Artefaktı:** `/home/user/work/qr/data/models/qrguard-url-model.zip`
* **Karar Eşiği:** `30` / 100
* **Örnek Dağılımı:** 118 toplam (73 zararlı, 45 zararsız)

## 1. Yöntem Karşılaştırma Özeti

| Yöntem | Durum | Accuracy | Precision | Recall | F1 | FPR | Ort. Süre (ms) | P95 Süre (ms) | Kanıt Kapsamı | Doğrulanmış Açıklama |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Method A | Aktif | 100.00 % | 100.00 % | 100.00 % | 100.00 % | 0.00 % | 0.004 | 0.014 | 100.00 % | 100.00 % |
| Method B | Aktif | 98.31 % | 100.00 % | 97.26 % | 98.61 % | 0.00 % | 0.082 | 0.118 | 100.00 % | 100.00 % |
| Method C | Aktif | 100.00 % | 100.00 % | 100.00 % | 100.00 % | 0.00 % | 0.006 | 0.018 | 100.00 % | 100.00 % |

## 2. Karışıklık Matrisi (TP / TN / FP / FN)

| Yöntem | TP | TN | FP | FN |
|---|---:|---:|---:|---:|
| Method A | 73 | 45 | 0 | 0 |
| Method B | 71 | 45 | 0 | 2 |
| Method C | 73 | 45 | 0 | 0 |

## 3. Hatalı Sınıflandırılan Örnekler

| Gerçek | URL | Yöntem A | Yöntem B | Yöntem C |
|---|---|---:|---:|---:|
| Zararlı (1) | `https://accounts.google.com@198.51.100.42/auth` | 70 | 6.15 | 70 |
| Zararlı (1) | `https://bit.ly/3xYzAbC` | 30 | 12.49 | 30 |
