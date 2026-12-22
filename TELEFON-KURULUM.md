# HELQ-R'ı telefonda uygulama gibi kullanma

HELQ-R bir web uygulamasıdır: analiz sunucuda (.NET) yapılır, telefon yalnızca ekranı gösterir ve kamerayla QR okur.
Bu yüzden telefona APK yüklemek gerekmez. Sunucu internette çalışınca telefonda adresi açıp **"Ana ekrana ekle"**
dediğinizde HELQ-R kendi simgesiyle, tam ekran bir uygulama gibi açılır.

Kamera yalnızca **HTTPS** adreslerde çalışır. Aşağıdaki iki yolun ikisi de HTTPS verir.

---

## Yol 1 (önerilen): GitHub + Render (ücretsiz, adres hiç değişmez)

Bilgisayarınız kapalı olsa bile çalışır. Telefona bir kez eklenir, derste sadece simgeye dokunulur.

### 1. Projeyi GitHub'a yükleyin
1. https://github.com adresinde hesap açın.
2. https://desktop.github.com adresinden **GitHub Desktop**'ı kurup hesabınızla giriş yapın.
3. GitHub Desktop: **File → Add local repository** → `QRGuard-main\QRGuard-main` klasörünü seçin.
   "Bu bir git deposu değil" derse **create a repository** bağlantısına tıklayın → **Create repository**.
4. Sol altta özet olarak `ilk yükleme` yazıp **Commit to main**'e, ardından üstteki **Publish repository**'ye basın.
   "Keep this code private" işaretli kalabilir.

> `bin`, `obj` ve kara liste önbelleği `.gitignore` sayesinde yüklenmez; bu normaldir.

### 2. Render'da sunucuyu açın
1. https://render.com → **Get Started** → **GitHub ile giriş yapın**.
2. **New + → Web Service** → GitHub deponuzu (`QRGuard-main` vb.) seçin. Depo listede yoksa
   **Configure GitHub App** ile Render'a o depoya erişim verin.
3. Ayarlar:
   - **Language / Runtime:** Docker (Dockerfile otomatik bulunur)
   - **Instance Type:** Free
   - Ad olarak `helq-r` yazarsanız adres `https://helq-r.onrender.com` olur (doluysa sonuna ek alır).
4. **Create Web Service** → ilk kurulum 5–10 dakika sürer. Kayıtlarda `HELQ-R başlatıldı` görünce hazırdır.
5. Tarayıcıda `https://<adresiniz>.onrender.com/api/health` açın: `"status":"ok"` ve kara listelerde kayıt sayıları görünmeli.

### 3. Telefona ekleyin
Bilgisayarda `https://<adresiniz>.onrender.com/baglan.html` sayfasını açın, çıkan QR'ı telefon kamerasıyla okutun.
- **Android (Chrome):** ⋮ menü → **Uygulamayı yükle** veya **Ana ekrana ekle**
- **iPhone (Safari):** Paylaş → **Ana Ekrana Ekle**

İlk açılışta "kamera izni" sorulur: **İzin ver**.

### Bilinmesi gerekenler
- Ücretsiz sunucu 15 dakika kullanılmazsa uyur; ilk açılış yaklaşık **1 dakika** sürer.
  **Derse girmeden 2–3 dakika önce uygulamayı bir kez açın**, sonra hızlı çalışır.
- Kodda değişiklik yapıp GitHub Desktop'tan **Push** yaptığınızda Render otomatik yeniden kurar.

---

## Yol 2 (yedek): Kendi bilgisayarınızdan, 2 dakikada

İnternet var ama Render'a ulaşılamıyorsa ya da hemen denemek istiyorsanız.

1. Bir kez kurun (PowerShell): `winget install --id Cloudflare.cloudflared`
2. Proje klasöründeki **`telefon-baslat.bat`** dosyasına çift tıklayın.
3. Açılan sayfadaki QR'ı telefonla okutun. Pencere açık kaldığı sürece çalışır.

> Bu yolda adres her çalıştırmada değişir; telefona derste yeniden eklemek gerekir. Bilgisayar uyku moduna girmemeli.
> Okul ağı engellerse bilgisayarı telefonunuzun hotspot'una bağlayın.

---

## Derste gösterim

1. Bilgisayarda/projeksiyonda `https://<adresiniz>/zararli-qr-kodlar.html` açın ve bir sahne seçin; büyük QR ekrana gelir.
   **← →** ile geçiş yapılır, **B** tuşu HELQ-R'ın sonucunu gösterir (hoca okuttuktan sonra açın).
2. Telefonda HELQ-R'ı açın: telefonda **Kamera** sekmesi hazır gelir. **Kamerayı Başlat** → QR'a tutun.
3. QR okunur okunmaz analiz başlar, bağlantı **açılmaz**. Yeni QR için alttaki **QR okut** düğmesi.

| # | Sahne | Beklenen |
|---|-------|----------|
| 1 | Sahte park borcu etiketi | Dikkat: hassas kelime, siteye ulaşılamıyor |
| 2 | Şarj istasyonunda çıkartma | Yüksek risk: IP adresi, şifresiz bağlantı |
| 3 | Kafede menü yerine giriş ekranı | Yüksek risk: Instagram taklidi |
| 4 | Sipariş etmediğiniz kargo | Yüksek risk: PTT taklidi |
| 5 | Sahte trafik cezası | Yüksek risk: e-Devlet taklidi |
| 6 | "Gruba katıl" afişi | Yüksek risk: hesabı başka cihaza bağlar |
| 7 | İç içe iki kod | Yüksek risk: iki farklı hedef |
| 8 | İkiye bölünmüş kod | Yüksek risk (önce "Parçaları birleştir" düğmesine basın) |
| 9 | Harf hatalı Microsoft | Yüksek risk: marka taklidi |
| 10 | http://neverssl.com | Dikkat: şifresiz bağlantı |
| 11 | Misafir Wi-Fi | Dikkat: bağlantı değil, Wi-Fi bilgisi |
| 12 | Google araması | Düşük risk |
