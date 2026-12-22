# QRGuard — Kural Ağırlıkları, ML Özellikleri ve Kanıt Kataloğu

## 1. Yöntem A — Deterministik Kural Ağırlıkları (`MethodARuleEngine`)

Yalnızca `VerificationStatus.Verified` bulgular puanlanır. Her bulgu kodu en fazla bir kez sayılır ve toplam skor `100` ile sınırlandırılır.

* **Risk Eşikleri:**
  * `Low`: `0 – 29.9`
  * `Medium`: `30 – 59.9`
  * `High`: `60 – 100`

| Bulgu Kodu (`FindingCodes`) | Kategori | Ağırlık | Açıklama |
|---|---|---:|---|
| `PAYLOAD_DANGEROUS_SCHEME` | `Payload` | 100 | `javascript:`, `data:`, `file:` şemaları (kod çalıştırma / gömülü içerik) |
| `PAYLOAD_DEVICE_LINK` | `Payload` | 100 | Hesabı başka cihaza bağlayan kod (Signal `sgnl://linkdevice`, WhatsApp, Telegram, Discord, Steam, WeChat); açma tamamen engellenir |
| `PAGE_DEVICE_LINK` | `Content` | 100 | Ön ziyaret edilen sayfanın kodu bir hesap bağlama adresi açıyor; açma tamamen engellenir |
| `QR_NESTED_CODES` | `Payload` | 70 | Farklı içerikli iç içe iki QR kod; açma tamamen engellenir |
| `QR_SPLIT_REASSEMBLED` | `Payload` | 60 | Kod ancak ayrı parçalar birleştirilince okundu; açma tamamen engellenir |
| `QR_DESTINATION_CHANGED` | `Redirect` | 45 | Aynı QR, bu cihazdaki ilk okutmaya göre başka bir siteye gidiyor |
| `PAYLOAD_DEVICE_CODE_LOGIN` | `Payload` | 45 | Cihaz koduyla oturum açma sayfası (Microsoft, Google, GitHub) veya `FIDO:/` |
| `PAYLOAD_APP_DEEP_LINK` | `Payload` | 30 | Web sayfası yerine uygulama açan diğer şemalar (`intent://`, `tg://`, `bitcoin:` vb.) |
| `QR_MULTIPLE_CODES` | `Payload` | 10 | Aynı görüntüde yan yana birden fazla farklı kod (hepsi analiz edilir) |
| `DOMAIN_TYPOSQUATTING` | `Domain` | 60 | Bilinen markanın harf hatalı / harfleri karıştırılmış / rakam ikameli taklidi (`miscoroft.com`, `edevelt.org`, `paypa1.com`) |
| `DOMAIN_TLD_TYPO` | `Domain` | 45 | Gerçekte olmayan, yaygın uzantıya benzeyen TLD (`.coms`, `.con`, `.orgs`) |
| `DOMAIN_BRAND_IMPERSONATION` | `Domain` | 35 | Bilinen marka/kurum adıyla benzerlik (resmi domain hariç) |
| `URL_USES_IP_HOST` | `Lexical` | 30 | Alan adı yerine ham IPv4/IPv6 adresi kullanımı |
| `URL_HAS_AT_SYMBOL` | `Lexical` | 30 | Yetki alanında `@` kullanıcı bilgisi yanıltması |
| `DOMAIN_PUNYCODE_IDN` | `Domain` | 25 | `xn--` Punycode veya ASCII dışı IDN homograf karakteri |
| `REDIRECT_DOWNGRADE_TO_HTTP` | `Redirect` | 25 | HTTPS'ten şifresiz HTTP'ye yönlendirme düşürmesi |
| `PAYLOAD_MALFORMED_URL` | `Payload` | 25 | Standart URI olarak ayrıştırılamayan bozuk URL |
| `URL_SHORTENER_DETECTED` | `Shortener` | 30 | Bilinen URL kısaltma servisi (`bit.ly`, `tinyurl.com`, vb.) |
| `REDIRECT_CROSS_DOMAIN` | `Redirect` | 20 | Başka sahibi olan bir alan adına yönlendirme (kısaltılmış bağlantıda ayrıca puan almaz) |
| `DOMAIN_SUSPICIOUS_TLD` | `Domain` | 20 | Kötüye kullanım oranı yüksek üst düzey alan adı |
| `URL_SUSPICIOUS_PORT` | `Lexical` | 20 | 80/443 dışındaki standart dışı ağ portu |
| `REDIRECT_MAX_HOPS_EXCEEDED` | `Redirect` | 20 | Maksimum yönlendirme adımı sınırının aşılması |
| `URL_ENCODED_OBFUSCATION` | `Lexical` | 15 | Yoğun `%XX` yüzde kodlama ile gizleme |
| `URL_NON_HTTPS_SCHEME` | `Lexical` | 15 | HTTPS dışı şema kullanımı (`http://` vb.) |
| `URL_HIGH_ENTROPY` | `Lexical` | 15 | Yüksek Shannon entropisi (`>= 4.3` bit/karakter, `>= 30` karakter) |
| `URL_EXCESSIVE_SUBDOMAINS` | `Lexical` | 15 | 3 veya daha fazla alt alan adı katmanı |
| `PAYLOAD_NON_URL_ACTION` | `Payload` | 15 | Doğrudan cihaz eylemi (`WIFI`, `SMS`, `TEL`, `MAILTO`) |
| `URL_SUSPICIOUS_KEYWORD` | `Lexical` | 10 | Kimlik avı/ödeme anahtar kelimeleri (`login`, `verify`, `odeme`, vb.) |
| `URL_EXCESSIVE_LENGTH` | `Lexical` | 10 | 100 karakterden uzun URL |
| `URL_EXCESSIVE_QUERY_PARAMS` | `Lexical` | 10 | 5 veya daha fazla sorgu parametresi |
| `DOMAIN_EXCESSIVE_HYPHENS` | `Domain` | 10 | Alan adında 3 veya daha fazla `-` karakteri |
| `DOMAIN_NUMERIC_HEAVY` | `Domain` | 10 | Alan adında yoğun rakam oranı (`>= 4` rakam ve `>= %40`) |
| `REDIRECT_CHAIN_DETECTED` | `Redirect` | 10 | Başka siteye geçen, http'ye düşen veya tamamlanamayan yönlendirme (site içi geçiş sayılmaz; kısaltılmış bağlantıda ayrıca puan almaz) |

---

## 2. Doğrulanamayan Kontroller (`Unverified` — Puanlanmaz)

Aşağıdaki 5 kod yalnızca tamamlanamayan kontrolleri kullanıcıya şeffaf biçimde bildirmek için üretilir; **Yöntem A skoruna eklenmez, ML risk bayraklarını tetiklemez ve `VerifiedExplanations` listesine girmez**:

* `REDIRECT_CHECK_SSRF_BLOCKED` (`Security`)
* `REDIRECT_CHECK_TIMEOUT` (`Redirect`)
* `REDIRECT_CHECK_DNS_FAILED` (`Redirect`)
* `REDIRECT_CHECK_NETWORK_ERROR` (`Redirect`)
* `REDIRECT_CHECK_SKIPPED` (`Redirect`)

---

## 3. Yöntem B — 22 Sayısal ML Özelliği (`UrlFeatureRow`)

`FeatureExtractor`, `SdcaLogisticRegression` hattına giren sabit 22 `float` özelliği çıkarır:

1. Sürekli / Sayım Özellikleri (11): `UrlLength`, `HostLength`, `PathLength`, `QueryLength`, `SubdomainCount`, `DotCount`, `HyphenCount`, `DigitRatio`, `SpecialCharCount`, `QueryParamCount`, `ShannonEntropy`
2. İkili / Yönlendirme Özellikleri (11): `UsesHttps`, `UsesIpHost`, `HasAtSymbol`, `HasPunycode`, `HasSuspiciousTld`, `HasSuspiciousKeyword`, `HasBrandImpersonation`, `IsShortener`, `HasSuspiciousPort`, `RedirectHopCount`, `CrossDomainRedirect`

`MethodBMlEngine`, eğitim sırasında `Concatenate("Features", ...)` + `NormalizeMinMax("Features")` + `SdcaLogisticRegression` ile öğrenilen lineer ağırlıkları dönüştürülmüş özelliklerle çarparak yerel özellik katkılarını (`TopFeatureContributions`) hesaplar.

---

## 4. Yöntem C — Hibrit Puanlama ve Sıfır Uydurma Gerekçe

* **Varsayılan Birleştirme (`MethodCHybridEngine`):**
  * ML modeli aktifse: `Score = 0.60 * MethodA.Score + 0.40 * MethodB.Score`
  * ML modeli devre dışıysa: `Score = MethodA.Score` (`RuleWeight = 1.0`, `MlWeight = 0.0`)
* **Kanıt-Temelli Açıklama (`EvidenceExplanationBuilder`):**
  * `FindingCodes.All` içindeki **27 kodun tamamı** için sabit Türkçe başlık, `{observed}` yer tutuculu özet şablonu ve farkındalık ipucu tanımlıdır.
  * Şablon dışı bir kod gelirse `InvalidOperationException` fırlatılır; böylece uydurma gerekçe üretilmesi mimari olarak engellenir ve `EvidenceNoHallucinationTests` ile doğrulanır.


---

## Typosquat ve Hatalı TLD Tespiti (Güncelleme)

* **Typosquatting:** Alan adı etiketleri (ana etiket, tireyle ayrılmış parçalar ve alt alan adları) resmi alan adı olmayan her marka için karşılaştırılır:
  1. Rakam ikamesi (`paypa1` → `paypal`, `g00gle` → `google`)
  2. Optimal String Alignment (kısıtlı Damerau-Levenshtein) mesafesi: marka uzunluğu < 8 ise ≤ 1, ≥ 8 ise ≤ 2 (komşu harf yer değiştirmesi 1 sayılır: `edevelt` → `edevlet`)
  3. Harfleri karıştırılmış varyant: aynı uzunluk, aynı ilk harf, aynı harf kümesi (`miscoroft` → `microsoft`)
  Yanlış pozitifleri sınırlamak için 6 harften kısa markalar mesafe karşılaştırmasına girmez; bilinen meşru benzer alanlar (`KnownLegitimateLookalikes`) ve markanın resmi alan adları hariç tutulur.
* **Hatalı TLD:** Son etiket bilinen geçerli TLD listesinde değilse ve `com/org/net/edu/gov/info/biz` uzantılarından birine 1 harf uzaklıktaysa veya onunla başlıyorsa (`coms`, `orgs`) işaretlenir.
* **Şemasız alan adı:** QR içeriği `miscoroft.com` gibi şemasız bir alan adıysa artık düz metin değil URL olarak analiz edilir (telefonlar bu içerikleri bağlantı olarak açar).
* **Yönlendirme hedefi:** Yönlendirme zinciri doğrulanmış biçimde başka bir alan adına ulaşırsa son hedef URL de aynı statik analizörlerden geçirilir; yeni bulgular `hedef:` önekiyle eklenir (ör. `bit.ly` → `paypa1.com`).

## Yöntem B — Özellikler ve XAI (Güncelleme)

* **Model:** ML.NET `LbfgsLogisticRegression` (L2 = 0.1, L1 = 0.01), MinMax normalizasyon, 26 özellik. Yeni özellikler: `BrandLookalikeScore` (resmi olmayan alanın en yakın markaya benzerliği, 0–1), `IsTyposquat`, `HasTldTypo`, `RegistrableLabelLength`.
* **Açıklama (Doğrusal SHAP):** Doğrusal modelde SHAP değerleri kesin olarak `φ_i = w_i · (z_i − E[z_i])` ile hesaplanır. `E[z_i]` eğitim verisinin normalize ortalamasıdır ve modelle birlikte `qrguard-url-model.baseline.json` dosyasına yazılır. Katkıların toplamı, örneğin logit skorunun eğitim ortalamasından farkına eşittir (yerel doğruluk).
* **Karşı-olgusal açıklama:** Riski en çok artıran özellik eğitim ortalamasında olsaydı modelin vereceği olasılık gösterilir ("Ne olurdu?").
* **Yöntem C kritik bulgu tabanı:** `PAYLOAD_DANGEROUS_SCHEME`, `DOMAIN_TYPOSQUATTING`, `DOMAIN_TLD_TYPO`, `DOMAIN_PUNYCODE_IDN`, `URL_HAS_AT_SYMBOL`, `URL_USES_IP_HOST`, `URL_SHORTENER_DETECTED`, `REDIRECT_DOWNGRADE_TO_HTTP` doğrulanmışsa hibrit skor kural skorunun altına inmez (`scoreFloorReason`).


---

## Güvenli Ön Ziyaret, İtibar ve Sade Dil Raporu (HELQ-R Güncellemesi)

### Ön ziyaret nasıl çalışır? (`PageInspectionAnalyzer`)
* Yönlendirme zincirinin son adresine sunucu tarafında **tek bir GET isteği** atılır. JavaScript çalıştırılmaz, form gönderilmez, çerez saklanmaz, en fazla 1 MB okunur, süre sınırı `RedirectTimeoutMs`'dir.
* İç ağ koruması iki katmanlıdır: istekten önce `SsrfGuard` doğrulaması, bağlantı anında ise `ConnectCallback` ile çözümlenen IP'nin yeniden kontrolü (DNS rebinding'e karşı). Proxy kullanılmaz.
* Sayfaya ulaşılamazsa `PAGE_INSPECTION_FAILED` (Unverified, puanlanmaz) üretilir.

| Bulgu Kodu | Ağırlık | Ne zaman? |
|---|---:|---|
| `REPUTATION_BLOCKLISTED` | 100 | Alan adı USOM, tehdit istihbaratı (HaGeZi TIF) veya yerel listede (`data/blocklist.txt`) |
| `REPUTATION_INTERMEDIARY_LISTED` | 10 | Listede olan yalnızca aradaki ortak QR/kısaltma servisi (ör. `scan.page`) ve son durak doğrulanıp temiz çıktı. Yönlendirme bulgularıyla birlikte orta risk verir. USOM/yerel liste kaydı, tamamlanmayan iz, listedeki son durak, sayfasını göstermeyen son durak veya başka kritik bulgu varsa kullanılmaz; `REPUTATION_BLOCKLISTED` (100) geçerli kalır |
| `URL_XSS_PAYLOAD` | 70 | URL'de `<script>`, `onerror=`, `javascript:`, `document.cookie` vb. (2 kat yüzde kodlaması çözülerek) |
| `URL_SQLI_PAYLOAD` | 70 | URL'de `' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`, `SLEEP(` vb. |
| `PAGE_INSECURE_CREDENTIAL_FORM` | 70 | Şifre / kart / T.C. kimlik alanı HTTP sayfada veya HTTP adrese gönderiliyor |
| `URL_PATH_TRAVERSAL` | 45 | `../../`, `/etc/passwd`, `win.ini` |
| `PAGE_BRAND_CONTENT_MISMATCH` | 45 | Başlık/başlıklar bir markayı anıyor, bilgi formu var, alan adı o markanın değil |
| `TLS_CERTIFICATE_INVALID` | 45 | Sertifika alan adına ait değil, süresi dolmuş veya güvenilmeyen |
| `PAGE_SENSITIVE_OVER_HTTP` | 40 | Banka/giriş/ödeme bağlamlı sayfa HTTP üzerinden (form olmasa bile) |
| `PAGE_AUTO_DOWNLOAD` | 40 | `.apk`, `.exe` vb. doğrudan dosya indirme |
| `REDIRECT_DOWNGRADE_TO_HTTP` | 40 | HTTPS'ten HTTP'ye düşürme (önceki 25'ten yükseltildi). Aynı sitenin https adresinde biten yol sayılmaz |
| `PAGE_FORM_CROSS_DOMAIN_SUBMIT` | 35 | Bilgi formu başka bir alan adına gönderiyor |
| `DOMAIN_FREE_HOSTING` | 30 | appspot.com, web.app, github.io, netlify.app, sites.google.com, docs.google.com/forms, forms.cloud.microsoft vb. Google ve Microsoft form servislerinde uzunluk/entropi bulgusu üretilmez ve hibrit skor yalnızca kurallardan hesaplanır |
| `DOMAIN_RECENTLY_REGISTERED` | 25 | RDAP kayıt tarihi 30 günden yeni |
| `PAGE_HIDDEN_IFRAME` | 20 | 0 boyutlu / gizli iframe (Google Etiket Yöneticisi gibi ölçüm çerçeveleri hariç) |
| `PAGE_OBFUSCATED_SCRIPT` | 20 | `eval(atob(`, `document.write(unescape(`, uzun `fromCharCode` dizileri |
| `PAGE_META_REFRESH_REDIRECT` | 15 | Sayfa anında başka alan adına yönlendiriyor (meta refresh / `location=`) |
| `TLS_CERTIFICATE_NEW` | 15 | Sertifika 14 günden yeni ve ayrıca site yeni açılmış veya başka kritik bulgu var |

### XSS / SQL injection hakkında sınır
HELQ-R hedef siteye **saldırı denemesi yapmaz** (izinsiz zafiyet taraması yasal değildir). Bunun yerine QR bağlantısının kendisinin bir saldırı aracı olarak hazırlanıp hazırlanmadığını pasif olarak tespit eder: gerçek bir banka adresine yansıtılan XSS veya SQL enjeksiyonu kodu taşıyan bağlantılar.

### İtibar (`ReputationAnalyzer`)
* USOM listesi (`UsomListUrl`) bellekte tutulur ve 6 saatte bir yenilenir; ağ yoksa `data/blocklist.txt` (isteğe bağlı) kullanılır.
* RDAP (`rdap.org`) ile yalnızca **kayıtlı alan adı** sorgulanır; URL yolu ve parametreler dış servise gönderilmez. `.tr` gibi RDAP sunmayan uzantılar sessizce atlanır.

### Sade dil raporu (`PlainLanguageReportBuilder`)
Yanıttaki `citizenReport` alanı: tek bir karar (`danger` / `caution` / `safe` / `info`), en fazla 5 sade gerekçe (her biri doğrulanmış bir bulgu koduna bağlı), "Ne yapmalısınız?" önerileri, kontrol edilenler ve kontrol edilemeyenler. Teknik kodlar arayüzde "Teknik ayrıntılar" altına taşındı.
