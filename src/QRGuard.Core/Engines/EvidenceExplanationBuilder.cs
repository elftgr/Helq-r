using System.Collections.ObjectModel;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Tekil bir bulgu kodu için deterministik Türkçe açıklama ve farkındalık ipucu şablonu.
/// </summary>
public sealed record FindingExplanationTemplate(
    string Code,
    string Title,
    string SummaryTemplate,
    string AwarenessTip);

/// <summary>
/// Kanıt-temelli açıklama üretimi sonucunda ayrıştırılan doğrulanmış açıklamalar ve doğrulanamayan kontroller.
/// </summary>
public sealed record EvidenceExplanationResult(
    IReadOnlyList<EvidenceExplanationItem> VerifiedExplanations,
    IReadOnlyList<UnverifiedCheckItem> UnverifiedChecks);

/// <summary>
/// Uydurma gerekçe üretmeden yalnızca doğrulanmış teknik bulgulardan deterministik şablonlarla kullanıcı açıklaması üretir.
/// </summary>
public sealed class EvidenceExplanationBuilder
{
    private static readonly FindingExplanationTemplate[] TemplateDefinitions =
    [
        // Lexical
        new(
            FindingCodes.UrlUsesIpHost,
            "Alan Adı Yerine Doğrudan IP Adresi Kullanılıyor",
            "Bağlantı, bilinen bir alan adı yerine doğrudan '{observed}' IP adresine yönleniyor.",
            "Kurumsal servisler genellikle alan adı kullanır; ham IP adresine giden QR bağlantılarında kimlik doğrulaması yapmayın."),
        new(
            FindingCodes.UrlHasAtSymbol,
            "URL Yetki Alanında '@' Karakteri Tespit Edildi",
            "Bağlantı '{observed}' yapısında '@' içeriyor; tarayıcılar '@' öncesini kullanıcı bilgisi sayıp asıl hedefi gizleyebilir.",
            "URL'de '@' işaretinin sağında kalan alan adının gerçekten gitmek istediğiniz kurum olup olmadığını kontrol edin."),
        new(
            FindingCodes.UrlExcessiveLength,
            "Olağandışı Uzunlukta URL Yapısı",
            "Çözülen bağlantı {observed} uzunluğunda; aşırı uzun URL'ler asıl hedefi gizlemek veya izleme/kimlik avı parametreleri taşımak için kullanılabilir.",
            "Uzun ve karmaşık bağlantılarda alan adını tek tek okuyup doğruluğundan emin olmadan işlem yapmayın."),
        new(
            FindingCodes.UrlHighEntropy,
            "Yüksek Entropili / Rastgele Görünümlü URL Bölümü",
            "Bağlantının yol veya sorgu kısmında yüksek rastgelelik ({observed}) ölçüldü.",
            "Okunamayan, rastgele karakter dizileri içeren QR bağlantıları tek kullanımlık oltalama veya zararlı dağıtım uç noktalarına işaret edebilir."),
        new(
            FindingCodes.UrlNonHttpsScheme,
            "Şifrelenmemiş (HTTPS Dışı) Bağlantı Şeması",
            "Bağlantı güvenli HTTPS yerine '{observed}' protokolünü kullanıyor.",
            "HTTPS kullanmayan sayfalarda girilen parolalar ve kişisel veriler ağ üzerinde üçüncü kişilerce okunabilir veya değiştirilebilir."),
        new(
            FindingCodes.UrlSuspiciousPort,
            "Standart Dışı Ağ Portu Kullanımı",
            "Bağlantı standart web portları (80/443) yerine '{observed}' portuna istek yapıyor.",
            "Resmi web siteleri neredeyse her zaman standart portları kullanır; alışılmadık port numaralarına karşı temkinli olun."),
        new(
            FindingCodes.UrlSuspiciousKeyword,
            "Hassas İşlem Çağrıştıran Anahtar Kelimeler",
            "URL yapısında kimlik veya ödeme işlemi çağrıştıran şu kelimeler gözlendi: {observed}.",
            "Özellikle QR kodla açılan 'giriş', 'doğrulama', 'ödeme' veya 'kargo' sayfalarında alan adını resmi adresle karşılaştırın."),
        new(
            FindingCodes.UrlExcessiveSubdomains,
            "Çok Katmanlı Alt Alan Adı Zinciri",
            "Bağlantıda '{observed}' şeklinde çok sayıda alt alan adı katmanı bulundu.",
            "Saldırganlar güvenilir marka adını alt alan adı gibi gösterip asıl alan adını sona gizleyebilir; sağdan ikinci/üçüncü bölüme odaklanın."),
        new(
            FindingCodes.UrlExcessiveQueryParams,
            "Yoğun Sorgu Parametresi Kullanımı",
            "Bağlantı üzerinde {observed} tespit edildi.",
            "Çok sayıda yönlendirme veya takip parametresi içeren bağlantılarda hedef adresin değiştirilmediğinden emin olun."),
        new(
            FindingCodes.UrlEncodedObfuscation,
            "Yüzde Kodlama (%XX) ile Karakter Gizleme",
            "URL içinde okunabilirliği azaltan {observed} bulundu.",
            "Kodlanmış karakterler gerçek yolu veya yönlendirme hedefini gizlemek için kullanılabilir; kodu çözülmemiş bağlantılara güvenmeyin."),

        // Domain
        new(
            FindingCodes.DomainPunycodeIdn,
            "Punycode / Görsel Benzerlikli (IDN Homograf) Alan Adı",
            "Alan adında farklı alfabe karakterleri veya Punycode kodlaması ({observed}) tespit edildi.",
            "Bazı harfler Latin harflerle birebir aynı görünebilir (ör. Kiril 'а'); tarayıcı adres çubuğundaki gerçek alan adını kontrol edin."),
        new(
            FindingCodes.DomainSuspiciousTld,
            "Kötüye Kullanım Oranı Yüksek Üst Düzey Alan Adı (TLD)",
            "Alan adı, geçici veya sahte kampanyalarda sık rastlanan '{observed}' uzantısını kullanıyor.",
            "Bilinen kurum veya bankaların resmi uzantıları yerine alışılmadık uzantılarla karşılaşırsanız sayfayı kapatın."),
        new(
            FindingCodes.DomainBrandImpersonation,
            "Bilinen Marka / Kurum Adıyla Benzerlik",
            "Alan adı bilinen bir marka veya kurum adıyla ({observed}) benzerlik taşıyor ancak resmi alan adıyla eşleşmiyor.",
            "Marka adında küçük harf/rakam değişiklikleri (ör. 1/l, 0/o) klasik oltalama işaretidir; resmi uygulamadan veya yer iminden giriş yapın."),
        new(
            FindingCodes.DomainExcessiveHyphens,
            "Alan Adında Çok Sayıda Tire (-) Kullanımı",
            "Alan adında '{observed}' tespit edildi; meşru alan adları genellikle bu kadar fazla tire içermez.",
            "Birden fazla tireyle birleştirilmiş güven verici kelimeler (ör. guvenli-giris-onay) sıklıkla sahte sayfalarda görülür."),
        new(
            FindingCodes.DomainNumericHeavy,
            "Alan Adında Yoğun Rakam Kullanımı",
            "Alan adının karakter dağılımında '{observed}' oranında yoğun rakam bulundu.",
            "Otomatik üretilmiş ve bol rakam içeren alan adları geçici zararlı altyapılara ait olabilir."),
        new(
            FindingCodes.DomainTyposquatting,
            "Bilinen Bir Markanın Harf Hatalı Taklidi (Typosquatting)",
            "Alan adı, bilinen bir markanın resmi adresine çok benziyor ancak ona ait değil: {observed}.",
            "Harflerin yeri değiştirilmiş, eksik veya fazla harf içeren alan adları (ör. 'miscoroft', 'edevelt') kimlik avının en yaygın yöntemidir; adresi harf harf okuyun."),
        new(
            FindingCodes.DomainTldTypo,
            "Gerçekte Var Olmayan / Hatalı Alan Adı Uzantısı",
            "Alan adı uzantısı '{observed}' yaygın bir uzantıya (.com, .org, .net vb.) benziyor ancak geçerli bir uzantı değil.",
            "'.coms', '.con', '.orgs' gibi uzantılar göz yanılmasını hedefler; resmi kurumların adresini uzantısıyla birlikte doğrulayın."),

        // Shortener
        new(
            FindingCodes.UrlShortenerDetected,
            "URL Kısaltma Servisi Kullanımı",
            "Bağlantı, asıl hedefi maskeleyen '{observed}' kısaltma servisini kullanıyor.",
            "Kısaltılmış bağlantılar nihai hedefi gizler; yönlendirme zinciri çözülemediyse bağlantıyı açmadan önce kaynağını doğrulayın."),

        // Redirect
        new(
            FindingCodes.RedirectChainDetected,
            "Yönlendirme Zinciri Tespit Edildi",
            "Bağlantı açılmadan önce birden fazla adımda ({observed}) başka adreslere yönlendiriliyor.",
            "Her yönlendirme adımı kullanıcının gördüğü ilk adresten farklı bir sunucuya çıkabilir; nihai hedef alan adını kontrol edin."),
        new(
            FindingCodes.RedirectCrossDomain,
            "Farklı Alan Adına Çapraz Yönlendirme",
            "İlk adres ile sonraki hedef arasında alan adı değişimi ({observed}) gözlemlendi.",
            "QR kodda gördüğünüz alan adı ile nihai açılacak alan adı farklıysa beklenmedik bir üçüncü taraf sitesine yönlendiriliyor olabilirsiniz."),
        new(
            FindingCodes.RedirectDowngradeToHttp,
            "HTTPS'ten Şifresiz HTTP'ye Güvenlik Düşürmesi",
            "Güvenli HTTPS olarak başlayan bağlantı yönlendirme sırasında şifresiz '{observed}' adresine düşürüldü.",
            "Şifreli başlayıp şifresiz devam eden bağlantılarda araya girme (MITM) riski doğar; bu adreste hassas veri paylaşmayın."),
        new(
            FindingCodes.RedirectMaxHopsExceeded,
            "Maksimum Yönlendirme Adımı Sınırı Aşıldı",
            "Yönlendirme zinciri izin verilen üst sınırı ({observed}) aştığı için izleme sonlandırıldı.",
            "Aşırı uzun yönlendirme zincirleri analiz araçlarını atlatmak veya takip ağlarından geçirmek için kullanılabilir."),

        // Payload
        new(
            FindingCodes.PayloadNonUrlAction,
            "Web Bağlantısı Dışında Doğrudan Eylem İçeren QR Kod",
            "QR kod web adresi yerine doğrudan cihaz eylemi tetikleyen '{observed}' içeriği barındırıyor.",
            "Wi-Fi bağlantısı, SMS veya arama başlatan QR kodlar onayınız olmadan maliyetli veya güvensiz işlemlere yol açabilir."),
        new(
            FindingCodes.PayloadMalformedUrl,
            "Bozuk veya Geçersiz Biçimli URL İçeriği",
            "QR kod URL biçiminde başlıyor ancak '{observed}' içeriği standart URI olarak ayrıştırılamadı.",
            "Standart dışı veya bozuk bağlantılar tarayıcı ayrıştırma farklarını istismar etmeye çalışıyor olabilir; açmayın."),
        new(
            FindingCodes.PayloadDangerousScheme,
            "Tehlikeli Bağlantı Şeması (Kod Çalıştırma / Gömülü Veri)",
            "QR içeriği '{observed}' şemasıyla başlıyor; bu şema bir web sayfası açmak yerine tarayıcıda kod çalıştırabilir veya gömülü içerik yükleyebilir.",
            "'javascript:', 'data:' veya 'file:' ile başlayan QR içeriklerini asla açmayın; meşru QR kodlar bu şemaları kullanmaz."),

        // Hesap ele geçirme ve QR düzeyindeki hileler
        new(
            FindingCodes.PayloadDeviceLink,
            "Hesabı Başka Cihaza Bağlayan QR Kod",
            "QR kod bir sayfa açmıyor; hesabınızı başka bir cihaza bağlıyor: {observed}.",
            "Cihaz bağlama kodunu yalnızca kendi bilgisayarınızda, resmi uygulamanın ekranında siz açtıysanız okutun."),
        new(
            FindingCodes.PayloadDeviceCodeLogin,
            "Başka Bir Cihazda Oturum Açtıran Sayfa",
            "Bağlantı, başka bir cihazda oturum açmaya yarayan onay adımına götürüyor: {observed}.",
            "Size gönderilen bir kodu bu sayfaya girmeyin; kodu girmek, kodu üreten kişiye hesabınızı açar."),
        new(
            FindingCodes.PayloadAppDeepLink,
            "Telefonunuzdaki Bir Uygulamayı Açan QR Kod",
            "QR kod web sayfası yerine '{observed}' ile yüklü bir uygulamayı başlatıyor.",
            "Uygulama içinde beklemediğiniz bir onay, ödeme veya bağlama ekranı çıkarsa iptal edin."),
        new(
            FindingCodes.PageDeviceLink,
            "Sayfa Hesap Bağlama Adresine Yönlendiriyor",
            "Sayfanın kodunda hesabı başka bir cihaza bağlayan bir adres bulundu: {observed}.",
            "Gerçek grup davetleri hesabınızı bir cihaza bağlamanızı istemez."),
        new(
            FindingCodes.QrNestedCodes,
            "İç İçe Geçmiş İki Farklı QR Kod",
            "Görüntüde {observed} bulundu; telefonun hangisini okuyacağı mesafeye göre değişebilir.",
            "İç içe QR, güvenlik taramasını yanıltmak için kullanılan bir tekniktir; böyle bir kodu okutmayın."),
        new(
            FindingCodes.QrMultipleCodes,
            "Aynı Görüntüde Birden Fazla QR Kod",
            "Görüntüde {observed} bulundu; hepsi ayrı ayrı incelendi ve en riskli olanı gösteriliyor.",
            "Telefonunuzun hangi kodu okuduğunu, açılan adresten kontrol edin."),
        new(
            FindingCodes.QrSplitReassembled,
            "Parçalara Bölünmüş QR Kod",
            "QR tek parça değil: {observed}.",
            "QR kodu parçalara bölmek, e-posta filtrelerinden kaçmak için kullanılan bir tekniktir."),
        new(
            FindingCodes.QrDestinationChanged,
            "QR Kodun Hedefi Değişmiş",
            "Aynı QR kod daha önce başka bir siteye gidiyordu: {observed}.",
            "Saldırganlar kodu önce temiz bir siteye yönlendirip güvenlik taramasından sonra hedefi değiştirebilir."),

        // URL içinde saldırı kodu
        new(
            FindingCodes.UrlXssPayload,
            "Bağlantıda Script Enjeksiyonu (XSS) Kodu",
            "Bağlantının adres/parametre kısmında tarayıcıda kod çalıştırmaya yönelik kalıp bulundu: {observed}.",
            "Gerçek bir sitenin adresi bile olsa, içinde kod parçası taşıyan bağlantı oturum bilgilerinizi çalabilir; açmayın."),
        new(
            FindingCodes.UrlSqliPayload,
            "Bağlantıda Veritabanı Saldırısı (SQL Injection) Kalıbı",
            "Bağlantının parametrelerinde veritabanını manipüle etmeye yönelik kalıp bulundu: {observed}.",
            "Bu bağlantı, hedef siteye saldırı amacıyla hazırlanmış olabilir; tıklamak sizi saldırının parçası yapabilir."),
        new(
            FindingCodes.UrlPathTraversal,
            "Bağlantıda Dizin Geçişi (Path Traversal) Kalıbı",
            "Bağlantı, sunucudaki gizli dosyalara erişmeye yönelik '{observed}' kalıbı içeriyor.",
            "Meşru bağlantılar '../' veya sistem dosyası yolları içermez."),
        new(
            FindingCodes.DomainFreeHosting,
            "Herkesin Site Açabildiği Ücretsiz Barındırma Platformu",
            "Sayfa '{observed}' platformunda barındırılıyor; bu platformda herkes ücretsiz alt alan adı alabilir.",
            "appspot.com, web.app, github.io gibi adresler büyük şirketlere ait görünse de içerik herhangi birine ait olabilir; kurumların resmi adreslerini kullanın."),
        new(
            FindingCodes.DomainEmbeddedTld,
            "Adresin Başına Gizlenmiş Sahte Alan Adı",
            "Adres {observed}. Baştaki tanıdık kısım gerçek alan adı değil.",
            "Bir adresin kime ait olduğunu belirleyen kısım, ilk '/' işaretinden hemen önceki son iki bölümdür; baştaki tanıdık isme güvenmeyin."),
        new(
            FindingCodes.UrlBrandInPath,
            "Marka Adı Adresin Yolunda, Site Markaya Ait Değil",
            "Bağlantının yol kısmında {observed}; yanında giriş / doğrulama kelimeleri bulunuyor.",
            "Dolandırıcılar marka adını alan adına değil yola koyarak dikkatsiz bakışı atlatmaya çalışır; alan adının kendisine bakın."),
        new(
            FindingCodes.DomainRecentlyRegistered,
            "Çok Yeni Kaydedilmiş Alan Adı",
            "Alan adı yakın zamanda kaydedilmiş: {observed}.",
            "Oltalama siteleri genellikle birkaç gün veya hafta önce açılmış alan adlarını kullanır."),
        new(
            FindingCodes.PageInsecureCredentialForm,
            "Şifre / Kart Bilgisi Şifresiz Bağlantıyla İsteniyor",
            "Sayfada {observed} var ve bu bilgiler şifrelenmemiş (HTTP) bağlantı üzerinden gönderiliyor.",
            "Adres çubuğunda kilit simgesi ve 'https' olmayan hiçbir sayfaya şifre veya kart bilgisi girmeyin."),
        new(
            FindingCodes.PageSensitiveOverHttp,
            "Banka / Kurum Görünümlü Sayfa Şifresiz Bağlantı Kullanıyor",
            "Sayfa '{observed}' ile ilişkili görünüyor ancak HTTPS yerine şifresiz HTTP kullanıyor.",
            "Gerçek bankalar ve kamu kurumları her zaman HTTPS kullanır."),
        new(
            FindingCodes.PageFormCrossDomainSubmit,
            "Form Bilgileri Başka Bir Siteye Gönderiliyor",
            "Sayfadaki form, girilen bilgileri farklı bir alan adına gönderiyor: {observed}.",
            "Oltalama sayfaları girdiğiniz bilgileri saldırganın sunucusuna aktarır."),
        new(
            FindingCodes.PageBrandContentMismatch,
            "Sayfa İçeriği Bir Markayı Taklit Ediyor",
            "Sayfa '{observed}' markasını kullanıyor ve giriş formu içeriyor, ancak alan adı bu markaya ait değil.",
            "Logo ve renkler kolayca kopyalanır; yalnızca adres çubuğundaki alan adına güvenin."),
        new(
            FindingCodes.PageHiddenIframe,
            "Sayfada Gizli Çerçeve (iframe)",
            "Sayfa görünmez bir çerçeve içinde başka bir adres yüklüyor: {observed}.",
            "Gizli çerçeveler arka planda zararlı içerik yüklemek için kullanılabilir."),
        new(
            FindingCodes.PageObfuscatedScript,
            "Sayfada Gizlenmiş (Şifrelenmiş) JavaScript",
            "Sayfa kodunda okunması bilerek zorlaştırılmış komutlar bulundu: {observed}.",
            "Meşru siteler kodlarını nadiren bu şekilde gizler; zararlı yazılım dağıtımında sık görülür."),
        new(
            FindingCodes.PageAutoDownload,
            "Bağlantı Doğrudan Dosya İndiriyor",
            "Bağlantı bir web sayfası yerine doğrudan dosya indiriyor: {observed}.",
            "QR kodla gelen .apk, .exe gibi dosyaları asla kurmayın; uygulamaları yalnızca resmi mağazadan indirin."),
        new(
            FindingCodes.PageMetaRefreshRedirect,
            "Sayfa Açılır Açılmaz Başka Adrese Yönlendiriyor",
            "Sayfa, içeriği göstermeden kullanıcıyı başka bir adrese gönderiyor: {observed}.",
            "Ara yönlendirme sayfaları asıl hedefi gizlemek için kullanılır."),
        new(
            FindingCodes.TlsCertificateInvalid,
            "Güvenlik Sertifikası Geçersiz",
            "Sitenin HTTPS sertifikası doğrulanamadı: {observed}.",
            "Tarayıcının 'bağlantınız gizli değil' uyarısı verdiği sitelerde işlem yapmayın."),
        new(
            FindingCodes.TlsCertificateNew,
            "Güvenlik Sertifikası Çok Yeni",
            "Sitenin sertifikası çok kısa süre önce alınmış: {observed}.",
            "Yeni açılmış siteler tek başına zararlı değildir; ancak banka/kurum görünümlüyse dikkatli olun."),
        new(
            FindingCodes.ReputationBlocklisted,
            "Adres Zararlı Bağlantı Listesinde",
            "Bu alan adı zararlı bağlantı listesinde yer alıyor: {observed}.",
            "Zararlı bağlantı listelerinde yer alan adreslere kesinlikle girmeyin."),
        new(
            FindingCodes.ReputationIntermediaryListed,
            "Aradaki Yönlendirme Servisi Riskli Listede",
            "Kodun geçtiği ortak yönlendirme servisi zararlı bağlantı listesinde: {observed}. Son durak ayrıca kontrol edildi ve sorun görülmedi.",
            "Kodun sahibi hedefi sonradan değiştirebilir; açmadan önce son durağa bakın ve kodu her seferinde yeniden kontrol edin."),

        // Unverified / Security
        new(
            FindingCodes.RedirectCheckSsrfBlocked,
            "Yönlendirme İzleme SSRF Koruması Tarafından Durduruldu",
            "'{observed}' hedefi dahili/özel ağ kuralına takıldığı için ağ isteği engellendi.",
            "Bu kontrol güvenlik nedeniyle tamamlanamadı; hedef adres yerel ağ kaynaklarına erişmeye çalışıyor olabilir."),
        new(
            FindingCodes.RedirectCheckTimeout,
            "Yönlendirme Kontrolü Zaman Aşımına Uğradı",
            "'{observed}' hedefi belirlenen sürede yanıt vermediği için yönlendirme doğrulanamadı.",
            "Sunucu yanıt vermediğinden nihai hedef kesinleştirilemedi; kaynağı tanımıyorsanız bağlantıyı açmayın."),
        new(
            FindingCodes.RedirectCheckDnsFailed,
            "Alan Adı (DNS) Çözümlenemedi",
            "'{observed}' adresi için DNS kaydı çözümlenemediğinden yönlendirme kontrolü tamamlanamadı.",
            "Alan adı henüz aktif olmayabilir veya kaldırılmış olabilir; doğrulanamayan hedeflere karşı dikkatli olun."),
        new(
            FindingCodes.RedirectCheckNetworkError,
            "Ağ Bağlantı Hatası Nedeniyle Kontrol Tamamlanamadı",
            "'{observed}' hedefi sorgulanırken ağ hatası oluştu.",
            "Uzak sunucuya ulaşılamadığı için sonraki yönlendirme adımları doğrulanamadı."),
        new(
            FindingCodes.RedirectCheckSkipped,
            "Yönlendirme Zinciri İzleme Devre Dışı Bırakıldı",
            "'{observed}' için canlı yönlendirme kontrolü istek ayarı gereği çalıştırılmadı.",
            "Nihai hedef kontrol edilmediği için özellikle kısaltılmış bağlantılarda ek dikkat gösterin."),
        new(
            FindingCodes.PageInspectionFailed,
            "Sayfa Ön Ziyaretle İncelenemedi",
            "Hedef sayfanın içeriği güvenli ön ziyaretle alınamadı: {observed}.",
            "Sayfa içeriği kontrol edilemediği için sonuç yalnızca adres analizine dayanıyor; ekstra dikkatli olun."),
        new(
            FindingCodes.ReputationCheckFailed,
            "İtibar / Alan Adı Yaşı Kontrolü Yapılamadı",
            "Kara liste veya alan adı kayıt bilgisi kontrolü tamamlanamadı: {observed}.",
            "Bu kontrol sonuca dahil edilmedi.")
    ];

    /// <summary>
    /// Tüm <see cref="FindingCodes"/> değerleri için tanımlı deterministik açıklama şablonu kataloğu.
    /// </summary>
    public static IReadOnlyDictionary<string, FindingExplanationTemplate> Templates { get; } =
        new ReadOnlyDictionary<string, FindingExplanationTemplate>(
            TemplateDefinitions.ToDictionary(t => t.Code, StringComparer.Ordinal));

    /// <summary>
    /// Yalnızca <see cref="VerificationStatus.Verified"/> bulgulardan kanıt açıklaması üretir;
    /// <see cref="VerificationStatus.Unverified"/> kontrolleri ayrı listeye ayırır.
    /// </summary>
    public EvidenceExplanationResult Build(IEnumerable<TechnicalFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var verifiedExplanations = new List<EvidenceExplanationItem>();
        var unverifiedChecks = new List<UnverifiedCheckItem>();

        foreach (var finding in findings)
        {
            if (finding is null)
            {
                continue;
            }

            if (!Templates.TryGetValue(finding.Code, out var template))
            {
                throw new InvalidOperationException(
                    $"No deterministic explanation template is registered for finding code '{finding.Code}'.");
            }

            if (finding.IsVerified)
            {
                var summary = template.SummaryTemplate.Replace(
                    "{observed}",
                    finding.ObservedValue,
                    StringComparison.Ordinal);

                verifiedExplanations.Add(new EvidenceExplanationItem(
                    finding.Code,
                    finding.Category,
                    finding.ObservedValue,
                    template.Title,
                    summary,
                    template.AwarenessTip));
            }
            else
            {
                unverifiedChecks.Add(new UnverifiedCheckItem(
                    finding.Code,
                    finding.Category,
                    finding.ObservedValue,
                    $"{template.Title}: {finding.FailureReason}",
                    finding.SourceAnalyzer));
            }
        }

        return new EvidenceExplanationResult(verifiedExplanations, unverifiedChecks);
    }

    /// <summary>
    /// ML özelliklerinin kullanıcıya gösterilen Türkçe adları.
    /// </summary>
    public static IReadOnlyDictionary<string, string> FeatureDisplayNames { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["UrlLength"] = "Bağlantı uzunluğu",
        ["HostLength"] = "Alan adı uzunluğu",
        ["PathLength"] = "Yol (path) uzunluğu",
        ["QueryLength"] = "Sorgu metni uzunluğu",
        ["SubdomainCount"] = "Alt alan adı sayısı",
        ["DotCount"] = "Nokta sayısı",
        ["HyphenCount"] = "Tire (-) sayısı",
        ["DigitRatio"] = "Rakam oranı",
        ["SpecialCharCount"] = "Özel karakter sayısı",
        ["QueryParamCount"] = "Sorgu parametresi sayısı",
        ["ShannonEntropy"] = "Karakter rastgeleliği (entropi)",
        ["UsesIpHost"] = "Alan adı yerine IP adresi",
        ["HasAtSymbol"] = "Adreste '@' hilesi",
        ["HasPunycode"] = "Punycode / IDN karakter",
        ["HasSuspiciousTld"] = "Şüpheli uzantı (TLD)",
        ["HasSuspiciousKeyword"] = "Hassas işlem kelimeleri",
        ["HasBrandImpersonation"] = "Marka adı kullanımı (resmi alan değil)",
        ["IsShortener"] = "Link kısaltıcı",
        ["HasSuspiciousPort"] = "Standart dışı port",
        ["RedirectHopCount"] = "Yönlendirme sayısı",
        ["CrossDomainRedirect"] = "Başka alan adına yönlendirme",
        ["BrandLookalikeScore"] = "Bilinen markaya benzerlik",
        ["IsTyposquat"] = "Harf hatalı marka taklidi",
        ["HasTldTypo"] = "Hatalı / sahte uzantı",
        ["RegistrableLabelLength"] = "Ana alan adı uzunluğu",
        ["PathDepth"] = "Yol derinliği (klasör sayısı)",
        ["HasScriptExtension"] = "Sunucu betiği (.php, .asp…)",
        ["SuspiciousKeywordCount"] = "Hassas işlem kelimesi sayısı",
        ["BrandInPath"] = "Marka adı yolda (site markanın değil)",
        ["HasEmbeddedTld"] = "Başa gizlenmiş sahte alan adı",
        ["IsFreeHosting"] = "Ücretsiz barındırma platformu",
        ["HostDigitCount"] = "Alan adındaki rakam sayısı",
        ["LongestHostToken"] = "Alan adındaki en uzun kelime",
        ["LongestPathToken"] = "Yoldaki en uzun parça",
        ["HasRandomToken"] = "Rastgele üretilmiş kod parçası",
        ["IsHomepage"] = "Sitenin ana sayfası",
        ["QueryContainsUrl"] = "Parametrede başka adres",
        ["HostTokenCount"] = "Alan adı parça sayısı",
        ["HasWww"] = "www ön eki",
        ["IsCountryTld"] = "Ülke uzantısı",
        ["TldRisk"] = "Uzantının oltalama geçmişi",
        ["MaxConsonantRun"] = "Art arda sessiz harf (rastgele ad)",
        ["RegistrableLabelEntropy"] = "Alan adının rastgeleliği",
        ["UrlPatterns"] = "Adresteki karakter kalıpları"
    };

    /// <summary>
    /// Bir özelliğin değeriyle birlikte okunabilir Türkçe ifadesini üretir (ör. "Bilinen markaya benzerlik: %89").
    /// </summary>
    private static string Describe(FeatureContribution c) =>
        c.FeatureName == "UrlPatterns"
            ? (c.Detail is null ? "Adresteki karakter kalıpları" : $"Adresteki karakter kalıpları ({c.Detail})")
            : DescribeFeature(c.FeatureName, c.FeatureValue);

    public static string DescribeFeature(string featureName, float value)
    {
        var name = FeatureDisplayNames.TryGetValue(featureName, out var display) ? display : featureName;
        var valueText = featureName switch
        {
            "UsesIpHost" or "HasAtSymbol" or "HasPunycode" or "HasSuspiciousTld" or "HasSuspiciousKeyword"
                or "HasBrandImpersonation" or "IsShortener" or "HasSuspiciousPort" or "CrossDomainRedirect"
                or "IsTyposquat" or "HasTldTypo" or "HasScriptExtension" or "BrandInPath" or "HasEmbeddedTld"
                or "IsFreeHosting" or "HasRandomToken" or "QueryContainsUrl" or "HasWww" or "IsCountryTld" => value >= 0.5f ? "var" : "yok",
            "IsHomepage" => value >= 0.5f ? "evet" : "hayır",
            "BrandLookalikeScore" or "DigitRatio" or "TldRisk" => $"%{Math.Round(value * 100):0}",
            "ShannonEntropy" => $"{value:0.00} bit",
            _ => $"{value:0.##}"
        };

        return $"{name}: {valueText}";
    }

    /// <summary>
    /// Yöntem B'nin doğrusal SHAP katkılarını kullanıcıya yönelik Türkçe XAI metnine çevirir.
    /// Liste biçimi: [0] başlık, [1] özet, [2..] madde işaretleri (arayüzle uyumlu).
    /// Her madde gerçek bir model özelliğine ve o özelliğin bu URL'deki ölçülen değerine dayanır.
    /// </summary>
    public IReadOnlyList<string> BuildMachineLearningXai(
        IReadOnlyList<FeatureContribution> contributions,
        bool isRisky,
        double score,
        CounterfactualInsight? counterfactual = null,
        bool hasBaseline = true)
    {
        if (contributions is null || contributions.Count == 0)
        {
            return Array.Empty<string>();
        }

        var total = contributions.Sum(c => Math.Abs(c.Contribution));
        if (total <= 0)
        {
            return Array.Empty<string>();
        }

        string Share(FeatureContribution c) => $"%{Math.Round(Math.Abs(c.Contribution) / total * 100):0}";

        // Toplam etkinin %3'ünden küçük katkılar gürültüdür; kullanıcıya gösterilmez.
        bool Meaningful(FeatureContribution c) => Math.Abs(c.Contribution) / total >= 0.03;
        var increasing = contributions.Where(c => c.Contribution > 0 && Meaningful(c)).OrderByDescending(c => c.Contribution).Take(3).ToList();
        var decreasing = contributions.Where(c => c.Contribution < 0 && Meaningful(c)).OrderBy(c => c.Contribution).Take(2).ToList();

        var list = new List<string>
        {
            "Yapay Zeka Karar Gerekçesi (SHAP)",
            isRisky
                ? $"Model bu bağlantıya %{score:0.#} zararlı olasılığı verdi. Kararı en çok etkileyen ölçümler aşağıda; yüzdeler toplam etkideki paylarıdır."
                : $"Model bu bağlantıya %{score:0.#} zararlı olasılığı verdi (düşük risk). Kararı en çok etkileyen ölçümler aşağıda."
        };

        foreach (var c in increasing)
        {
            list.Add($"▲ Riski artırdı ({Share(c)}): {Describe(c)}");
        }

        foreach (var c in decreasing)
        {
            list.Add($"▼ Riski azalttı ({Share(c)}): {Describe(c)}");
        }

        if (counterfactual is not null && isRisky)
        {
            var name = FeatureDisplayNames.TryGetValue(counterfactual.FeatureName, out var display) ? display : counterfactual.FeatureName;
            list.Add($"Ne olurdu? '{name}' ölçümü sıradan bir bağlantıdaki gibi olsaydı model skoru %{score:0.#} yerine yaklaşık %{counterfactual.ProbabilityPercent:0.#} olurdu.");
        }

        if (!hasBaseline)
        {
            list.Add("Not: Model taban çizgisi dosyası bulunamadı; katkılar ortalamaya göre değil sıfıra göre hesaplandı.");
        }

        return list.AsReadOnly();
    }
}

/// <summary>
/// Karşı-olgusal açıklama: belirtilen özellik eğitim ortalamasında olsaydı modelin vereceği olasılık (0–100).
/// </summary>
public sealed record CounterfactualInsight(string FeatureName, double ProbabilityPercent);
