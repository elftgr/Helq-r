using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Sade dil raporundaki tek bir gerekçe; her biri doğrulanmış bir bulgu koduna bağlıdır.
/// <paramref name="Consequence"/>: "Size ne olabilir?" sorusunun sabit, bulguya özgü cevabı.
/// </summary>
public sealed record PlainReason(string Severity, string Text, string FindingCode, string? Consequence = null);

/// <summary>
/// Teknik bilgisi olmayan kullanıcı için tek bakışta anlaşılır karar raporu.
/// </summary>
public sealed record CitizenReport(
    string Verdict,
    string VerdictTitle,
    string VerdictSubtitle,
    IReadOnlyList<PlainReason> Reasons,
    IReadOnlyList<string> Advice,
    IReadOnlyList<string> PassedChecks,
    IReadOnlyList<string> NotChecked,
    bool OpenBlocked = false,
    string? BlockReason = null)
{
    /// <summary>Risk düşük ve uyarı küçük: arayüz sonucu yeşil gösterir, uyarı metni aynen kalır.</summary>
    public bool MinorNotice { get; init; }
}

/// <summary>
/// Doğrulanmış bulguları sıradan bir vatandaşın anlayacağı cümlelere çevirir. Uydurma gerekçe üretmez:
/// her gerekçe cümlesi birebir bir <see cref="VerificationStatus.Verified"/> bulguya ve sabit bir şablona dayanır.
/// </summary>
public sealed class PlainLanguageReportBuilder
{
    private static readonly HashSet<string> CriticalCodes = new(StringComparer.Ordinal)
    {
        FindingCodes.ReputationBlocklisted, FindingCodes.PayloadDangerousScheme, FindingCodes.DomainTyposquatting,
        FindingCodes.DomainTldTypo, FindingCodes.UrlXssPayload, FindingCodes.UrlSqliPayload,
        FindingCodes.PageInsecureCredentialForm, FindingCodes.PageBrandContentMismatch, FindingCodes.TlsCertificateInvalid,
        FindingCodes.PageAutoDownload, FindingCodes.UrlHasAtSymbol, FindingCodes.RedirectDowngradeToHttp,
        FindingCodes.DomainBrandImpersonation, FindingCodes.UrlUsesIpHost, FindingCodes.DomainPunycodeIdn,
        FindingCodes.PageFormCrossDomainSubmit, FindingCodes.PageSensitiveOverHttp,
        FindingCodes.PayloadDeviceLink, FindingCodes.PageDeviceLink, FindingCodes.PayloadDeviceCodeLogin,
        FindingCodes.QrNestedCodes, FindingCodes.QrSplitReassembled, FindingCodes.QrDestinationChanged
    };

    /// <summary>Kullanıcı onaylasa bile bağlantının açılmasına izin verilmeyen bulgular.</summary>
    private static readonly string[] OpenBlockingCodes =
    [
        FindingCodes.PayloadDeviceLink, FindingCodes.PageDeviceLink, FindingCodes.QrNestedCodes, FindingCodes.QrSplitReassembled
    ];

    /// <summary>Gösterim önceliği: en tehlikeli ve en anlaşılır gerekçeler önce.</summary>
    private static readonly string[] Priority =
    [
        FindingCodes.PayloadDeviceLink, FindingCodes.PageDeviceLink, FindingCodes.QrNestedCodes,
        FindingCodes.QrSplitReassembled, FindingCodes.QrDestinationChanged, FindingCodes.PayloadDeviceCodeLogin,
        FindingCodes.ReputationBlocklisted, FindingCodes.ReputationIntermediaryListed,
        FindingCodes.PayloadDangerousScheme, FindingCodes.PageInsecureCredentialForm,
        FindingCodes.PageBrandContentMismatch, FindingCodes.DomainTyposquatting, FindingCodes.DomainTldTypo,
        FindingCodes.UrlXssPayload, FindingCodes.UrlSqliPayload, FindingCodes.RedirectDowngradeToHttp,
        FindingCodes.PageSensitiveOverHttp, FindingCodes.PageAutoDownload, FindingCodes.TlsCertificateInvalid,
        FindingCodes.UrlHasAtSymbol, FindingCodes.DomainBrandImpersonation, FindingCodes.DomainPunycodeIdn,
        FindingCodes.DomainEmbeddedTld, FindingCodes.UrlBrandInPath,
        FindingCodes.UrlUsesIpHost, FindingCodes.PageFormCrossDomainSubmit, FindingCodes.DomainFreeHosting,
        FindingCodes.UrlShortenerDetected, FindingCodes.DomainRecentlyRegistered, FindingCodes.RedirectCrossDomain,
        FindingCodes.PageMetaRefreshRedirect, FindingCodes.PageHiddenIframe, FindingCodes.PageObfuscatedScript,
        FindingCodes.UrlPathTraversal, FindingCodes.TlsCertificateNew, FindingCodes.DomainSuspiciousTld,
        FindingCodes.UrlNonHttpsScheme, FindingCodes.PayloadNonUrlAction, FindingCodes.PayloadMalformedUrl,
        FindingCodes.PayloadAppDeepLink, FindingCodes.QrMultipleCodes
    ];

    private static readonly Dictionary<string, Func<TechnicalFinding, string>> Sentences = new(StringComparer.Ordinal)
    {
        [FindingCodes.ReputationBlocklisted] = f => Meta(f, "source", "Usom") switch
        {
            "ThreatIntel" => $"{ListedAddress(f)}, uluslararası tehdit istihbaratı listelerinde zararlı yazılım, oltalama veya dolandırıcılık sitesi olarak kayıtlı.",
            "Local" => $"{ListedAddress(f)}, kurumunuzun yerel kara listesinde zararlı olarak işaretlenmiş.",
            _ => $"{ListedAddress(f)}, Türkiye'nin resmi siber güvenlik merkezi USOM tarafından zararlı olarak listelenmiş."
        },
        [FindingCodes.ReputationIntermediaryListed] = f =>
            $"Kod, {Meta(f, "matched", "ortak bir yönlendirme servisi")} adlı ortak bir yönlendirme servisinden geçiyor ve bu servisin adı uluslararası riskli adres listesinde. Şu an gittiği {Meta(f, "finalHost", "son durak")} ise {(Meta(f, "finalStatus", "clean") == "official" ? "bilinen, resmi bir adres" : "bu listelerde yok")}.",
        [FindingCodes.PayloadDangerousScheme] = _ => "Bu QR kod bir web sitesi değil, telefonunuzda kod çalıştırmaya çalışan bir komut içeriyor.",
        [FindingCodes.PayloadDeviceLink] = f => $"Bu QR kod bir site açmıyor; {Meta(f, "service", "mesajlaşma")} hesabınızı başka birinin cihazına bağlıyor.",
        [FindingCodes.PageDeviceLink] = f => $"Açılan sayfa sizi {Meta(f, "service", "mesajlaşma")} hesabınızı başka bir cihaza bağlayan bir adrese gönderiyor.",
        [FindingCodes.PayloadDeviceCodeLogin] = f => $"Bu QR kod, başka bir cihazın {Meta(f, "service", "hesap")} ile oturum açmasını onaylama adımına götürüyor.",
        [FindingCodes.PayloadAppDeepLink] = f => $"Bu QR kod bir web sitesi değil, telefonunuzdaki bir uygulamayı açıyor ({f.ObservedValue}).",
        [FindingCodes.QrNestedCodes] = _ => "Bu görüntüde iç içe geçmiş, farklı yerlere giden iki QR kod var. Biri masum görünürken diğeri sizi başka yere götürebilir.",
        [FindingCodes.QrMultipleCodes] = f => $"Görüntüde birden fazla QR kod var ({f.ObservedValue}). Hepsini inceledik; burada en riskli olanı görüyorsunuz.",
        [FindingCodes.QrSplitReassembled] = _ => "Bu QR kod parçalara bölünmüş. Parçaları birleştirip okuduk; bu yöntem e-posta güvenlik filtrelerinden kaçmak için kullanılır.",
        [FindingCodes.QrDestinationChanged] = f => $"Bu QR kod {Meta(f, "firstSeen", "daha önce")} tarihinde {Meta(f, "oldSite", "başka bir site")} adresine gidiyordu, şimdi {Meta(f, "newSite", "farklı bir site")} adresine gidiyor.",
        [FindingCodes.PageInsecureCredentialForm] = f => $"Sayfa sizden bilgi istiyor ({f.ObservedValue}) ama bu bilgileri şifrelemeden gönderiyor. Yazdıklarınızı aynı ağdaki biri okuyabilir.",
        [FindingCodes.PageBrandContentMismatch] = f => $"Sayfa kendini {Brand(f)} olarak tanıtıyor ve giriş bilgisi istiyor, ama adres {Brand(f)}'a ait değil.",
        [FindingCodes.DomainTyposquatting] = f => $"Adres, {Meta(f, "brand", "bilinen bir kurum")} adresine çok benziyor ama harfleri farklı ({Meta(f, "label", "")}). Bu, sahte site kurmanın en yaygın yöntemi.",
        [FindingCodes.DomainTldTypo] = f => $"Adresin sonu (.{Meta(f, "tld", "?")}) gerçekte var olmayan bir uzantı; .{Meta(f, "intended", "com")} gibi görünmek için seçilmiş.",
        [FindingCodes.UrlXssPayload] = _ => "Bağlantının içine, açtığınız sitede gizlice kod çalıştırmaya yarayan bir parça eklenmiş. Site gerçek olsa bile oturumunuz çalınabilir.",
        [FindingCodes.UrlSqliPayload] = _ => "Bağlantının içinde bir web sitesinin veritabanına saldırmak için kullanılan kalıp var. Bu bağlantı bir saldırı aracı olarak hazırlanmış.",
        [FindingCodes.UrlPathTraversal] = _ => "Bağlantı, sitenin gizli sistem dosyalarına ulaşmaya çalışan bir kalıp içeriyor.",
        [FindingCodes.RedirectDowngradeToHttp] = _ => "Bağlantı sizi önce güvenli (https) bir adrese, sonra şifresiz (http) bir adrese yönlendiriyor. Bu, bilgilerinizi okunabilir hale getirmenin bilinen bir yolu.",
        [FindingCodes.PageSensitiveOverHttp] = f => $"Sayfa '{f.ObservedValue}' ile ilgili görünüyor ama şifresiz (http) bağlantı kullanıyor. Gerçek bankalar ve kurumlar her zaman https kullanır.",
        [FindingCodes.PageAutoDownload] = f => $"Bağlantı bir sayfa açmak yerine telefonunuza dosya indiriyor ({f.ObservedValue}).",
        [FindingCodes.TlsCertificateInvalid] = f => $"Sitenin güvenlik sertifikasında sorun var: {f.ObservedValue}. Tarayıcınız da bu siteye 'güvenli değil' der.",
        [FindingCodes.UrlHasAtSymbol] = _ => "Adreste '@' işareti var. Bu hile, adresin başındaki tanıdık ismi göstermelik yapar; gerçek hedef '@' işaretinden sonraki kısımdır.",
        [FindingCodes.DomainBrandImpersonation] = f => $"Adreste '{Meta(f, "brand", "bir marka")}' adı geçiyor ama site o kuruma ait değil.",
        [FindingCodes.DomainPunycodeIdn] = _ => "Adreste Latin harflerine benzeyen farklı alfabelerden harfler var. Gözle fark edilmeyen sahte bir adres olabilir.",
        [FindingCodes.UrlUsesIpHost] = _ => "Adres bir isim yerine yalnızca sayılardan (IP adresi) oluşuyor. Gerçek kurumlar böyle adres kullanmaz.",
        [FindingCodes.PageFormCrossDomainSubmit] = f => $"Sayfadaki form, girdiğiniz bilgileri başka bir siteye ({f.ObservedValue}) gönderiyor.",
        [FindingCodes.DomainEmbeddedTld] = f => $"Adresin başında '{Meta(f, "fake", "tanıdık bir site")}' yazıyor ama asıl alan adı {Meta(f, "real", "başka bir site")}. Bu, adresi gerçek gibi göstermek için yapılan bir hile.",
        [FindingCodes.UrlBrandInPath] = f => $"Bağlantıda '{Meta(f, "brand", "bir marka")}' adı ve giriş/doğrulama kelimeleri geçiyor ama site o markaya ait değil.",
        [FindingCodes.DomainFreeHosting] = f => f.EvidenceMetadata.TryGetValue("formService", out var form)
            ? $"Bu, {form} ile hazırlanmış bir form. Adres resmi, ama bu serviste herkes form açabilir; formu kimin hazırladığı adresten anlaşılmaz."
            : $"Site, herkesin ücretsiz sayfa açabildiği bir platformda ({Meta(f, "platform", f.ObservedValue)}). Adres büyük bir şirkete ait gibi görünse de sayfayı herhangi biri hazırlamış olabilir.",
        [FindingCodes.UrlShortenerDetected] = f => $"Bu bir kısaltılmış bağlantı ({f.ObservedValue}). Gerçekte nereye gittiği adresinden anlaşılmaz.",
        [FindingCodes.DomainRecentlyRegistered] = f => $"Site çok yeni açılmış ({f.ObservedValue}). Sahte siteler genellikle birkaç günlüktür.",
        [FindingCodes.RedirectCrossDomain] = f => $"Bağlantı sizi başka bir siteye yönlendiriyor ({f.ObservedValue}).",
        [FindingCodes.PageMetaRefreshRedirect] = f => $"Sayfa açılır açılmaz sizi başka bir adrese gönderiyor ({f.ObservedValue}).",
        [FindingCodes.PageHiddenIframe] = _ => "Sayfada görünmeyen gizli bir pencere var; arka planda başka bir içerik yükleniyor.",
        [FindingCodes.PageObfuscatedScript] = _ => "Sayfanın kodu okunmasın diye bilerek karıştırılmış. Zararlı sitelerde sık görülür.",
        [FindingCodes.TlsCertificateNew] = f => $"Sitenin güvenlik sertifikası çok yeni ({f.ObservedValue}).",
        [FindingCodes.DomainSuspiciousTld] = f => $"Adresin uzantısı ({f.ObservedValue}) dolandırıcılıkta sık kullanılan ucuz bir uzantı.",
        [FindingCodes.UrlNonHttpsScheme] = _ => "Bağlantı şifresiz (http) bir adres. Bu sayfaya kişisel bilgi girmeyin.",
        [FindingCodes.PayloadNonUrlAction] = f => $"Bu QR kod bir web sitesi değil, telefonunuzda doğrudan bir işlem başlatıyor ({f.ObservedValue}).",
        [FindingCodes.PayloadMalformedUrl] = _ => "QR koddaki adres bozuk veya standart dışı yazılmış."
    };

    /// <summary>"Size ne olabilir?" — her bulgunun kullanıcıya somut etkisi (sabit şablon, uydurma yok).</summary>
    private static readonly Dictionary<string, string> Consequences = new(StringComparer.Ordinal)
    {
        [FindingCodes.ReputationBlocklisted] = "Bu siteye girenlerin bilgileri çalındığı veya cihazlarına zararlı yazılım bulaştığı daha önce tespit edildi.",
        [FindingCodes.ReputationIntermediaryListed] = "Kodu oluşturan kişi hedefi sonradan değiştirebilir. Aynı kod yarın sizi başka bir siteye götürebilir.",
        [FindingCodes.PayloadDangerousScheme] = "Telefonunuzda sizin izniniz olmadan işlem yapılabilir.",
        [FindingCodes.PayloadDeviceLink] = "Bağlanan kişi mesajlarınızı okuyabilir ve sizin adınıza yazabilir. Siz telefonunuzda bir şey fark etmeyebilirsiniz.",
        [FindingCodes.PageDeviceLink] = "Bağlanan kişi mesajlarınızı okuyabilir ve sizin adınıza yazabilir. Siz telefonunuzda bir şey fark etmeyebilirsiniz.",
        [FindingCodes.PayloadDeviceCodeLogin] = "Size verilen kodu girerseniz, kodu gönderen kişi şifrenizi bilmeden hesabınıza girebilir.",
        [FindingCodes.PayloadAppDeepLink] = "Uygulamada sizden bir onay, ödeme veya bağlama işlemi istenebilir.",
        [FindingCodes.QrNestedCodes] = "Güvenlik kontrolü temiz kodu görürken telefonunuz zararlı olanı açabilir.",
        [FindingCodes.QrSplitReassembled] = "E-posta güvenliği bu kodu görmediği için sizi uyaramaz; sahte bir giriş sayfasına gidebilirsiniz.",
        [FindingCodes.QrDestinationChanged] = "Daha önce güvenli bulduğunuz bir kod sizi artık sahte bir siteye götürüyor olabilir.",
        [FindingCodes.PageInsecureCredentialForm] = "Aynı Wi-Fi ağındaki biri (kafe, otobüs, AVM) yazdığınız şifreyi veya kart numarasını görebilir.",
        [FindingCodes.PageBrandContentMismatch] = "Girdiğiniz şifre ve kart bilgileri bankaya değil dolandırıcılara gider. Hesabınız boşaltılabilir.",
        [FindingCodes.DomainTyposquatting] = "Gerçek siteye girdiğinizi sanıp şifrenizi dolandırıcılara verebilirsiniz.",
        [FindingCodes.DomainTldTypo] = "Gerçek siteye girdiğinizi sanıp bilgilerinizi sahte bir siteye verebilirsiniz.",
        [FindingCodes.UrlXssPayload] = "Gerçek sitedeki hesabınız ele geçirilebilir; ekranda sahte bir giriş kutusu çıkabilir.",
        [FindingCodes.UrlSqliPayload] = "Bu bağlantı, siteye saldırmak için hazırlanmış. Tıklayan kişi saldırıya alet edilebilir.",
        [FindingCodes.UrlPathTraversal] = "Bu bağlantı, siteye saldırmak için hazırlanmış. Tıklayan kişi saldırıya alet edilebilir.",
        [FindingCodes.RedirectDowngradeToHttp] = "Yazdığınız bilgiler yolda okunabilir veya değiştirilebilir.",
        [FindingCodes.PageSensitiveOverHttp] = "Yazdığınız bilgiler yolda okunabilir.",
        [FindingCodes.PageAutoDownload] = "Telefonunuza veya bilgisayarınıza virüs, casus yazılım bulaşabilir.",
        [FindingCodes.TlsCertificateInvalid] = "Siteyle aranıza birinin girip bilgilerinizi okuması mümkün olabilir.",
        [FindingCodes.UrlHasAtSymbol] = "Tanıdık bir siteye gittiğinizi sanırken bambaşka bir siteye gidebilirsiniz.",
        [FindingCodes.DomainBrandImpersonation] = "Kurumun kendisi olduğunu sanıp bilgilerinizi yabancı birine verebilirsiniz.",
        [FindingCodes.DomainPunycodeIdn] = "Adres gözle gerçeğinden ayırt edilemeyebilir; sahte siteye bilgi verebilirsiniz.",
        [FindingCodes.UrlUsesIpHost] = "Kim tarafından işletildiği belli olmayan bir sunucuya bağlanırsınız.",
        [FindingCodes.PageFormCrossDomainSubmit] = "Yazdığınız bilgiler gördüğünüz siteye değil, başka birine gider.",
        [FindingCodes.DomainEmbeddedTld] = "Gerçek siteye girdiğinizi sanıp şifrenizi veya kart bilginizi dolandırıcılara verebilirsiniz.",
        [FindingCodes.UrlBrandInPath] = "Markanın giriş sayfası sanıp bilgilerinizi yabancı bir siteye girebilirsiniz.",
        [FindingCodes.DomainFreeHosting] = "Sayfayı kimin açtığı belli değil; dolandırıcılar bu servisleri sık kullanır.",
        [FindingCodes.UrlShortenerDetected] = "Tıklamadan önce nereye gideceğinizi göremezsiniz.",
        [FindingCodes.DomainRecentlyRegistered] = "Dolandırıcılık siteleri genellikle birkaç gün açık kalıp kapatılır.",
        [FindingCodes.PageHiddenIframe] = "Haberiniz olmadan başka bir site arka planda çalışabilir.",
        [FindingCodes.DomainSuspiciousTld] = "Bu uzantılar çok ucuz olduğu için dolandırıcılar kullan-at sahte siteler açar.",
        [FindingCodes.UrlNonHttpsScheme] = "Ortak Wi-Fi ağlarında yazdıklarınız başkaları tarafından görülebilir."
    };

    private static readonly Dictionary<string, string> NotCheckedSentences = new(StringComparer.Ordinal)
    {
        [FindingCodes.PageInspectionFailed] = "Sayfanın içine bakılamadı (site yanıt vermedi veya erişim engellendi). Değerlendirme yalnızca adrese dayanıyor.",
        [FindingCodes.ReputationCheckFailed] = "Kara liste veya sitenin ne zaman açıldığı kontrol edilemedi.",
        [FindingCodes.RedirectCheckSkipped] = "Bağlantının sonunda nereye gittiği takip edilmedi.",
        [FindingCodes.RedirectCheckTimeout] = "Bağlantının gittiği yer zamanında yanıt vermedi.",
        [FindingCodes.RedirectCheckDnsFailed] = "Bu adres internette bulunamadı (kapatılmış veya hiç var olmamış olabilir).",
        [FindingCodes.RedirectCheckNetworkError] = "Bağlantının gittiği yere ulaşılamadı.",
        [FindingCodes.RedirectCheckSsrfBlocked] = "Bağlantı iç ağdaki bir adrese gitmeye çalıştığı için güvenlik nedeniyle takip edilmedi."
    };

    public CitizenReport Build(
        ParsedPayload payload,
        IEnumerable<TechnicalFinding> findings,
        RiskLevel overallRisk,
        PageInspectionSummary? inspection = null,
        bool reputationChecked = false)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(findings);

        var all = findings.Where(f => f is not null).ToList();
        var verified = all.Where(f => f.IsVerified)
            .GroupBy(f => f.Code, StringComparer.Ordinal)
            .Select(g => g.First())
            .ToList();

        var reasons = verified
            .Where(f => Sentences.ContainsKey(f.Code))
            .OrderBy(f => Array.IndexOf(Priority, f.Code) is var i && i >= 0 ? i : int.MaxValue)
            .Select(f => new PlainReason(
                CriticalCodes.Contains(f.Code) ? "critical" : "warning",
                Sentences[f.Code](f),
                f.Code,
                Consequences.GetValueOrDefault(f.Code)))
            .ToList();

        var codes = verified.Select(f => f.Code).ToHashSet(StringComparer.Ordinal);
        var notChecked = all.Where(f => !f.IsVerified)
            .Select(f => f.Code == FindingCodes.ReputationCheckFailed
                ? f.ObservedValue.StartsWith("Kara liste", StringComparison.Ordinal)
                    ? "Kara listelere bakılamadı."
                    : "Sitenin ne zaman açıldığı öğrenilemedi (birçok uzantı bu bilgiyi vermez)."
                : NotCheckedSentences.GetValueOrDefault(f.Code, "Bir kontrol tamamlanamadı."))
            .Distinct()
            .ToList();

        if (inspection is { Completed: true } && HidPage(inspection))
        {
            notChecked.Add("Sayfanın içine bakılamadı: site, kontrolümüze sayfayı göstermeyip başka bir adrese yönlendirdi.");
        }

        var isUrl = payload.PayloadType == PayloadType.Url;
        var siteUnreachable = all.Any(f => !f.IsVerified &&
            f.Code is FindingCodes.RedirectCheckTimeout or FindingCodes.RedirectCheckNetworkError or FindingCodes.RedirectCheckDnsFailed);
        var knownOwner = isUrl && QRGuard.Core.Analyzers.DomainAnalyzer.IsKnownOwner(payload.Host);
        var intermediary = verified.FirstOrDefault(f => f.Code == FindingCodes.ReputationIntermediaryListed);
        var formService = verified.FirstOrDefault(f => f.Code == FindingCodes.DomainFreeHosting)
            ?.EvidenceMetadata.GetValueOrDefault("formService");
        var (verdict, title, subtitle) = (overallRisk, isUrl) switch
        {
            _ when codes.Contains(FindingCodes.PayloadDeviceLink) || codes.Contains(FindingCodes.PageDeviceLink) =>
                ("danger", "🛑 Bu kodu okutmayın: hesabınız ele geçirilebilir", "Bu kod bir site açmak yerine hesabınızı başka bir cihaza bağlıyor."),
            _ when codes.Contains(FindingCodes.QrNestedCodes) =>
                ("danger", "🛑 Bu kodu okutmayın: iç içe iki QR var", "Aynı görüntüde farklı yerlere giden iki kod gizlenmiş."),
            _ when codes.Contains(FindingCodes.QrSplitReassembled) =>
                ("danger", "🛑 Bu kodu okutmayın: parçalanmış QR", "Kod, güvenlik filtrelerinden kaçacak şekilde parçalara bölünmüş."),
            _ when codes.Contains(FindingCodes.QrDestinationChanged) =>
                (overallRisk == RiskLevel.High ? "danger" : "caution", "⚠️ Bu QR kodun hedefi değişmiş", "Kod, daha önce okuttuğunuzda başka bir siteye gidiyordu."),
            (_, false) when payload.PayloadType is PayloadType.PlainText or PayloadType.Unknown or PayloadType.VCard =>
                ("info", "Bu QR kod bir bağlantı değil", "İçerik yalnızca metin; açılacak bir site yok."),
            (RiskLevel.High, _) =>
                ("danger", "🛑 Bu bağlantıyı açmayın", "Sahte veya zararlı bir siteye ait güçlü işaretler bulundu."),
            (RiskLevel.Medium, _) when intermediary is not null =>
                ("caution", "⚠️ Dikkatli olun",
                    $"Kod şu an {Meta(intermediary, "finalHost", "başka bir site")} adresine gidiyor; {(Meta(intermediary, "finalStatus", "clean") == "official" ? "bu bilinen, resmi bir adres" : "orada bir sorun görmedik")}. Dikkat edilecek nokta, aradaki {Meta(intermediary, "matched", "yönlendirme")} servisi."),
            (RiskLevel.Medium, _) when formService is not null && reasons.All(r => r.Severity != "critical") =>
                ("caution", "⚠️ Dikkatli olun",
                    $"Adres {formService} servisine ait ve resmi. Formu kimin hazırladığını ise adresten bilemeyiz; doldurmadan önce göndereni doğrulayın."),
            (RiskLevel.Medium, true) when reasons.Count == 0 =>
                ("caution", "⚠️ Dikkatli olun",
                    "Belirli bir tehlike işareti bulmadık, ama adresin yazılışı daha önce görülen zararlı adreslere benziyor. Göndereni tanımıyorsanız bilgi girmeyin."),
            (RiskLevel.Medium, _) =>
                ("caution", "⚠️ Dikkatli olun", "Kesin bir tehlike yok ama şüpheli işaretler var. Bilgi girmeden önce aşağıdakileri okuyun."),
            _ when reasons.Any(r => r.Severity == "critical") =>
                ("caution", "⚠️ Dikkatli olun", "Puan düşük ama dikkat etmeniz gereken bir işaret var."),
            _ when isUrl && siteUnreachable && knownOwner =>
                ("caution", "⚠️ Adres güvenilir, sayfaya ulaşılamadı", "Adres bilinen bir kuruma ait, ama sayfayı şu an açamadığımız için içine bakamadık."),
            _ when isUrl && siteUnreachable =>
                ("caution", "⚠️ Site kontrol edilemedi", "Siteye ulaşamadığımız için güvenli olduğunu doğrulayamadık. Açmanız gerekirse hiçbir bilgi girmeyin."),
            _ when reasons.Count > 0 =>
                ("caution", "⚠️ Küçük bir uyarı var", "Ciddi bir tehlike işareti yok ama aşağıdaki noktaya dikkat edin."),
            _ =>
                ("safe", "✅ Belirgin bir tehlike bulunmadı", "Yaptığımız kontrollerde sorun görmedik. Yine de şifre girmeden önce adres çubuğuna bakın.")
        };

        return new CitizenReport(
            verdict,
            title,
            subtitle,
            reasons.Take(5).ToList(),
            BuildAdvice(codes, verdict, formService is not null),
            BuildPassedChecks(payload, codes, inspection, reputationChecked, siteUnreachable),
            notChecked,
            OpenBlockingCodes.Any(codes.Contains),
            BuildBlockReason(codes))
        {
            MinorNotice = overallRisk == RiskLevel.Low && verdict == "caution" && (!siteUnreachable || knownOwner) &&
                          !codes.Contains(FindingCodes.QrDestinationChanged) && reasons.All(r => r.Severity != "critical")
        };
    }

    private static string? BuildBlockReason(HashSet<string> codes) =>
        codes.Contains(FindingCodes.PayloadDeviceLink) || codes.Contains(FindingCodes.PageDeviceLink)
            ? "Hesabınızı başka bir cihaza bağladığı için açma engellendi."
            : codes.Contains(FindingCodes.QrNestedCodes)
                ? "İç içe iki farklı QR kod bulunduğu için açma engellendi."
                : codes.Contains(FindingCodes.QrSplitReassembled)
                    ? "QR kod parçalara bölünmüş olduğu için açma engellendi."
                    : null;

    private static List<string> BuildAdvice(HashSet<string> codes, string verdict, bool isForm)
    {
        var advice = new List<string>();

        bool Any(params string[] c) => c.Any(codes.Contains);

        if (Any(FindingCodes.PayloadDeviceLink, FindingCodes.PageDeviceLink))
        {
            advice.Add("Bu kodu bilgisayarınızda, resmi uygulamayı kurarken kendiniz açmadıysanız kesinlikle okutmayın.");
            advice.Add("Daha önce okuttuysanız uygulamada Ayarlar > Bağlı Cihazlar bölümünü açın ve tanımadığınız cihazları kaldırın.");
        }

        if (Any(FindingCodes.PayloadDeviceCodeLogin))
        {
            advice.Add("Bu girişi siz başlatmadıysanız devam etmeyin ve size gönderilen hiçbir kodu girmeyin.");
        }

        if (Any(FindingCodes.QrDestinationChanged))
        {
            advice.Add("Kodun sahibine (işletme, okul, kurum) hedefin neden değiştiğini sorun; öğrenene kadar bilgi girmeyin.");
        }

        if (isForm)
        {
            advice.Add("Formun, adı geçen kurumun kendi sitesinde veya resmi hesabında duyurulduğunu kontrol edin.");
            advice.Add("Bir form sizden şifre, kart bilgisi veya SMS ile gelen kodu isterse doldurmayın.");
        }

        if ((!isForm && Any(FindingCodes.DomainFreeHosting)) ||
            Any(FindingCodes.DomainTyposquatting, FindingCodes.DomainBrandImpersonation, FindingCodes.PageBrandContentMismatch,
                FindingCodes.DomainTldTypo, FindingCodes.DomainEmbeddedTld, FindingCodes.UrlBrandInPath))
        {
            advice.Add("Kuruma ulaşmak istiyorsanız resmi uygulamasını kullanın veya adresini tarayıcıya kendiniz yazın.");
        }

        if (Any(FindingCodes.PageInsecureCredentialForm, FindingCodes.PageSensitiveOverHttp, FindingCodes.PageFormCrossDomainSubmit,
                FindingCodes.RedirectDowngradeToHttp, FindingCodes.TlsCertificateInvalid) ||
            (verdict == "danger" && !Any(FindingCodes.PayloadDeviceLink)))
        {
            advice.Add("Bu sayfaya şifre, kart bilgisi, T.C. kimlik numarası veya SMS ile gelen kodu girmeyin.");
        }

        if (Any(FindingCodes.PageAutoDownload))
        {
            advice.Add("İnen dosyayı açmayın ve kurmayın. Uygulamaları yalnızca resmi uygulama mağazasından indirin.");
        }

        if (Any(FindingCodes.UrlXssPayload, FindingCodes.UrlSqliPayload, FindingCodes.UrlPathTraversal))
        {
            advice.Add("Bu bağlantı, gerçek bir siteye saldırmak için hazırlanmış. Açmayın; QR kodun asıl sahibine bildirin.");
        }

        if (Any(FindingCodes.ReputationIntermediaryListed))
        {
            advice.Add("Açtığınızda adres çubuğunda yukarıda yazan son durağı görmüyorsanız sayfayı kapatın.");
            advice.Add("Aynı kodu başka bir gün okutacaksanız önce yeniden kontrol edin; hedefi değişmiş olabilir.");
        }

        if (Any(FindingCodes.UrlShortenerDetected))
        {
            advice.Add("Kısaltılmış bağlantılarda gideceğiniz yeri yukarıdaki 'Yönlendirme Zinciri' bölümünden kontrol edin.");
        }

        if (verdict is "danger" or "caution")
        {
            advice.Add("QR kod bir afiş veya masa üzerindeyse, üstüne yapıştırılmış sahte bir etiket olabilir; işletmeye haber verin.");
        }

        if (verdict == "danger")
        {
            advice.Add("Şüpheli bağlantıları USOM'a (usom.gov.tr) bildirebilirsiniz.");
        }

        if (verdict == "safe")
        {
            advice.Add("Site güvenli görünse bile, beklemediğiniz bir ödeme veya şifre isteği gelirse işlemi durdurun.");
        }

        return advice;
    }

    private static List<string> BuildPassedChecks(ParsedPayload payload, HashSet<string> codes, PageInspectionSummary? inspection, bool reputationChecked, bool siteUnreachable)
    {
        var passed = new List<string>();
        if (payload.PayloadType != PayloadType.Url)
        {
            return passed;
        }

        // Site hiç yanıt vermediyse şifreli bağlantı doğrulanmış sayılmaz; yalnızca adres https ile yazılmış demektir.
        if (!siteUnreachable && string.Equals(payload.Scheme, "https", StringComparison.OrdinalIgnoreCase) &&
            !codes.Contains(FindingCodes.RedirectDowngradeToHttp) && !codes.Contains(FindingCodes.TlsCertificateInvalid))
        {
            passed.Add("Bağlantı şifreli (https).");
        }

        if (!codes.Overlaps(new[] { FindingCodes.DomainTyposquatting, FindingCodes.DomainBrandImpersonation,
                FindingCodes.DomainTldTypo, FindingCodes.DomainPunycodeIdn, FindingCodes.PageBrandContentMismatch }))
        {
            passed.Add("Bilinen bir banka veya kurumu taklit eden bir adres bulunmadı.");
        }

        if (inspection is { TitleFromVideoService: true })
        {
            passed.Add("Video YouTube'da bulundu ve başlığı okundu.");
        }

        // 3xx yanıtta sayfanın kendisi görülmemiştir; "form yok" denemez.
        if (inspection is { Completed: true } && !HidPage(inspection))
        {
            passed.Add(inspection.HasPasswordField || inspection.HasCardField || inspection.HasIdentityField
                ? "Sayfa güvenli ön ziyaretle incelendi (sayfada bilgi isteyen bir form var)."
                : "Sayfa güvenli ön ziyaretle incelendi; şifre veya kart bilgisi isteyen bir form yok.");
        }

        if (reputationChecked && !codes.Contains(FindingCodes.ReputationBlocklisted) &&
            !codes.Contains(FindingCodes.ReputationIntermediaryListed))
        {
            passed.Add("Adres USOM ve tehdit istihbaratı kara listelerinde yok.");
        }

        return passed;
    }

    private static bool HidPage(PageInspectionSummary inspection) => inspection.StatusCode is >= 300 and < 400;

    private static string ListedAddress(TechnicalFinding f) =>
        f.EvidenceMetadata.TryGetValue("matched", out var matched) && !string.IsNullOrWhiteSpace(matched)
            ? $"Bu adres ({matched})"
            : "Bu adres";

    private static string Meta(TechnicalFinding f, string key, string fallback) =>
        f.EvidenceMetadata.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : fallback;

    private static string Brand(TechnicalFinding f)
    {
        var observed = f.ObservedValue;
        var idx = observed.IndexOf(" (", StringComparison.Ordinal);
        var name = idx > 0 ? observed[..idx] : observed;
        return System.Globalization.CultureInfo.GetCultureInfo("tr-TR").TextInfo.ToTitleCase(name);
    }
}
