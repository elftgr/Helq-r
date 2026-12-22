using System.Collections.ObjectModel;
using System.Diagnostics;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Yöntem A: Yalnızca doğrulanmış teknik bulguların deterministik kural ağırlıklarıyla risk puanı (0–100) hesaplar.
/// </summary>
public sealed class MethodARuleEngine
{
    public const double MediumRiskThreshold = 30.0;
    public const double HighRiskThreshold = 60.0;

    /// <summary>
    /// Doğrulanmış teknik bulgu kodları için varsayılan kural ağırlık tablosu.
    /// </summary>
    public static IReadOnlyDictionary<string, int> DefaultRuleWeights { get; } =
        new ReadOnlyDictionary<string, int>(new Dictionary<string, int>(StringComparer.Ordinal)
        {
            // Tehlikeli şema (javascript:, data:, file:) tek başına yüksek risktir.
            [FindingCodes.PayloadDangerousScheme] = 100,
            // Okutan kişinin hesabını başka bir cihaza bağlayan kod (Signal, WhatsApp, Telegram...).
            [FindingCodes.PayloadDeviceLink] = 100,
            [FindingCodes.PageDeviceLink] = 100,
            // Farklı içerikli iç içe iki kodun ve parçalanmış kodun bilinen meşru kullanımı yoktur.
            [FindingCodes.QrNestedCodes] = 70,
            [FindingCodes.QrSplitReassembled] = 60,
            [FindingCodes.QrDestinationChanged] = 45,
            [FindingCodes.PayloadDeviceCodeLogin] = 45,
            [FindingCodes.PayloadAppDeepLink] = 30,
            [FindingCodes.QrMultipleCodes] = 10,
            // Bilinen bir markanın harf hatası / harf yer değiştirmesiyle taklit edilmesi (ör. miscoroft.com, edevelt.org).
            [FindingCodes.DomainTyposquatting] = 60,
            // Gerçekte var olmayan, yaygın uzantıya benzeyen TLD (ör. google.coms, paypal.con).
            [FindingCodes.DomainTldTypo] = 45,
            // Resmi kara listede (USOM) yer alan adres.
            [FindingCodes.ReputationBlocklisted] = 100,
            // Listede olan yalnızca aradaki ortak QR/kısaltma servisi; son durak ayrıca kontrol edildi ve temiz.
            // Yönlendirme bulgularıyla (10 + 20) birlikte orta risk verir; başka şüpheli işaret varsa yükselir.
            [FindingCodes.ReputationIntermediaryListed] = 10,
            // URL içinde gerçek bir siteye yöneltilmiş saldırı kodu (yansıtılan XSS / SQL enjeksiyonu).
            [FindingCodes.UrlXssPayload] = 70,
            [FindingCodes.UrlSqliPayload] = 70,
            [FindingCodes.UrlPathTraversal] = 45,
            // Ön ziyaret: şifre/kart formu şifresiz (HTTP) bağlantı üzerinden.
            [FindingCodes.PageInsecureCredentialForm] = 70,
            [FindingCodes.PageBrandContentMismatch] = 45,
            [FindingCodes.TlsCertificateInvalid] = 45,
            [FindingCodes.PageSensitiveOverHttp] = 40,
            [FindingCodes.PageAutoDownload] = 40,
            [FindingCodes.PageFormCrossDomainSubmit] = 35,
            [FindingCodes.DomainFreeHosting] = 30,
            // "usps.com-parcel.vip": adresin başına sahte bir alan adı yerleştirilmiş.
            [FindingCodes.DomainEmbeddedTld] = 50,
            // Marka adı yolda + hassas işlem kelimesi (ör. /santander/login) resmi olmayan bir sitede.
            [FindingCodes.UrlBrandInPath] = 25,
            [FindingCodes.DomainRecentlyRegistered] = 25,
            [FindingCodes.PageHiddenIframe] = 20,
            [FindingCodes.PageObfuscatedScript] = 20,
            [FindingCodes.PageMetaRefreshRedirect] = 15,
            [FindingCodes.TlsCertificateNew] = 15,
            [FindingCodes.DomainBrandImpersonation] = 35,
            [FindingCodes.UrlUsesIpHost] = 30,
            [FindingCodes.UrlHasAtSymbol] = 30,
            [FindingCodes.DomainPunycodeIdn] = 25,
            [FindingCodes.RedirectDowngradeToHttp] = 40,
            [FindingCodes.PayloadMalformedUrl] = 25,
            [FindingCodes.UrlShortenerDetected] = 30,
            [FindingCodes.RedirectCrossDomain] = 20,
            [FindingCodes.DomainSuspiciousTld] = 25,
            [FindingCodes.UrlSuspiciousPort] = 20,
            [FindingCodes.RedirectMaxHopsExceeded] = 20,
            [FindingCodes.UrlEncodedObfuscation] = 15,
            [FindingCodes.UrlNonHttpsScheme] = 15,
            [FindingCodes.UrlHighEntropy] = 15,
            [FindingCodes.UrlExcessiveSubdomains] = 20,
            [FindingCodes.PayloadNonUrlAction] = 15,
            [FindingCodes.UrlSuspiciousKeyword] = 20,
            [FindingCodes.UrlExcessiveLength] = 10,
            [FindingCodes.UrlExcessiveQueryParams] = 10,
            [FindingCodes.DomainExcessiveHyphens] = 20,
            [FindingCodes.DomainNumericHeavy] = 15,
            [FindingCodes.RedirectChainDetected] = 10
        });

    public IReadOnlyDictionary<string, int> RuleWeights { get; }

    public MethodARuleEngine(IReadOnlyDictionary<string, int>? customWeights = null)
    {
        var source = customWeights ?? DefaultRuleWeights;
        var validated = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var (code, weight) in source)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(code);
            if (weight < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(customWeights), weight, $"Rule weight for '{code}' cannot be negative.");
            }

            validated[code.Trim()] = weight;
        }

        RuleWeights = new ReadOnlyDictionary<string, int>(validated);
    }

    /// <summary>
    /// Sayısal risk puanını (0–100) standart eşiklere göre risk seviyesine dönüştürür.
    /// </summary>
    public static RiskLevel ClassifyRiskLevel(double score)
    {
        if (score >= HighRiskThreshold)
        {
            return RiskLevel.High;
        }

        if (score >= MediumRiskThreshold)
        {
            return RiskLevel.Medium;
        }

        return RiskLevel.Low;
    }

    /// <summary>
    /// Yalnızca <see cref="VerificationStatus.Verified"/> durumundaki bulguları puanlar; doğrulanamamış bulguları yoksayar.
    /// </summary>
    public MethodAResult Evaluate(IEnumerable<TechnicalFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var sw = Stopwatch.StartNew();
        var appliedRules = new List<RuleContribution>();
        var seenCodes = new HashSet<string>(StringComparer.Ordinal);
        double totalScore = 0;
        var all = findings.ToList();
        // Kısaltılmış bağlantı zaten başka siteye yönlendirmek demektir; aynı olgu üç ayrı kuraldan puan almaz.
        var isShortLink = all.Any(f => f is { IsVerified: true, Code: FindingCodes.UrlShortenerDetected });

        foreach (var finding in all)
        {
            if (finding is null || !finding.IsVerified)
            {
                continue;
            }

            if (isShortLink && finding.Code is (FindingCodes.RedirectChainDetected or FindingCodes.RedirectCrossDomain))
            {
                continue;
            }

            if (!seenCodes.Add(finding.Code))
            {
                continue;
            }

            if (RuleWeights.TryGetValue(finding.Code, out var weight) && weight > 0)
            {
                totalScore += weight;
                appliedRules.Add(new RuleContribution(finding.Code, weight, finding.ObservedValue));
            }
        }

        var clampedScore = Math.Min(100.0, totalScore);
        sw.Stop();

        return new MethodAResult(
            score: clampedScore,
            riskLevel: ClassifyRiskLevel(clampedScore),
            appliedRules: appliedRules,
            elapsedMs: sw.ElapsedMilliseconds);
    }
}
