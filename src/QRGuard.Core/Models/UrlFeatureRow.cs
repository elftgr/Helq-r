namespace QRGuard.Core.Models;

/// <summary>
/// ML.NET eğitim ve tahmin hattı için sabit sayısal özellik vektörü.
/// </summary>
public sealed class UrlFeatureRow
{
    public bool Label { get; set; }

    /// <summary>
    /// Karakter kalıbı (n-gram) modeli için sadeleştirilmiş adres: şema yok, küçük harf, rakamlar '0'.
    /// Sayısal özellik değildir; <see cref="FeatureColumnNames"/> listesine girmez.
    /// </summary>
    public string UrlText { get; set; } = string.Empty;

    /// <summary>XAI'de karakter kalıplarının toplam katkısını temsil eden sanal özellik adı.</summary>
    public const string UrlPatternsFeatureName = "UrlPatterns";

    public float UrlLength { get; set; }
    public float HostLength { get; set; }
    public float PathLength { get; set; }
    public float QueryLength { get; set; }
    public float SubdomainCount { get; set; }
    public float DotCount { get; set; }
    public float HyphenCount { get; set; }
    public float DigitRatio { get; set; }
    public float SpecialCharCount { get; set; }
    public float QueryParamCount { get; set; }
    public float ShannonEntropy { get; set; }
    public float UsesIpHost { get; set; }
    public float HasAtSymbol { get; set; }
    public float HasPunycode { get; set; }
    public float HasSuspiciousTld { get; set; }
    public float HasSuspiciousKeyword { get; set; }
    public float HasBrandImpersonation { get; set; }
    public float IsShortener { get; set; }
    public float HasSuspiciousPort { get; set; }
    public float RedirectHopCount { get; set; }
    public float CrossDomainRedirect { get; set; }

    // Marka taklidi ve alan adı yapısı özellikleri (harf hatalı taklitleri modelin görebilmesi için)
    public float BrandLookalikeScore { get; set; }
    public float IsTyposquat { get; set; }
    public float HasTldTypo { get; set; }
    public float RegistrableLabelLength { get; set; }

    // Gerçek oltalama verisiyle eklenen yapı özellikleri (Etap 4)
    public float PathDepth { get; set; }
    public float HasScriptExtension { get; set; }
    public float SuspiciousKeywordCount { get; set; }
    public float BrandInPath { get; set; }
    public float HasEmbeddedTld { get; set; }
    public float IsFreeHosting { get; set; }
    public float HostDigitCount { get; set; }
    public float LongestHostToken { get; set; }
    public float LongestPathToken { get; set; }
    public float HasRandomToken { get; set; }
    public float IsHomepage { get; set; }
    public float QueryContainsUrl { get; set; }
    public float HostTokenCount { get; set; }
    public float HasWww { get; set; }
    public float IsCountryTld { get; set; }
    public float TldRisk { get; set; }
    public float MaxConsonantRun { get; set; }
    public float RegistrableLabelEntropy { get; set; }

    /// <summary>
    /// ML.NET özellik birleştirme (Concatenate) adımında kullanılan sabit sütun adları listesi.
    /// </summary>
    public static readonly string[] FeatureColumnNames =
    [
        nameof(UrlLength),
        nameof(HostLength),
        nameof(PathLength),
        nameof(QueryLength),
        nameof(SubdomainCount),
        nameof(DotCount),
        nameof(HyphenCount),
        nameof(DigitRatio),
        nameof(SpecialCharCount),
        nameof(QueryParamCount),
        nameof(ShannonEntropy),
        nameof(UsesIpHost),
        nameof(HasAtSymbol),
        nameof(HasPunycode),
        nameof(HasSuspiciousTld),
        nameof(HasSuspiciousKeyword),
        nameof(HasBrandImpersonation),
        nameof(IsShortener),
        nameof(HasSuspiciousPort),
        nameof(RedirectHopCount),
        nameof(CrossDomainRedirect),
        nameof(BrandLookalikeScore),
        nameof(IsTyposquat),
        nameof(HasTldTypo),
        nameof(RegistrableLabelLength),
        nameof(PathDepth),
        nameof(HasScriptExtension),
        nameof(SuspiciousKeywordCount),
        nameof(BrandInPath),
        nameof(HasEmbeddedTld),
        nameof(IsFreeHosting),
        nameof(HostDigitCount),
        nameof(LongestHostToken),
        nameof(LongestPathToken),
        nameof(HasRandomToken),
        nameof(IsHomepage),
        nameof(QueryContainsUrl),
        nameof(HostTokenCount),
        nameof(HasWww),
        nameof(IsCountryTld),
        nameof(TldRisk),
        nameof(MaxConsonantRun),
        nameof(RegistrableLabelEntropy)
    ];
}
