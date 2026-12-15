using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;

namespace QRGuard.Core.ML;

/// <summary>
/// Ayrıştırılmış payload ve yalnızca doğrulanmış (<see cref="VerificationStatus.Verified"/>) teknik gözlemlerden
/// ML.NET için sabit 40 boyutlu sayısal özellik vektörü (<see cref="UrlFeatureRow"/>) çıkarır.
/// </summary>
public sealed class FeatureExtractor
{
    /// <summary>
    /// Verilen payload, bulgular ve opsiyonel yönlendirme izinden <see cref="UrlFeatureRow"/> oluşturur.
    /// Doğrulanamamış (<see cref="VerificationStatus.Unverified"/>) bulgular hiçbir risk özelliğini tetiklemez.
    /// </summary>
    public UrlFeatureRow Extract(
        ParsedPayload payload,
        IEnumerable<TechnicalFinding> findings,
        RedirectTrace? redirectTrace = null,
        bool label = false)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(findings);

        var verifiedCodes = findings
            .Where(f => f is not null && f.IsVerified)
            .Select(f => f.Code)
            .ToHashSet(StringComparer.Ordinal);

        var targetUrl = !string.IsNullOrWhiteSpace(payload.NormalizedUrl)
            ? payload.NormalizedUrl
            : payload.RawText.Trim();

        var host = payload.Host ?? string.Empty;
        var path = payload.Path ?? string.Empty;
        var query = payload.Query ?? string.Empty;

        var urlWithoutScheme = StripScheme(targetUrl);
        var digitCount = targetUrl.Count(char.IsDigit);
        var specialCharCount = targetUrl.Count(c => !char.IsLetterOrDigit(c));
        var isIpHost = verifiedCodes.Contains(FindingCodes.UrlUsesIpHost);

        var subdomainCount = (!isIpHost && !string.IsNullOrWhiteSpace(host))
            ? (float)DomainAnalyzer.CountSubdomains(host)
            : 0f;

        var verifiedHopCount = redirectTrace is null
            ? 0f
            : (float)redirectTrace.Hops.Count(h => h.Status == VerificationStatus.Verified);

        var crossDomainRedirect =
            verifiedCodes.Contains(FindingCodes.RedirectCrossDomain) ||
            (redirectTrace?.CrossedDomain == true && verifiedHopCount > 0)
                ? 1f
                : 0f;

        return new UrlFeatureRow
        {
            Label = label,
            UrlText = CanonicalUrlText(targetUrl),
            UrlLength = targetUrl.Length,
            HostLength = host.Length,
            PathLength = path.Length,
            QueryLength = query.Length,
            SubdomainCount = subdomainCount,
            DotCount = targetUrl.Count(c => c == '.'),
            HyphenCount = targetUrl.Count(c => c == '-'),
            DigitRatio = targetUrl.Length > 0 ? (float)digitCount / targetUrl.Length : 0f,
            SpecialCharCount = specialCharCount,
            QueryParamCount = CountQueryParams(query),
            ShannonEntropy = (float)UrlLexicalAnalyzer.ComputeShannonEntropy(urlWithoutScheme),
            UsesIpHost = isIpHost ? 1f : 0f,
            HasAtSymbol = verifiedCodes.Contains(FindingCodes.UrlHasAtSymbol) ? 1f : 0f,
            HasPunycode = verifiedCodes.Contains(FindingCodes.DomainPunycodeIdn) ? 1f : 0f,
            HasSuspiciousTld = verifiedCodes.Contains(FindingCodes.DomainSuspiciousTld) ? 1f : 0f,
            HasSuspiciousKeyword = verifiedCodes.Contains(FindingCodes.UrlSuspiciousKeyword) ? 1f : 0f,
            HasBrandImpersonation = verifiedCodes.Contains(FindingCodes.DomainBrandImpersonation) ? 1f : 0f,
            IsShortener = verifiedCodes.Contains(FindingCodes.UrlShortenerDetected) ? 1f : 0f,
            HasSuspiciousPort = verifiedCodes.Contains(FindingCodes.UrlSuspiciousPort) ? 1f : 0f,
            RedirectHopCount = verifiedHopCount,
            CrossDomainRedirect = crossDomainRedirect,
            BrandLookalikeScore = isIpHost ? 0f : DomainAnalyzer.ComputeBrandLookalikeScore(host),
            IsTyposquat = verifiedCodes.Contains(FindingCodes.DomainTyposquatting) ? 1f : 0f,
            HasTldTypo = verifiedCodes.Contains(FindingCodes.DomainTldTypo) ? 1f : 0f,
            RegistrableLabelLength = isIpHost || string.IsNullOrWhiteSpace(host)
                ? 0f
                : DomainAnalyzer.GetRegistrableDomain(host).Split('.')[0].Length,
            PathDepth = path.Split('/', StringSplitOptions.RemoveEmptyEntries).Length,
            HasScriptExtension = ScriptExtRegex.IsMatch(path) ? 1f : 0f,
            SuspiciousKeywordCount = UrlLexicalAnalyzer.CountSuspiciousKeywords(payload, isIpHost),
            BrandInPath = DomainAnalyzer.TryFindBrandToken(path + " " + query, host, out _) ? 1f : 0f,
            HasEmbeddedTld = verifiedCodes.Contains(FindingCodes.DomainEmbeddedTld) ? 1f : 0f,
            IsFreeHosting = verifiedCodes.Contains(FindingCodes.DomainFreeHosting) ? 1f : 0f,
            HostDigitCount = host.Count(char.IsDigit),
            LongestHostToken = LongestToken(host),
            LongestPathToken = LongestToken(path + "?" + query),
            HasRandomToken = HasRandomLookingToken(path + "?" + query) || HasRandomLookingToken(host) ? 1f : 0f,
            IsHomepage = path.Trim('/').Length == 0 && query.TrimStart('?').Length == 0 ? 1f : 0f,
            QueryContainsUrl = query.Contains("http", StringComparison.OrdinalIgnoreCase) || query.Contains("%3a%2f%2f", StringComparison.OrdinalIgnoreCase) || query.Contains("www.", StringComparison.OrdinalIgnoreCase) ? 1f : 0f,
            HostTokenCount = host.Split(new[] { '.', '-' }, StringSplitOptions.RemoveEmptyEntries).Length,
            HasWww = host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? 1f : 0f,
            IsCountryTld = !isIpHost && host.Contains('.') && host[(host.LastIndexOf('.') + 1)..].Length == 2 ? 1f : 0f,
            TldRisk = isIpHost ? TldRiskTable.DefaultRisk : TldRiskTable.Get(host),
            MaxConsonantRun = isIpHost ? 0f : MaxConsonantRunOf(RegistrableLabel(host)),
            RegistrableLabelEntropy = isIpHost ? 0f : (float)UrlLexicalAnalyzer.ComputeShannonEntropy(RegistrableLabel(host))
        };
    }

    /// <summary>
    /// N-gram modeli için kanonik metin: şema ve "www." kaldırılır, yalnızca "/" olan yol silinir, rakamlar '0' yapılır.
    /// Böylece model yıl, sayı veya sondaki eğik çizgi gibi rastlantısal ayrıntıları ezberleyemez.
    /// </summary>
    public static string CanonicalUrlText(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return string.Empty;
        }

        var t = url.Trim().ToLowerInvariant();
        var idx = t.IndexOf("://", StringComparison.Ordinal);
        if (idx >= 0 && idx < 12)
        {
            t = t[(idx + 3)..];
        }

        var slash = t.IndexOfAny(['/', '?', '#']);
        if (slash < 0)
        {
            slash = t.Length;
        }

        if (t.Length == slash + 1 && t[^1] == '/')
        {
            t = t[..^1];
        }

        var chars = t.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            if (char.IsDigit(chars[i]))
            {
                chars[i] = '0';
            }
        }

        return new string(chars);
    }

    private static string RegistrableLabel(string host) =>
        string.IsNullOrWhiteSpace(host) ? string.Empty : DomainAnalyzer.GetRegistrableDomain(host).Split('.')[0];

    /// <summary>Art arda gelen en uzun sessiz harf dizisi: "bisivxjqs" gibi rastgele üretilmiş alan adlarını yakalar.</summary>
    private static float MaxConsonantRunOf(string label)
    {
        var best = 0;
        var run = 0;
        foreach (var c in label.ToLowerInvariant())
        {
            if (c is >= 'a' and <= 'z' && "aeiouy".IndexOf(c) < 0)
            {
                run++;
                best = Math.Max(best, run);
            }
            else
            {
                run = 0;
            }
        }

        return best;
    }

    private static readonly System.Text.RegularExpressions.Regex ScriptExtRegex =
        new(@"\.(php\d?|asp|aspx|cgi|jsp|pl)(/|$)", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);

    private static readonly char[] TokenSeparators = ['/', '?', '&', '=', '-', '_', '.', '+', '%', '#', ':', '~', ',', ';', '@', '!'];

    private static float LongestToken(string text) =>
        string.IsNullOrEmpty(text) ? 0f : text.Split(TokenSeparators, StringSplitOptions.RemoveEmptyEntries).Select(t => t.Length).DefaultIfEmpty(0).Max();

    /// <summary>Rastgele üretilmiş görünen (harf + rakam karışık, uzun) belirteç: oltalama kitlerinin oturum / kurban kimlikleri.</summary>
    private static bool HasRandomLookingToken(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (var t in text.Split(TokenSeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (t.Length < 12)
            {
                continue;
            }

            var digits = t.Count(char.IsDigit);
            var letters = t.Count(char.IsLetter);
            if (digits >= 3 && letters >= 3 && UrlLexicalAnalyzer.ComputeShannonEntropy(t) >= 3.3)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Özellik vektöründeki tüm sayısal değeri <see cref="UrlFeatureRow.FeatureColumnNames"/> sırasıyla döndürür.
    /// </summary>
    public static float[] GetFeatureValues(UrlFeatureRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        var values = new float[UrlFeatureRow.FeatureColumnNames.Length];
        for (var i = 0; i < values.Length; i++)
        {
            values[i] = (float)PropertyCache[i].GetValue(row)!;
        }

        return values;
    }

    private static readonly System.Reflection.PropertyInfo[] PropertyCache =
        UrlFeatureRow.FeatureColumnNames.Select(n => typeof(UrlFeatureRow).GetProperty(n)!).ToArray();

    private static string StripScheme(string url)
    {
        var idx = url.IndexOf("://", StringComparison.Ordinal);
        return idx >= 0 ? url[(idx + 3)..] : url;
    }

    private static float CountQueryParams(string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return 0f;
        }

        var trimmed = query.TrimStart('?');
        return string.IsNullOrEmpty(trimmed)
            ? 0f
            : trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries).Length;
    }
}
