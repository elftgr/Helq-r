using System.Net;
using System.Text.RegularExpressions;
using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// URL'nin sözdizimsel ve sözcüksel (lexical) göstergelerini inceleyerek doğrulanmış teknik gözlemler üretir.
/// </summary>
public sealed partial class UrlLexicalAnalyzer
{
    private static readonly ShortenerAnalyzer Shorteners = new();

    private const int ExcessiveUrlLengthThreshold = 100;
    private const int HighEntropyMinLength = 30;
    private const double HighEntropyThreshold = 4.3;
    private const int ExcessiveSubdomainThreshold = 3;
    private const int ExcessiveQueryParamThreshold = 5;

    private static readonly HashSet<string> SuspiciousKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "login", "signin", "verify", "verification", "secure", "account", "update",
        "confirm", "banking", "wallet", "password", "credential", "suspend",
        "unlock", "auth", "reset", "kargo", "odeme", "dogrula", "hesap",
        "giris", "fatura", "edevlet", "webscr", "signon", "logon", "authenticate", "authentication",
        "billing", "invoice", "payment", "recover", "recovery", "validate", "validation", "unlock", "unlocked",
        "restore", "restricted", "suspended", "locked", "secure1", "ebayisapi", "cmd", "otp", "kyc", "2fa",
        "mfa", "sso", "oauth", "wp-login", "mailbox", "webmail", "owa", "seed", "phrase", "claim", "airdrop", "refund", "tracking", "parcel",
        "delivery", "customs", "redelivery", "iade", "teslimat", "takip", "sifre", "onay", "aidat", "ceza"
    };

    private static readonly HashSet<string> SensitivePercentEncodings = new(StringComparer.OrdinalIgnoreCase)
    {
        "%2e", "%2f", "%40", "%5c"
    };

    [GeneratedRegex("%[0-9A-Fa-f]{2}", RegexOptions.CultureInvariant)]
    private static partial Regex PercentEncodedRegex();

    /// <summary>
    /// Verilen metin için Shannon entropisini (bit/karakter) hesaplar.
    /// </summary>
    public static double ComputeShannonEntropy(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0d;
        }

        var counts = new Dictionary<char, int>();
        foreach (var ch in input)
        {
            counts[ch] = counts.GetValueOrDefault(ch) + 1;
        }

        double entropy = 0d;
        double len = input.Length;
        foreach (var count in counts.Values)
        {
            var p = count / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    /// <summary>
    /// URL payload'ı üzerindeki sözcüksel bulguları toplar; skor kararı vermez.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> Analyze(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url || string.IsNullOrWhiteSpace(payload.NormalizedUrl))
        {
            return [];
        }

        var findings = new List<TechnicalFinding>();
        var normalizedUrl = payload.NormalizedUrl;
        var host = payload.Host;
        var isIpHost = IsIpHost(host);

        if (!string.Equals(payload.Scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlNonHttpsScheme,
                FindingCategory.Lexical,
                payload.Scheme ?? normalizedUrl,
                nameof(UrlLexicalAnalyzer)));
        }

        if (isIpHost && !string.IsNullOrWhiteSpace(host))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlUsesIpHost,
                FindingCategory.Lexical,
                host.Trim('[', ']'),
                nameof(UrlLexicalAnalyzer)));
        }

        if (payload.HasUserInfo)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlHasAtSymbol,
                FindingCategory.Lexical,
                payload.RawText.Trim(),
                nameof(UrlLexicalAnalyzer)));
        }

        if (payload.Port is int port && port is not (80 or 443))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlSuspiciousPort,
                FindingCategory.Lexical,
                port.ToString(),
                nameof(UrlLexicalAnalyzer)));
        }

        var maxLen = Math.Max(payload.RawText.Trim().Length, normalizedUrl.Length);
        // Form servislerinde uzun ve karışık kimliği servis kendisi üretir; hazırlayan hakkında bir şey söylemez.
        // Aynı durum kısaltma servislerinin ve sahibi bilinen sitelerin ürettiği kodlar için de geçerlidir.
        var idIsMadeByService = DomainAnalyzer.TryGetFormService(payload.Host, payload.Path, out _) ||
                                DomainAnalyzer.IsKnownOwner(payload.Host) || Shorteners.IsKnownShortener(payload.Host);
        if (!idIsMadeByService && maxLen > ExcessiveUrlLengthThreshold)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlExcessiveLength,
                FindingCategory.Lexical,
                $"{maxLen} karakter",
                nameof(UrlLexicalAnalyzer)));
        }

        var entropyTarget = BuildEntropyTarget(payload);
        if (!idIsMadeByService && entropyTarget.Length >= HighEntropyMinLength)
        {
            var entropy = ComputeShannonEntropy(entropyTarget);
            if (entropy >= HighEntropyThreshold)
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlHighEntropy,
                    FindingCategory.Lexical,
                    $"{entropy:F2} bit/karakter",
                    nameof(UrlLexicalAnalyzer),
                    new Dictionary<string, string> { ["entropy"] = entropy.ToString("F2") }));
            }
        }

        if (!isIpHost && !string.IsNullOrWhiteSpace(host))
        {
            var subdomainCount = DomainAnalyzer.CountSubdomains(host);
            if (subdomainCount >= ExcessiveSubdomainThreshold)
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlExcessiveSubdomains,
                    FindingCategory.Lexical,
                    $"{subdomainCount} alt alan adı ({host})",
                    nameof(UrlLexicalAnalyzer)));
            }
        }

        var queryParamCount = CountQueryParams(payload.Query);
        if (queryParamCount >= ExcessiveQueryParamThreshold)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlExcessiveQueryParams,
                FindingCategory.Lexical,
                $"{queryParamCount} parametre",
                nameof(UrlLexicalAnalyzer)));
        }

        var percentMatches = PercentEncodedRegex().Matches(payload.RawText);
        if (percentMatches.Count > 0)
        {
            var sensitiveCount = percentMatches.Count(m => SensitivePercentEncodings.Contains(m.Value));
            if (percentMatches.Count >= 4 || sensitiveCount >= 3)
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlEncodedObfuscation,
                    FindingCategory.Lexical,
                    $"{percentMatches.Count} percent-encoded sekans",
                    nameof(UrlLexicalAnalyzer)));
            }
        }

        var decodedTail = DecodeForInspection(string.Concat(payload.Path, payload.Query, payload.Fragment));
        AddInjectionFinding(findings, XssRegex(), decodedTail, FindingCodes.UrlXssPayload);
        AddInjectionFinding(findings, SqliRegex(), decodedTail, FindingCodes.UrlSqliPayload);
        AddInjectionFinding(findings, PathTraversalRegex(), decodedTail, FindingCodes.UrlPathTraversal);

        var matchedKeywords = FindSuspiciousKeywords(payload, isIpHost);
        if (matchedKeywords.Count > 0 && !DomainAnalyzer.IsInstitutionDomain(payload.Host))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.UrlSuspiciousKeyword,
                FindingCategory.Lexical,
                string.Join(", ", matchedKeywords),
                nameof(UrlLexicalAnalyzer)));

            // Marka adı yolda + hassas işlem kelimesi: "rastgele-site.com/santander/login" kalıbı.
            if (!isIpHost && DomainAnalyzer.TryFindBrandToken(string.Concat(payload.Path, " ", payload.Query), payload.Host, out var pathBrand))
            {
                findings.Add(TechnicalFinding.CreateVerified(
                    FindingCodes.UrlBrandInPath,
                    FindingCategory.Lexical,
                    $"'{pathBrand}' adı yolda geçiyor, site {pathBrand} değil",
                    nameof(UrlLexicalAnalyzer),
                    new Dictionary<string, string> { ["brand"] = pathBrand }));
            }
        }

        return findings;
    }

    [GeneratedRegex(
        @"<\s*/?\s*script|javascript\s*:|vbscript\s*:|\bon(error|load|mouseover|focus|click|toggle|begin)\s*=|<\s*(img|svg|iframe|body|object|embed|details|video|audio)\b[^>]*>?|document\.(cookie|location|domain)|\b(alert|prompt|confirm|eval)\s*\(|string\.fromcharcode|<\s*\w+[^>]*\bsrcdoc\s*=",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XssRegex();

    [GeneratedRegex(
        @"'\s*(or|and)\s+'?\w*'?\s*=\s*'?\w*|\bor\s+1\s*=\s*1\b|\bunion\b(\s+all)?\s+select\b|;\s*(drop|delete|insert|update|truncate)\s+(table\s+)?\w+|'\s*(--|#|/\*)|\b(sleep|pg_sleep|benchmark)\s*\(\s*\d|waitfor\s+delay\s+'|information_schema\.|xp_cmdshell|@@version",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SqliRegex();

    [GeneratedRegex(
        @"(\.\./){2,}|(\.\.\\){2,}|/etc/(passwd|shadow)|\bwin\.ini\b|boot\.ini|\x00",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PathTraversalRegex();

    /// <summary>
    /// Yüzde kodlamasını (iki katmana kadar) ve '+' boşluk kodlamasını çözerek saldırı kalıbı aramaya hazırlar.
    /// </summary>
    private static string DecodeForInspection(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var current = text.Replace('+', ' ');
        for (var i = 0; i < 2; i++)
        {
            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(current);
            }
            catch (Exception)
            {
                break;
            }

            if (decoded == current)
            {
                break;
            }

            current = decoded;
        }

        return System.Net.WebUtility.HtmlDecode(current);
    }

    private static void AddInjectionFinding(List<TechnicalFinding> findings, Regex regex, string text, string code)
    {
        if (text.Length == 0)
        {
            return;
        }

        var match = regex.Match(text);
        if (!match.Success)
        {
            return;
        }

        var start = Math.Max(0, match.Index - 10);
        var length = Math.Min(text.Length - start, Math.Max(match.Length + 20, 40));
        var snippet = text.Substring(start, Math.Min(length, 80)).Replace('\n', ' ').Replace('\r', ' ');

        findings.Add(TechnicalFinding.CreateVerified(
            code,
            FindingCategory.Lexical,
            snippet,
            nameof(UrlLexicalAnalyzer),
            new Dictionary<string, string> { ["pattern"] = match.Value }));
    }

    private static bool IsIpHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var cleaned = host.Trim().Trim('[', ']');
        return IPAddress.TryParse(cleaned, out _);
    }

    private static string BuildEntropyTarget(ParsedPayload payload)
    {
        var pathAndQuery = string.Concat(payload.Path ?? string.Empty, payload.Query ?? string.Empty).TrimStart('/');
        if (pathAndQuery.Length >= HighEntropyMinLength)
        {
            return pathAndQuery;
        }

        var url = payload.NormalizedUrl ?? string.Empty;
        var schemeIdx = url.IndexOf("://", StringComparison.Ordinal);
        return schemeIdx >= 0 ? url[(schemeIdx + 3)..] : url;
    }

    private static int CountQueryParams(string? query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return 0;
        }

        var trimmed = query.TrimStart('?');
        if (string.IsNullOrEmpty(trimmed))
        {
            return 0;
        }

        return trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries).Length;
    }

    /// <summary>ML özelliği için: bağlantıdaki hassas işlem kelimelerinin sayısı.</summary>
    public static float CountSuspiciousKeywords(ParsedPayload payload, bool isIpHost) =>
        FindSuspiciousKeywords(payload, isIpHost).Count;

    private static List<string> FindSuspiciousKeywords(ParsedPayload payload, bool isIpHost)
    {
        var tokens = new List<string>();
        var segments = new List<string?> { payload.Path, payload.Query };

        // Resmi marka alan adlarının alt alan adları (ör. edevlet.turkiye.gov.tr, login.microsoftonline.com)
        // hassas kelime içerse bile meşrudur; yalnızca resmi olmayan alanlarda alt alan adı kelimeleri sayılır.
        if (!isIpHost && !string.IsNullOrWhiteSpace(payload.Host) &&
            DomainAnalyzer.TryGetFreeHostingPlatform(payload.Host, "/__host_only__", out _))
        {
            // Ücretsiz barındırmada kullanıcının seçtiği etiket (ör. "paypal-giris") içerik gibi değerlendirilir.
            segments.Add(payload.Host);
        }

        if (!isIpHost && !string.IsNullOrWhiteSpace(payload.Host) && !DomainAnalyzer.IsOfficialBrandDomain(payload.Host))
        {
            var registrable = DomainAnalyzer.GetRegistrableDomain(payload.Host);
            if (!string.Equals(payload.Host, registrable, StringComparison.OrdinalIgnoreCase))
            {
                var subdomainPart = payload.Host[..^registrable.Length].TrimEnd('.');
                segments.Add(subdomainPart);
            }
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var segment in segments)
        {
            if (string.IsNullOrWhiteSpace(segment))
            {
                continue;
            }

            var split = segment.Split(new[] { '/', '?', '&', '=', '-', '_', '.', '+', '%', '#' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var rawToken in split)
            {
                var lower = rawToken.ToLowerInvariant();
                if (SuspiciousKeywords.Contains(lower) && seen.Add(lower))
                {
                    tokens.Add(lower);
                }
            }
        }

        return tokens;
    }
}
