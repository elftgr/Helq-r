namespace QRGuard.Core.Models;

/// <summary>
/// Analizörler, kural motoru ve açıklama şablonları tarafından kullanılan ortak bulgu kodları.
/// </summary>
public static class FindingCodes
{
    // Lexical (URL yapısı)
    public const string UrlUsesIpHost = "URL_USES_IP_HOST";
    public const string UrlHasAtSymbol = "URL_HAS_AT_SYMBOL";
    public const string UrlExcessiveLength = "URL_EXCESSIVE_LENGTH";
    public const string UrlHighEntropy = "URL_HIGH_ENTROPY";
    public const string UrlNonHttpsScheme = "URL_NON_HTTPS_SCHEME";
    public const string UrlSuspiciousPort = "URL_SUSPICIOUS_PORT";
    public const string UrlSuspiciousKeyword = "URL_SUSPICIOUS_KEYWORD";
    public const string UrlBrandInPath = "URL_BRAND_IN_PATH";
    public const string UrlExcessiveSubdomains = "URL_EXCESSIVE_SUBDOMAINS";
    public const string UrlExcessiveQueryParams = "URL_EXCESSIVE_QUERY_PARAMS";
    public const string UrlEncodedObfuscation = "URL_ENCODED_OBFUSCATION";
    public const string UrlXssPayload = "URL_XSS_PAYLOAD";
    public const string UrlSqliPayload = "URL_SQLI_PAYLOAD";
    public const string UrlPathTraversal = "URL_PATH_TRAVERSAL";

    // Domain
    public const string DomainPunycodeIdn = "DOMAIN_PUNYCODE_IDN";
    public const string DomainSuspiciousTld = "DOMAIN_SUSPICIOUS_TLD";
    public const string DomainBrandImpersonation = "DOMAIN_BRAND_IMPERSONATION";
    public const string DomainExcessiveHyphens = "DOMAIN_EXCESSIVE_HYPHENS";
    public const string DomainNumericHeavy = "DOMAIN_NUMERIC_HEAVY";
    public const string DomainTyposquatting = "DOMAIN_TYPOSQUATTING";
    public const string DomainTldTypo = "DOMAIN_TLD_TYPO";
    public const string DomainFreeHosting = "DOMAIN_FREE_HOSTING";
    public const string DomainEmbeddedTld = "DOMAIN_EMBEDDED_TLD";
    public const string DomainRecentlyRegistered = "DOMAIN_RECENTLY_REGISTERED";

    // Güvenli ön ziyaret (sayfa içeriği ve TLS)
    public const string PageInsecureCredentialForm = "PAGE_INSECURE_CREDENTIAL_FORM";
    public const string PageSensitiveOverHttp = "PAGE_SENSITIVE_OVER_HTTP";
    public const string PageFormCrossDomainSubmit = "PAGE_FORM_CROSS_DOMAIN_SUBMIT";
    public const string PageBrandContentMismatch = "PAGE_BRAND_CONTENT_MISMATCH";
    public const string PageHiddenIframe = "PAGE_HIDDEN_IFRAME";
    public const string PageObfuscatedScript = "PAGE_OBFUSCATED_SCRIPT";
    public const string PageAutoDownload = "PAGE_AUTO_DOWNLOAD";
    public const string PageMetaRefreshRedirect = "PAGE_META_REFRESH_REDIRECT";
    public const string TlsCertificateInvalid = "TLS_CERTIFICATE_INVALID";
    public const string TlsCertificateNew = "TLS_CERTIFICATE_NEW";

    // İtibar (kara liste)
    public const string ReputationBlocklisted = "REPUTATION_BLOCKLISTED";
    public const string ReputationIntermediaryListed = "REPUTATION_INTERMEDIARY_LISTED";

    // Shortener
    public const string UrlShortenerDetected = "URL_SHORTENER_DETECTED";

    // Redirect
    public const string RedirectChainDetected = "REDIRECT_CHAIN_DETECTED";
    public const string RedirectCrossDomain = "REDIRECT_CROSS_DOMAIN";
    public const string RedirectDowngradeToHttp = "REDIRECT_DOWNGRADE_TO_HTTP";
    public const string RedirectMaxHopsExceeded = "REDIRECT_MAX_HOPS_EXCEEDED";

    // Payload
    public const string PayloadNonUrlAction = "PAYLOAD_NON_URL_ACTION";
    public const string PayloadMalformedUrl = "PAYLOAD_MALFORMED_URL";
    public const string PayloadDangerousScheme = "PAYLOAD_DANGEROUS_SCHEME";

    // Hesap ele geçirme (cihaz bağlama) ve QR düzeyindeki hileler
    public const string PayloadDeviceLink = "PAYLOAD_DEVICE_LINK";
    public const string PayloadDeviceCodeLogin = "PAYLOAD_DEVICE_CODE_LOGIN";
    public const string PayloadAppDeepLink = "PAYLOAD_APP_DEEP_LINK";
    public const string PageDeviceLink = "PAGE_DEVICE_LINK";
    public const string QrNestedCodes = "QR_NESTED_CODES";
    public const string QrMultipleCodes = "QR_MULTIPLE_CODES";
    public const string QrSplitReassembled = "QR_SPLIT_REASSEMBLED";
    public const string QrDestinationChanged = "QR_DESTINATION_CHANGED";

    // Unverified / Security
    public const string RedirectCheckSsrfBlocked = "REDIRECT_CHECK_SSRF_BLOCKED";
    public const string RedirectCheckTimeout = "REDIRECT_CHECK_TIMEOUT";
    public const string RedirectCheckDnsFailed = "REDIRECT_CHECK_DNS_FAILED";
    public const string RedirectCheckNetworkError = "REDIRECT_CHECK_NETWORK_ERROR";
    public const string RedirectCheckSkipped = "REDIRECT_CHECK_SKIPPED";
    public const string PageInspectionFailed = "PAGE_INSPECTION_FAILED";
    public const string ReputationCheckFailed = "REPUTATION_CHECK_FAILED";

    private static readonly HashSet<string> AllCodes = new(StringComparer.Ordinal)
    {
        UrlUsesIpHost,
        UrlHasAtSymbol,
        UrlExcessiveLength,
        UrlHighEntropy,
        UrlNonHttpsScheme,
        UrlSuspiciousPort,
        UrlSuspiciousKeyword,
        UrlExcessiveSubdomains,
        UrlExcessiveQueryParams,
        UrlEncodedObfuscation,
        UrlXssPayload,
        UrlSqliPayload,
        UrlPathTraversal,
        DomainPunycodeIdn,
        DomainSuspiciousTld,
        DomainBrandImpersonation,
        DomainExcessiveHyphens,
        DomainNumericHeavy,
        DomainTyposquatting,
        DomainTldTypo,
        DomainFreeHosting,
        DomainEmbeddedTld,
        UrlBrandInPath,
        DomainRecentlyRegistered,
        PageInsecureCredentialForm,
        PageSensitiveOverHttp,
        PageFormCrossDomainSubmit,
        PageBrandContentMismatch,
        PageHiddenIframe,
        PageObfuscatedScript,
        PageAutoDownload,
        PageMetaRefreshRedirect,
        TlsCertificateInvalid,
        TlsCertificateNew,
        ReputationBlocklisted,
        ReputationIntermediaryListed,
        UrlShortenerDetected,
        RedirectChainDetected,
        RedirectCrossDomain,
        RedirectDowngradeToHttp,
        RedirectMaxHopsExceeded,
        PayloadNonUrlAction,
        PayloadMalformedUrl,
        PayloadDangerousScheme,
        PayloadDeviceLink,
        PayloadDeviceCodeLogin,
        PayloadAppDeepLink,
        PageDeviceLink,
        QrNestedCodes,
        QrMultipleCodes,
        QrSplitReassembled,
        QrDestinationChanged,
        RedirectCheckSsrfBlocked,
        RedirectCheckTimeout,
        RedirectCheckDnsFailed,
        RedirectCheckNetworkError,
        RedirectCheckSkipped,
        PageInspectionFailed,
        ReputationCheckFailed
    };

    /// <summary>
    /// Tanımlı tüm bulgu kodlarının salt okunur kümesi.
    /// </summary>
    public static IReadOnlySet<string> All => AllCodes;

    /// <summary>
    /// Verilen bulgu kodunun katalogda tanımlı olup olmadığını kontrol eder.
    /// </summary>
    public static bool IsKnown(string? code) =>
        !string.IsNullOrWhiteSpace(code) && AllCodes.Contains(code);
}
