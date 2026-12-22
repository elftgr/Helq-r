using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// URL kısaltma servisi alan adlarını tespit eder.
/// </summary>
public sealed class ShortenerAnalyzer
{
    private static readonly HashSet<string> KnownShorteners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "tiny.cc", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at",
        "short.io", "bl.ink", "lnkd.in", "s.id", "v.gd", "qr.ae", "bitly.com",
        "kisa.link", "l24.im", "t.ly", "clck.ru", "x.co"
    };

    /// <summary>Herkesin hedefi değiştirilebilir QR kod üretebildiği ortak servislerin yönlendirme adresleri.</summary>
    private static readonly HashSet<string> SharedQrServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "scan.page", "qrco.de", "me-qr.com"
    };

    /// <summary>Adres, çok sayıda kişinin ortak kullandığı bir QR yönlendirme veya kısaltma servisine mi ait?</summary>
    public bool IsSharedRedirectService(string? host) =>
        IsKnownShortener(host) ||
        (!string.IsNullOrWhiteSpace(host) && SharedQrServices.Contains(DomainAnalyzer.GetRegistrableDomain(host)));

    /// <summary>
    /// Verilen host'un bilinen bir URL kısaltma servisine ait olup olmadığını kontrol eder.
    /// </summary>
    public bool IsKnownShortener(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalized is "maps.app.goo.gl" or "photos.app.goo.gl")
        {
            // Yalnızca Google Haritalar ve Fotoğraflar'a açılır; herhangi bir adresi gizleyemez.
            return false;
        }

        return KnownShorteners.Contains(normalized) ||
               KnownShorteners.Any(shortener => normalized.EndsWith($".{shortener}", StringComparison.Ordinal));
    }

    /// <summary>
    /// Ayrıştırılmış payload'da URL kısaltıcı kullanımı varsa doğrulanmış bulgu üretir.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> Analyze(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url || string.IsNullOrWhiteSpace(payload.Host))
        {
            return [];
        }

        var host = payload.Host.Trim().TrimEnd('.').ToLowerInvariant();
        if (!IsKnownShortener(host))
        {
            return [];
        }

        // Kısaltıcının ana sayfası (ör. https://bit.ly/) kısaltılmış bir bağlantı değildir.
        var path = (payload.Path ?? string.Empty).Trim('/');
        if (string.IsNullOrEmpty(path) && string.IsNullOrEmpty(payload.Query?.TrimStart('?')))
        {
            return [];
        }

        return
        [
            TechnicalFinding.CreateVerified(
                FindingCodes.UrlShortenerDetected,
                FindingCategory.Shortener,
                host,
                nameof(ShortenerAnalyzer),
                new Dictionary<string, string> { ["provider"] = host })
        ];
    }
}
