using System.Globalization;
using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// QR'ın içeriğinden değil, görüntüdeki yerleşiminden ve önceki okutmalardan doğan bulguları üretir:
/// iç içe / çoklu kod, parçalanmış kod ve hedefi sonradan değişen kod.
/// </summary>
public static class ScanContextAnalyzer
{
    public static IReadOnlyList<TechnicalFinding> Analyze(QrScanContext? scan, string rawPayload)
    {
        ArgumentNullException.ThrowIfNull(rawPayload);
        if (scan is null)
        {
            return [];
        }

        var findings = new List<TechnicalFinding>();
        var others = scan.OtherPayloads
            .Where(p => !string.Equals(p.Trim(), rawPayload.Trim(), StringComparison.Ordinal))
            .ToList();

        if (others.Count > 0)
        {
            var nested = scan.Layout == QrScanLayout.Nested;
            findings.Add(TechnicalFinding.CreateVerified(
                nested ? FindingCodes.QrNestedCodes : FindingCodes.QrMultipleCodes,
                FindingCategory.Payload,
                nested
                    ? $"iç içe {others.Count + 1} farklı kod"
                    : $"aynı görüntüde {others.Count + 1} farklı kod",
                nameof(ScanContextAnalyzer)));
        }

        if (scan.ReassembledFromParts)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.QrSplitReassembled,
                FindingCategory.Payload,
                "kod ayrı parçalar birleştirilince okundu",
                nameof(ScanContextAnalyzer)));
        }

        return findings;
    }

    /// <summary>
    /// Yönlendirme bu kez başka bir siteye ulaştıysa bulgu üretir. Aynı sitenin farklı sayfası değişiklik sayılmaz;
    /// zincir tamamlanamadıysa karşılaştırma yapılmaz.
    /// </summary>
    public static TechnicalFinding? CompareDestination(KnownDestination? known, RedirectTrace? trace)
    {
        if (known is null || trace is not { Completed: true } ||
            !TryGetSite(known.Url, out var oldSite) ||
            !TryGetSite(trace.FinalUrl, out var newSite) ||
            string.Equals(oldSite, newSite, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var date = known.FirstSeenUtc.ToString("dd.MM.yyyy", CultureInfo.InvariantCulture);
        return TechnicalFinding.CreateVerified(
            FindingCodes.QrDestinationChanged,
            FindingCategory.Redirect,
            $"{oldSite} -> {newSite} (ilk okutma: {date})",
            nameof(ScanContextAnalyzer),
            new Dictionary<string, string> { ["oldSite"] = oldSite, ["newSite"] = newSite, ["firstSeen"] = date });
    }

    private static bool TryGetSite(string? url, out string site)
    {
        site = string.Empty;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return false;
        }

        site = DomainAnalyzer.GetRegistrableDomain(uri.DnsSafeHost);
        return site.Length > 0;
    }
}
