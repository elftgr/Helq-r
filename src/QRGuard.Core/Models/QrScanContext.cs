using System.Text.Json.Serialization;

namespace QRGuard.Core.Models;

/// <summary>Taranan görüntüdeki QR kodların birbirine göre yerleşimi.</summary>
public enum QrScanLayout
{
    Single = 0,

    /// <summary>Yan yana / ayrı duran birden fazla kod.</summary>
    Multiple = 1,

    /// <summary>Bir kodun içine yerleştirilmiş, farklı içerikli ikinci kod.</summary>
    Nested = 2
}

/// <summary>
/// Tarayıcıdaki QR çözücüsünün görüntü hakkında bildirdikleri. Görsel sunucuya gönderilmez; yalnızca bu özet gelir.
/// </summary>
public sealed class QrScanContext
{
    public const int MaxOtherPayloads = 4;
    public const int MaxPayloadLength = 8192;

    public QrScanLayout Layout { get; }

    /// <summary>Asıl içerik dışında aynı görüntüde okunan diğer kodlar.</summary>
    public IReadOnlyList<string> OtherPayloads { get; }

    /// <summary>Kod ancak ayrı parçalar birleştirilince okunabildiyse true.</summary>
    public bool ReassembledFromParts { get; }

    [JsonConstructor]
    public QrScanContext(
        QrScanLayout layout = QrScanLayout.Single,
        IReadOnlyList<string>? otherPayloads = null,
        bool reassembledFromParts = false)
    {
        if (!Enum.IsDefined(layout))
        {
            throw new ArgumentOutOfRangeException(nameof(layout), layout, "Invalid scan layout.");
        }

        Layout = layout;
        OtherPayloads = (otherPayloads ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p) && p.Length <= MaxPayloadLength)
            .Distinct(StringComparer.Ordinal)
            .Take(MaxOtherPayloads)
            .ToArray();
        ReassembledFromParts = reassembledFromParts;
    }
}

/// <summary>Kullanıcının cihazında saklanan, bir QR'ın ilk okutulduğunda gittiği adres.</summary>
public sealed record KnownDestination(string Url, DateTimeOffset FirstSeenUtc);

/// <summary>Aynı görüntüdeki her bir kodun kısa sonucu.</summary>
public sealed record ScannedCodeSummary(string RawText, RiskLevel RiskLevel, double Score, string? FinalUrl, bool IsPrimary);
