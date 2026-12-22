using System.Text.RegularExpressions;

namespace QRGuard.Core.Analyzers;

/// <summary>QR'ın hesap üzerinde yapmak istediği işlemin türü.</summary>
public enum AccountActionKind
{
    /// <summary>Okutulduğunda hesabı doğrudan başka bir cihaza bağlayan / başka bir cihazda oturum açan kod.</summary>
    DeviceLink = 0,

    /// <summary>Meşru bir "cihaz kodu gir" sayfası; saldırgan kendi kodunu girdirerek oturum çalabilir.</summary>
    DeviceCodeLogin = 1
}

/// <summary>Tespit edilen hesap işlemi. <paramref name="Marker"/> gizli anahtar/jeton içermez.</summary>
public sealed record AccountActionMatch(AccountActionKind Kind, string Service, string Marker);

/// <summary>
/// Hesap ele geçirmede kullanılan "cihaz bağlama" QR içeriklerini tanır (Signal, WhatsApp, Telegram, Discord, Steam, WeChat)
/// ve cihaz kodu ile oturum açma sayfalarını (Microsoft, Google, GitHub) ayırt eder.
/// </summary>
public static partial class DeviceLinkDetector
{
    // WhatsApp Web kodu: "2@<ref>,<anahtar>,<anahtar>,<anahtar>[,...]"
    [GeneratedRegex(@"^\d@[A-Za-z0-9+/=_-]{16,}(?:,[A-Za-z0-9+/=_-]*){2,}$", RegexOptions.CultureInvariant)]
    private static partial Regex WhatsAppPairingRegex();

    // Bir web adresinin parametresine veya parçasına (#) gizlenmiş bağlama adresi.
    [GeneratedRegex(@"[=#](?<uri>sgnl://linkdevice|tsdevice:|tg://login\?token=)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EmbeddedLinkRegex();

    // Sayfa kodunda tırnak içinde / öznitelikte geçen bağlama adresi (ör. window.location = 'sgnl://linkdevice?...').
    [GeneratedRegex(@"[""'`=]\s*(?<uri>sgnl://linkdevice|tsdevice:/|tg://login\?token=)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PageLinkRegex();

    [GeneratedRegex(@"^/[^/]+/oauth2/(?:v2\.0/)?deviceauth/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EntraDeviceAuthRegex();

    /// <summary>Ham QR içeriğinin (uygulama şeması, düz metin veya web adresi) hesap bağlama kodu olup olmadığını belirler.</summary>
    public static bool TryDetect(string? raw, out AccountActionMatch match)
    {
        match = null!;
        var text = raw?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        if (TryMatchScheme(text, out match))
        {
            return true;
        }

        if (WhatsAppPairingRegex().IsMatch(text))
        {
            match = new(AccountActionKind.DeviceLink, "WhatsApp", "WhatsApp cihaz bağlama kodu");
            return true;
        }

        if (text.StartsWith("fido:/", StringComparison.OrdinalIgnoreCase))
        {
            match = new(AccountActionKind.DeviceCodeLogin, "geçiş anahtarı (passkey)", "FIDO:/");
            return true;
        }

        return Uri.TryCreate(text, UriKind.Absolute, out var uri) &&
               (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) &&
               TryMatchWebAddress(uri, text, out match);
    }

    /// <summary>Sayfa kodunun ziyaretçiyi bir cihaz bağlama adresine gönderip göndermediğini belirler.</summary>
    public static bool TryDetectInPage(Uri pageUri, string html, out AccountActionMatch match)
    {
        ArgumentNullException.ThrowIfNull(pageUri);
        ArgumentNullException.ThrowIfNull(html);

        match = null!;
        if (HostIs(pageUri.Host, "signal.org") || HostIs(pageUri.Host, "telegram.org"))
        {
            return false;
        }

        var found = PageLinkRegex().Match(html);
        return found.Success && TryMatchScheme(found.Groups["uri"].Value, out match);
    }

    private static bool TryMatchScheme(string text, out AccountActionMatch match)
    {
        match = null!;
        if (text.StartsWith("sgnl://linkdevice", StringComparison.OrdinalIgnoreCase))
        {
            match = new(AccountActionKind.DeviceLink, "Signal", "sgnl://linkdevice");
        }
        else if (text.StartsWith("tsdevice:", StringComparison.OrdinalIgnoreCase))
        {
            match = new(AccountActionKind.DeviceLink, "Signal", "tsdevice:");
        }
        else if (text.StartsWith("tg://login?token=", StringComparison.OrdinalIgnoreCase))
        {
            match = new(AccountActionKind.DeviceLink, "Telegram", "tg://login");
        }

        return match is not null;
    }

    private static bool TryMatchWebAddress(Uri uri, string text, out AccountActionMatch match)
    {
        match = null!;
        var host = uri.Host;
        var path = uri.AbsolutePath;

        bool PathStarts(string prefix) => path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        bool PathIs(string expected) => path.TrimEnd('/').Equals(expected, StringComparison.OrdinalIgnoreCase);

        if (HostIs(host, "wa.me") && PathStarts("/settings/linked_devices"))
        {
            match = new(AccountActionKind.DeviceLink, "WhatsApp", "wa.me/settings/linked_devices");
        }
        else if ((HostIs(host, "discord.com") || HostIs(host, "discordapp.com")) && PathStarts("/ra/"))
        {
            match = new(AccountActionKind.DeviceLink, "Discord", "discord.com/ra");
        }
        else if (HostIs(host, "s.team") && PathStarts("/q/"))
        {
            match = new(AccountActionKind.DeviceLink, "Steam", "s.team/q");
        }
        else if (HostIs(host, "login.weixin.qq.com") && PathStarts("/l/"))
        {
            match = new(AccountActionKind.DeviceLink, "WeChat", "login.weixin.qq.com/l");
        }
        else if ((HostIs(host, "microsoft.com") && (PathIs("/devicelogin") || PathIs("/link"))) ||
                 (HostIs(host, "aka.ms") && PathIs("/devicelogin")) ||
                 (HostIs(host, "login.microsoft.com") && PathIs("/device")) ||
                 (HostIs(host, "login.microsoftonline.com") && EntraDeviceAuthRegex().IsMatch(path)))
        {
            match = new(AccountActionKind.DeviceCodeLogin, "Microsoft", $"{host}{path}");
        }
        else if (HostIs(host, "google.com") && PathIs("/device"))
        {
            match = new(AccountActionKind.DeviceCodeLogin, "Google", $"{host}{path}");
        }
        else if (HostIs(host, "github.com") && PathIs("/login/device"))
        {
            match = new(AccountActionKind.DeviceCodeLogin, "GitHub", $"{host}{path}");
        }

        if (match is not null)
        {
            return true;
        }

        // İki kez kodlanmış adresler de yakalansın diye iki tur çözülür.
        var decoded = Uri.UnescapeDataString(Uri.UnescapeDataString(text));
        var embedded = EmbeddedLinkRegex().Match(decoded);
        return embedded.Success && TryMatchScheme(embedded.Groups["uri"].Value, out match);
    }

    private static bool HostIs(string host, string domain) =>
        host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);
}
