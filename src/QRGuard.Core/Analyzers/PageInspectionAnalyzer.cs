using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using QRGuard.Core.Models;
using QRGuard.Core.Security;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// Güvenli ön ziyaretin kullanıcıya gösterilebilecek özeti.
/// </summary>
public sealed record PageInspectionSummary(
    string Url,
    bool Completed,
    int? StatusCode = null,
    string? ContentType = null,
    string? PageTitle = null,
    bool UsesHttps = false,
    bool HasPasswordField = false,
    bool HasCardField = false,
    bool HasIdentityField = false,
    int FormCount = 0,
    string? CertificateIssuer = null,
    DateTimeOffset? CertificateValidFrom = null,
    DateTimeOffset? CertificateValidTo = null,
    string? CertificateProblem = null,
    long BytesRead = 0,
    long ElapsedMs = 0,
    string? FailureReason = null,
    bool TitleFromVideoService = false);

/// <summary>
/// Güvenli ön ziyaret sonucu: doğrulanmış/doğrulanamayan bulgular ve özet.
/// </summary>
public sealed record PageInspectionResult(
    IReadOnlyList<TechnicalFinding> Findings,
    PageInspectionSummary Summary);

/// <summary>
/// Kullanıcı bağlantıyı açmadan önce hedef sayfayı sunucu tarafında güvenli biçimde ziyaret eder:
/// JavaScript çalıştırmaz, yalnızca ilk <see cref="MaxBytes"/> baytı okur, iç ağ adreslerine bağlantıyı
/// bağlantı anında (DNS rebinding'e karşı) yeniden doğrular ve hiçbir form göndermez.
/// Sayfa içeriğinden şifresiz giriş formu, marka taklidi, gizli iframe, gizlenmiş script, otomatik dosya indirme,
/// sayfa içi yönlendirme ve TLS sertifika sorunlarını tespit eder.
/// </summary>
public sealed partial class PageInspectionAnalyzer
{
    public const int DefaultMaxBytes = 1024 * 1024;
    private const int NewCertificateDays = 14;
    private const int MaxSameSiteRedirects = 3;

    private static readonly string[] DangerousDownloadExtensions =
        [".apk", ".exe", ".msi", ".bat", ".cmd", ".scr", ".js", ".vbs", ".jar", ".dmg", ".ps1", ".hta", ".lnk", ".iso", ".xapk"];

    private static readonly string[] DangerousContentTypes =
        ["application/vnd.android.package-archive", "application/x-msdownload", "application/x-msdos-program",
         "application/x-ms-installer", "application/java-archive", "application/x-sh", "application/hta"];

    /// <summary>Sayfa başlığında aranan görünen marka adları -> marka anahtarı.</summary>
    private static readonly (string Display, string Brand)[] BrandDisplayNames =
    [
        ("paypal", "paypal"), ("microsoft", "microsoft"), ("outlook", "microsoft"), ("office 365", "microsoft"),
        ("office365", "microsoft"), ("onedrive", "microsoft"), ("google", "google"), ("gmail", "google"),
        ("apple", "apple"), ("icloud", "apple"), ("netflix", "netflix"), ("instagram", "instagram"),
        ("facebook", "facebook"), ("whatsapp", "whatsapp"), ("linkedin", "linkedin"), ("amazon", "amazon"),
        ("binance", "binance"), ("e-devlet", "edevlet"), ("edevlet", "edevlet"), ("türkiye.gov.tr", "edevlet"),
        ("ziraat", "ziraat"), ("garanti", "garanti"), ("iş bankası", "isbank"), ("işbank", "isbank"),
        ("isbank", "isbank"), ("akbank", "akbank"), ("yapı kredi", "yapikredi"), ("yapikredi", "yapikredi"),
        ("halkbank", "halkbank"), ("vakıfbank", "vakifbank"), ("vakifbank", "vakifbank"), ("denizbank", "denizbank"),
        ("enpara", "enpara"), ("papara", "papara"), ("ptt", "ptt"), ("turkcell", "turkcell"), ("vodafone", "vodafone"),
        ("türk telekom", "turktelekom"), ("trendyol", "trendyol"), ("hepsiburada", "hepsiburada"),
        ("sahibinden", "sahibinden"), ("yemeksepeti", "yemeksepeti"), ("aras kargo", "araskargo"),
        ("yurtiçi kargo", "yurticikargo"), ("mng kargo", "mngkargo"), ("türk hava yolları", "thy"),
        ("turkish airlines", "turkishairlines"), ("sgk", "sgk"), ("mhrs", "mhrs")
    ];

    private static readonly string[] SensitiveContextWords =
        ["banka", "bank", "giriş", "giris", "login", "sign in", "şifre", "sifre", "password", "kredi kartı",
         "ödeme", "odeme", "payment", "e-devlet", "internet şubesi", "mobil şube", "hesabım"];

    private readonly SsrfGuard _ssrfGuard;
    private readonly HttpMessageHandler? _testHandler;

    public int MaxBytes { get; }

    /// <summary>Yalnızca birim testlerinde yerel test sunucusuna bağlanmak için; üretimde her zaman false.</summary>
    internal bool AllowLoopbackForTests { get; init; }

    public PageInspectionAnalyzer(SsrfGuard ssrfGuard, int maxBytes = DefaultMaxBytes, HttpMessageHandler? testHandler = null)
    {
        _ssrfGuard = ssrfGuard ?? throw new ArgumentNullException(nameof(ssrfGuard));
        MaxBytes = maxBytes > 0 ? maxBytes : DefaultMaxBytes;
        _testHandler = testHandler;
    }

    /// <summary>
    /// Hedef URL'yi güvenli ön ziyaretle inceler. Ağ hatası veya SSRF engelinde <c>Unverified</c> bulgu döner.
    /// </summary>
    public async Task<PageInspectionResult> InspectAsync(string url, CancellationToken cancellationToken = default)
    {
        var started = System.Diagnostics.Stopwatch.StartNew();

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return Failed(url, "Yalnızca http/https adresleri ön ziyaretle incelenebilir.", started);
        }

        var validation = AllowLoopbackForTests
            ? new SsrfValidationResult(SsrfValidationOutcome.Allowed)
            : await _ssrfGuard.ValidateUriAsync(uri, cancellationToken).ConfigureAwait(false);
        if (!validation.IsAllowed)
        {
            return Failed(url, validation.Reason ?? "Adres güvenlik politikası nedeniyle ziyaret edilmedi.", started);
        }

        var requested = uri;
        var tls = new TlsCapture();
        using var client = CreateClient(tls);

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_ssrfGuard.Options.RequestTimeout);

            var response = await SendGetAsync(client, uri, timeout.Token).ConfigureAwait(false);

            // Bazı siteler (ör. Google Dokümanlar) telefon tarayıcısını aynı sitenin başka bir sayfasına yönlendirir.
            // Yalnızca aynı alan adı içinde ve her adım SSRF denetiminden geçerek izlenir.
            for (var i = 0; i < MaxSameSiteRedirects && SameSiteRedirectTarget(uri, response) is { } next; i++)
            {
                if (!AllowLoopbackForTests &&
                    !(await _ssrfGuard.ValidateUriAsync(next, timeout.Token).ConfigureAwait(false)).IsAllowed)
                {
                    break;
                }

                response.Dispose();
                uri = next;
                response = await SendGetAsync(client, uri, timeout.Token).ConfigureAwait(false);
            }

            using var finalResponse = response;

            var findings = new List<TechnicalFinding>();
            AddTlsFindings(uri, tls, findings);

            var contentType = response.Content.Headers.ContentType?.MediaType?.ToLowerInvariant();
            var disposition = response.Content.Headers.ContentDisposition;
            var downloadName = disposition?.FileNameStar ?? disposition?.FileName?.Trim('"');
            var isAttachment = string.Equals(disposition?.DispositionType, "attachment", StringComparison.OrdinalIgnoreCase);

            if (IsDangerousDownload(uri, contentType, downloadName, isAttachment, out var downloadObserved))
            {
                findings.Add(Verified(FindingCodes.PageAutoDownload, FindingCategory.Content, downloadObserved));
                return new PageInspectionResult(findings, new PageInspectionSummary(
                    uri.AbsoluteUri, true, (int)response.StatusCode, contentType,
                    UsesHttps: uri.Scheme == Uri.UriSchemeHttps,
                    CertificateIssuer: tls.Issuer, CertificateValidFrom: tls.ValidFrom, CertificateValidTo: tls.ValidTo,
                    CertificateProblem: tls.Problem, ElapsedMs: started.ElapsedMilliseconds));
            }

            var (html, bytesRead) = await ReadLimitedAsync(response, MaxBytes, timeout.Token).ConfigureAwait(false);
            var isHtml = contentType is null || contentType.Contains("html", StringComparison.Ordinal) || LooksLikeHtml(html);
            var page = isHtml ? AnalyzeHtml(uri, html, findings) : new HtmlFacts(null, false, false, false, 0);

            // 3xx yanıtın "302 Moved" gibi metni sayfanın başlığı değildir.
            var title = (int)response.StatusCode is >= 300 and < 400 ? null : page.Title;
            var videoTitle = YouTubeVideoId(requested) is { } videoId
                ? await ReadYouTubeTitleAsync(client, videoId, timeout.Token).ConfigureAwait(false)
                : null;

            return new PageInspectionResult(findings, new PageInspectionSummary(
                uri.AbsoluteUri,
                Completed: true,
                StatusCode: (int)response.StatusCode,
                ContentType: contentType,
                PageTitle: videoTitle ?? title,
                UsesHttps: uri.Scheme == Uri.UriSchemeHttps,
                HasPasswordField: page.HasPassword,
                HasCardField: page.HasCard,
                HasIdentityField: page.HasIdentity,
                FormCount: page.FormCount,
                CertificateIssuer: tls.Issuer,
                CertificateValidFrom: tls.ValidFrom,
                CertificateValidTo: tls.ValidTo,
                CertificateProblem: tls.Problem,
                BytesRead: bytesRead,
                ElapsedMs: started.ElapsedMilliseconds,
                TitleFromVideoService: videoTitle is not null));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failed(url, "Sayfa zaman aşımı süresi içinde yanıt vermedi.", started);
        }
        catch (HttpRequestException ex)
        {
            // TLS hatası nedeniyle bağlantı kurulamadıysa bu doğrulanmış bir sertifika bulgusudur.
            if (tls.Problem is not null)
            {
                var findings = new List<TechnicalFinding>();
                AddTlsFindings(uri, tls, findings);
                return new PageInspectionResult(findings, new PageInspectionSummary(
                    uri.AbsoluteUri, false, UsesHttps: true, CertificateIssuer: tls.Issuer,
                    CertificateValidFrom: tls.ValidFrom, CertificateValidTo: tls.ValidTo, CertificateProblem: tls.Problem,
                    ElapsedMs: started.ElapsedMilliseconds, FailureReason: ex.Message));
            }

            return Failed(url, $"Sayfaya bağlanılamadı: {ex.Message}", started);
        }
    }

    private static async Task<HttpResponseMessage> SendGetAsync(HttpClient client, Uri uri, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.TryAddWithoutValidation("User-Agent",
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36");
        request.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5");
        request.Headers.TryAddWithoutValidation("Accept-Language", "tr-TR,tr;q=0.9,en;q=0.6");
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>YouTube video adresindeki 11 karakterlik video kimliği; video adresi değilse null.</summary>
    internal static string? YouTubeVideoId(Uri uri)
    {
        var host = uri.DnsSafeHost.ToLowerInvariant();
        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        string? id = null;
        if (host == "youtu.be")
        {
            id = segments.FirstOrDefault();
        }
        else if (host is "youtube.com" or "www.youtube.com" or "m.youtube.com" or "music.youtube.com")
        {
            id = segments switch
            {
                ["watch"] => uri.Query.TrimStart('?').Split('&')
                    .FirstOrDefault(p => p.StartsWith("v=", StringComparison.Ordinal))?[2..],
                ["shorts" or "live" or "embed", var v, ..] => v,
                _ => null
            };
        }

        return id is { Length: 11 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ? id : null;
    }

    /// <summary>
    /// YouTube sunuculara video sayfası yerine yönlendirme döndürebildiği için başlık, YouTube'un herkese açık
    /// oEmbed servisinden okunur. Okunamazsa null döner; bu bir inceleme hatası sayılmaz.
    /// </summary>
    private async Task<string?> ReadYouTubeTitleAsync(HttpClient client, string videoId, CancellationToken cancellationToken)
    {
        var uri = new Uri("https://www.youtube.com/oembed?format=json&url=" +
                          Uri.EscapeDataString($"https://www.youtube.com/watch?v={videoId}"));
        try
        {
            if (!(await _ssrfGuard.ValidateUriAsync(uri, cancellationToken).ConfigureAwait(false)).IsAllowed)
            {
                return null;
            }

            using var response = await SendGetAsync(client, uri, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return null;
            }

            var (json, _) = await ReadLimitedAsync(response, 64 * 1024, cancellationToken).ConfigureAwait(false);
            using var document = System.Text.Json.JsonDocument.Parse(json);
            return document.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object &&
                   document.RootElement.TryGetProperty("title", out var title) &&
                   title.ValueKind == System.Text.Json.JsonValueKind.String &&
                   !string.IsNullOrWhiteSpace(title.GetString())
                ? title.GetString()!.Trim()
                : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or System.Text.Json.JsonException or IOException)
        {
            return null;
        }
    }

    private static bool IsMeasurementFrame(string iframe)
    {
        var src = IframeSrcRegex().Match(iframe);
        if (!src.Success)
        {
            return false;
        }

        var value = src.Groups["src"].Value.Trim();
        return Uri.TryCreate(value.StartsWith("//", StringComparison.Ordinal) ? "https:" + value : value, UriKind.Absolute, out var uri) &&
               uri.Host is "www.googletagmanager.com" or "googletagmanager.com" or "td.doubleclick.net";
    }

    private static Uri? SameSiteRedirectTarget(Uri current, HttpResponseMessage response)
    {
        if ((int)response.StatusCode is not (301 or 302 or 303 or 307 or 308) || response.Headers.Location is not { } location)
        {
            return null;
        }

        var target = new Uri(current, location);
        var sameSite = target.Scheme == current.Scheme && target.Port == current.Port &&
                       string.Equals(
                           DomainAnalyzer.GetRegistrableDomain(target.DnsSafeHost),
                           DomainAnalyzer.GetRegistrableDomain(current.DnsSafeHost),
                           StringComparison.OrdinalIgnoreCase);
        return sameSite && target != current ? target : null;
    }

    private HttpClient CreateClient(TlsCapture tls)
    {
        if (_testHandler is not null)
        {
            return new HttpClient(_testHandler, disposeHandler: false);
        }

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            UseCookies = false,
            // Doğrudan bağlantı: hedef IP'nin bağlantı anında doğrulanabilmesi için proxy kullanılmaz.
            UseProxy = false,
            ConnectTimeout = _ssrfGuard.Options.RequestTimeout,
            SslOptions = new SslClientAuthenticationOptions
            {
                // Sertifikayı inceleyip kaydederiz; geçersiz olsa bile yalnızca okuma yapıldığı (hiçbir veri gönderilmediği)
                // için içerik analizi sürer ve sorun doğrulanmış bulgu olarak raporlanır.
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                {
                    tls.Record(certificate, errors);
                    return true;
                }
            },
            // DNS rebinding koruması: bağlanılacak IP bağlantı anında yeniden doğrulanır.
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;
                var addresses = IPAddress.TryParse(host, out var literal)
                    ? [literal]
                    : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);

                if (addresses.Length == 0 || (!AllowLoopbackForTests && addresses.Any(SsrfGuard.IsBlockedIpAddress)))
                {
                    throw new HttpRequestException($"Ön ziyaret iç/özel ağ adresine bağlanmayı reddetti ({host}).");
                }

                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };

        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private static async Task<(string Html, long Bytes)> ReadLimitedAsync(HttpResponseMessage response, int maxBytes, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer = new byte[maxBytes];
        var total = 0;
        while (total < maxBytes)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total, maxBytes - total), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        var charset = response.Content.Headers.ContentType?.CharSet;
        Encoding encoding;
        try
        {
            encoding = string.IsNullOrWhiteSpace(charset) ? Encoding.UTF8 : Encoding.GetEncoding(charset.Trim('"'));
        }
        catch (ArgumentException)
        {
            encoding = Encoding.UTF8;
        }

        return (encoding.GetString(buffer, 0, total), total);
    }

    private sealed record HtmlFacts(string? Title, bool HasPassword, bool HasCard, bool HasIdentity, int FormCount);

    /// <summary>
    /// HTML içeriğini statik olarak inceler (JavaScript çalıştırılmaz). Test edilebilmesi için public'tir.
    /// </summary>
    public static IReadOnlyList<TechnicalFinding> AnalyzeHtmlForTests(Uri pageUri, string html)
    {
        var findings = new List<TechnicalFinding>();
        AnalyzeHtml(pageUri, html, findings);
        return findings;
    }

    private static HtmlFacts AnalyzeHtml(Uri pageUri, string html, List<TechnicalFinding> findings)
    {
        var title = ExtractTitle(html);
        var forms = FormRegex().Matches(html);
        var hasPassword = PasswordInputRegex().IsMatch(html);
        var hasCard = CardInputRegex().IsMatch(html);
        var hasIdentity = IdentityInputRegex().IsMatch(html);
        var hasSensitiveInput = hasPassword || hasCard || hasIdentity;
        var pageIsHttps = pageUri.Scheme == Uri.UriSchemeHttps;
        var pageRegistrable = DomainAnalyzer.GetRegistrableDomain(pageUri.Host);

        var sensitiveLabel = string.Join(", ", new[]
        {
            hasPassword ? "şifre alanı" : null,
            hasCard ? "kredi kartı alanı" : null,
            hasIdentity ? "T.C. kimlik no alanı" : null
        }.Where(x => x is not null));

        // 1) Şifre/kart formu şifresiz bağlantıda veya HTTPS sayfadan HTTP'ye gönderiliyor
        var insecureAction = forms
            .Select(m => ResolveAction(pageUri, ActionRegex().Match(m.Value).Groups["action"].Value))
            .FirstOrDefault(a => a is not null && a.Scheme == Uri.UriSchemeHttp);

        if (hasSensitiveInput && (!pageIsHttps || insecureAction is not null))
        {
            var observed = !pageIsHttps
                ? sensitiveLabel
                : $"{sensitiveLabel} (form HTTP adresine gönderiliyor: {insecureAction!.GetLeftPart(UriPartial.Path)})";
            findings.Add(Verified(FindingCodes.PageInsecureCredentialForm, FindingCategory.Content, observed));
        }

        // 2) Form verisi başka bir alan adına gönderiliyor
        if (hasSensitiveInput)
        {
            var crossDomain = forms
                .Select(m => ResolveAction(pageUri, ActionRegex().Match(m.Value).Groups["action"].Value))
                .FirstOrDefault(a => a is not null &&
                                     !string.Equals(DomainAnalyzer.GetRegistrableDomain(a.Host), pageRegistrable, StringComparison.OrdinalIgnoreCase));
            if (crossDomain is not null)
            {
                findings.Add(Verified(FindingCodes.PageFormCrossDomainSubmit, FindingCategory.Content, crossDomain.Host));
            }
        }

        // 3) Marka içeriği ama resmi olmayan alan adı
        var visibleBrandText = $"{title} {ExtractHeadings(html)} {ExtractSiteName(html)}".ToLowerInvariant();
        var mentionedBrand = BrandDisplayNames.FirstOrDefault(b => ContainsWord(visibleBrandText, b.Display));
        var brandIsForeign = mentionedBrand.Brand is not null && !DomainAnalyzer.IsOfficialDomainForBrand(pageUri.Host, mentionedBrand.Brand);
        if (brandIsForeign && hasSensitiveInput)
        {
            findings.Add(Verified(FindingCodes.PageBrandContentMismatch, FindingCategory.Content,
                $"{mentionedBrand.Display} (sayfa başlığı: \"{Truncate(title, 60)}\")"));
        }

        // 4) Banka / kurum / giriş bağlamı şifresiz HTTP üzerinden (form olmasa bile)
        if (!pageIsHttps && !hasSensitiveInput)
        {
            var context = mentionedBrand.Brand is not null
                ? mentionedBrand.Display
                : SensitiveContextWords.FirstOrDefault(w => ContainsWord(visibleBrandText, w));
            if (context is not null)
            {
                findings.Add(Verified(FindingCodes.PageSensitiveOverHttp, FindingCategory.Content, context));
            }
        }

        // 5) Gizli iframe
        // Google Etiket Yöneticisi ve benzeri ölçüm servisleri kendi kurulum yönergesinde görünmez çerçeve kullanır.
        var hiddenIframe = HiddenIframeRegex().Matches(html).FirstOrDefault(m => !IsMeasurementFrame(m.Value));
        if (hiddenIframe is not null)
        {
            var src = IframeSrcRegex().Match(hiddenIframe.Value);
            findings.Add(Verified(FindingCodes.PageHiddenIframe, FindingCategory.Content,
                src.Success ? Truncate(src.Groups["src"].Value, 80) : "kaynağı belirtilmemiş gizli çerçeve"));
        }

        // 6) Gizlenmiş script
        var obfuscated = ObfuscatedScriptRegex().Match(html);
        if (obfuscated.Success)
        {
            findings.Add(Verified(FindingCodes.PageObfuscatedScript, FindingCategory.Content, Truncate(obfuscated.Value, 50)));
        }

        // 7) Sayfa içi anında yönlendirme (meta refresh veya script ile başka alan adına)
        var refresh = MetaRefreshRegex().Match(html);
        var target = refresh.Success ? refresh.Groups["url"].Value : null;
        if (target is null)
        {
            var jsRedirect = JsRedirectRegex().Match(html);
            target = jsRedirect.Success ? jsRedirect.Groups["url"].Value : null;
        }

        var targetUri = target is null ? null : ResolveAction(pageUri, target);
        if (targetUri is not null &&
            !string.Equals(DomainAnalyzer.GetRegistrableDomain(targetUri.Host), pageRegistrable, StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(Verified(FindingCodes.PageMetaRefreshRedirect, FindingCategory.Content, Truncate(targetUri.AbsoluteUri, 80)));
        }

        // 8) Sayfa ziyaretçiyi bir hesap bağlama adresine gönderiyor (ör. sahte "Signal grubuna katıl" sayfası)
        if (DeviceLinkDetector.TryDetectInPage(pageUri, html, out var deviceLink))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.PageDeviceLink,
                FindingCategory.Content,
                $"{deviceLink.Service} ({deviceLink.Marker})",
                nameof(PageInspectionAnalyzer),
                new Dictionary<string, string> { ["service"] = deviceLink.Service }));
        }

        return new HtmlFacts(title, hasPassword, hasCard, hasIdentity, forms.Count);
    }

    private static void AddTlsFindings(Uri uri, TlsCapture tls, List<TechnicalFinding> findings)
    {
        if (uri.Scheme != Uri.UriSchemeHttps || !tls.Captured)
        {
            return;
        }

        if (tls.Problem is not null)
        {
            findings.Add(Verified(FindingCodes.TlsCertificateInvalid, FindingCategory.Security, tls.Problem));
        }

        if (tls.ValidFrom is { } from)
        {
            var age = DateTimeOffset.UtcNow - from;
            if (age >= TimeSpan.Zero && age.TotalDays < NewCertificateDays)
            {
                findings.Add(Verified(FindingCodes.TlsCertificateNew, FindingCategory.Security,
                    $"{Math.Max(0, (int)age.TotalDays)} gün önce alınmış (yayıncı: {tls.Issuer ?? "bilinmiyor"})"));
            }
        }
    }

    private static bool IsDangerousDownload(Uri uri, string? contentType, string? fileName, bool isAttachment, out string observed)
    {
        observed = string.Empty;
        var name = fileName ?? Path.GetFileName(uri.AbsolutePath);
        var ext = Path.GetExtension(name ?? string.Empty).ToLowerInvariant();

        if (contentType is not null && DangerousContentTypes.Contains(contentType))
        {
            observed = $"{(string.IsNullOrEmpty(name) ? "dosya" : name)} ({contentType})";
            return true;
        }

        if (DangerousDownloadExtensions.Contains(ext) && (isAttachment || contentType is null ||
            !contentType.Contains("html", StringComparison.Ordinal)))
        {
            observed = $"{name}{(contentType is null ? string.Empty : $" ({contentType})")}";
            return true;
        }

        return false;
    }

    private static Uri? ResolveAction(Uri pageUri, string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var decoded = WebUtility.HtmlDecode(raw.Trim().Trim('"', '\''));
        if (decoded.StartsWith('#') || decoded.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return Uri.TryCreate(pageUri, decoded, out var resolved) &&
               (resolved.Scheme == Uri.UriSchemeHttp || resolved.Scheme == Uri.UriSchemeHttps)
            ? resolved
            : null;
    }

    private static string? ExtractTitle(string html)
    {
        var m = TitleRegex().Match(html);
        return m.Success ? CollapseWhitespace(WebUtility.HtmlDecode(m.Groups["t"].Value)) : null;
    }

    private static string ExtractHeadings(string html) =>
        string.Join(' ', HeadingRegex().Matches(html).Take(5).Select(m => WebUtility.HtmlDecode(StripTags(m.Groups["t"].Value))));

    private static string ExtractSiteName(string html)
    {
        var m = SiteNameRegex().Match(html);
        return m.Success ? WebUtility.HtmlDecode(m.Groups["n"].Value) : string.Empty;
    }

    private static bool LooksLikeHtml(string text) =>
        text.Contains("<html", StringComparison.OrdinalIgnoreCase) || text.Contains("<form", StringComparison.OrdinalIgnoreCase);

    private static bool ContainsWord(string haystack, string word)
    {
        var idx = haystack.IndexOf(word, StringComparison.Ordinal);
        while (idx >= 0)
        {
            var beforeOk = idx == 0 || !char.IsLetterOrDigit(haystack[idx - 1]);
            var end = idx + word.Length;
            var afterOk = end >= haystack.Length || !char.IsLetterOrDigit(haystack[end]);
            if (beforeOk && afterOk)
            {
                return true;
            }

            idx = haystack.IndexOf(word, idx + 1, StringComparison.Ordinal);
        }

        return false;
    }

    private static string StripTags(string s) => TagRegex().Replace(s, " ");

    private static string CollapseWhitespace(string s) => WhitespaceRegex().Replace(s, " ").Trim();

    private static string Truncate(string? s, int max) =>
        string.IsNullOrEmpty(s) ? string.Empty : (s.Length <= max ? s : s[..max] + "…");

    private static TechnicalFinding Verified(string code, FindingCategory category, string observed) =>
        TechnicalFinding.CreateVerified(code, category, string.IsNullOrWhiteSpace(observed) ? code : observed, nameof(PageInspectionAnalyzer));

    private static PageInspectionResult Failed(string url, string reason, System.Diagnostics.Stopwatch sw) =>
        new(
            [TechnicalFinding.CreateUnverified(FindingCodes.PageInspectionFailed, FindingCategory.Content, url, nameof(PageInspectionAnalyzer), reason)],
            new PageInspectionSummary(url, false, ElapsedMs: sw.ElapsedMilliseconds, FailureReason: reason));

    private sealed class TlsCapture
    {
        public bool Captured { get; private set; }
        public string? Issuer { get; private set; }
        public DateTimeOffset? ValidFrom { get; private set; }
        public DateTimeOffset? ValidTo { get; private set; }
        public string? Problem { get; private set; }

        public void Record(X509Certificate? certificate, SslPolicyErrors errors)
        {
            Captured = true;
            if (certificate is not null)
            {
                using var cert2 = new X509Certificate2(certificate);
                Issuer = cert2.GetNameInfo(X509NameType.SimpleName, forIssuer: true);
                ValidFrom = new DateTimeOffset(cert2.NotBefore.ToUniversalTime(), TimeSpan.Zero);
                ValidTo = new DateTimeOffset(cert2.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            }

            if (errors == SslPolicyErrors.None)
            {
                Problem = null;
                return;
            }

            var problems = new List<string>();
            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
            {
                problems.Add("site sertifika sunmadı");
            }

            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
            {
                problems.Add("sertifika bu alan adına ait değil");
            }

            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
            {
                problems.Add(ValidTo is { } to && to < DateTimeOffset.UtcNow
                    ? $"sertifikanın süresi {to:yyyy-MM-dd} tarihinde dolmuş"
                    : "sertifika güvenilir bir kuruluş tarafından verilmemiş (kendinden imzalı olabilir)");
            }

            Problem = string.Join("; ", problems);
        }
    }

    [GeneratedRegex(@"<form\b[^>]*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FormRegex();

    [GeneratedRegex(@"\baction\s*=\s*(?:""(?<action>[^""]*)""|'(?<action>[^']*)'|(?<action>[^\s>]+))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ActionRegex();

    [GeneratedRegex(@"<input\b[^>]*\btype\s*=\s*[""']?password\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasswordInputRegex();

    [GeneratedRegex(@"<input\b[^>]*\b(name|id|autocomplete|placeholder)\s*=\s*[""']?[^""'>]*(cc-number|cardnumber|card_number|card-number|kartno|kart_no|kart-no|kartnumarasi|cvv|cvc|cc-csc|son kullanma)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CardInputRegex();

    [GeneratedRegex(@"<input\b[^>]*\b(name|id|placeholder)\s*=\s*[""']?[^""'>]*(tckn|tc_kimlik|tckimlik|tc-kimlik|tcno|tc_no|kimlik no|kimlik numara)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IdentityInputRegex();

    [GeneratedRegex(@"<title[^>]*>(?<t>[\s\S]{0,300}?)</title>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TitleRegex();

    [GeneratedRegex(@"<h[12][^>]*>(?<t>[\s\S]{0,300}?)</h[12]>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HeadingRegex();

    [GeneratedRegex(@"<meta[^>]*property\s*=\s*[""']og:site_name[""'][^>]*content\s*=\s*[""'](?<n>[^""']{1,100})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteNameRegex();

    [GeneratedRegex(@"<iframe\b[^>]*(\b(width|height)\s*=\s*[""']?0[""'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HiddenIframeRegex();

    [GeneratedRegex(@"\bsrc\s*=\s*[""']?(?<src>[^""'\s>]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IframeSrcRegex();

    [GeneratedRegex(@"eval\s*\(\s*(atob|unescape|decodeURIComponent|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e)|document\.write\s*\(\s*(unescape|atob)\s*\(|String\.fromCharCode\s*\((\s*\d+\s*,){25,}|(\\x[0-9a-fA-F]{2}){40,}", RegexOptions.CultureInvariant)]
    private static partial Regex ObfuscatedScriptRegex();

    [GeneratedRegex(@"<meta[^>]*http-equiv\s*=\s*[""']?refresh[""']?[^>]*content\s*=\s*[""']?\s*\d+\s*;\s*url\s*=\s*['""]?(?<url>[^""'>\s]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MetaRefreshRegex();

    [GeneratedRegex(@"(?:window\.|document\.|top\.)?location(?:\.href)?\s*(?:=|\.replace\s*\(|\.assign\s*\()\s*[""'](?<url>https?://[^""']+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex JsRedirectRegex();

    [GeneratedRegex(@"<[^>]+>")]
    private static partial Regex TagRegex();

    [GeneratedRegex(@"\s+")]
    private static partial Regex WhitespaceRegex();
}
