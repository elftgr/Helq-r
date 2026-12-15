using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.Json;
using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>Kara liste kaynağının türü (gerekçe cümlesi ve öncelik için).</summary>
public enum BlocklistKind
{
    /// <summary>USOM (Ulusal Siber Olaylara Müdahale Merkezi) zararlı bağlantı listesi.</summary>
    Usom,

    /// <summary>Kullanıcının elle eklediği yerel liste (data/blocklist.txt).</summary>
    Local,

    /// <summary>Açık kaynak tehdit istihbaratı listeleri (zararlı yazılım, oltalama, komuta-kontrol).</summary>
    ThreatIntel
}

/// <summary>
/// Bir kara liste kaynağı. <paramref name="Urls"/> sırayla denenir; ilk başarılı adres kullanılır
/// (ör. USOM'un resmi API'si erişilemezse ayna kopyası).
/// </summary>
public sealed record BlocklistFeed(string Id, string DisplayName, BlocklistKind Kind, IReadOnlyList<string> Urls);

/// <summary>Bir kara listenin anlık durumu (sağlık ekranı ve tanılama için).</summary>
public sealed record BlocklistStatus(
    string Id,
    string DisplayName,
    int EntryCount,
    DateTimeOffset? LoadedAtUtc,
    string? Source,
    string? Error);

/// <summary>
/// İtibar ve alan adı yaşı ayarları.
/// </summary>
public sealed class ReputationOptions
{
    /// <summary>USOM'un resmi zararlı adres API'si (sayfalı JSON).</summary>
    public const string UsomApiUrl = "https://siberguvenlik.gov.tr/api/address/index?type=domain";

    /// <summary>USOM'un eski düz metin listesi (bazı ağlarda hâlâ çalışıyor).</summary>
    public const string UsomLegacyListUrl = "https://www.usom.gov.tr/url-list.txt";

    /// <summary>USOM listesinin her gün güncellenen GitHub aynası (resmi kaynaklara erişilemezse).</summary>
    public const string UsomMirrorUrl = "https://raw.githubusercontent.com/elliotwutingfeng/USOM-Blocklists/main/urls.txt";

    /// <summary>
    /// HaGeZi Threat Intelligence Feeds: URLhaus, ThreatFox ve benzeri kaynakları birleştiren,
    /// zararlı yazılım / oltalama / komuta-kontrol alan adları listesi (anahtar gerektirmez).
    /// </summary>
    public const string ThreatIntelUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt";

    public static IReadOnlyList<BlocklistFeed> DefaultFeeds { get; } =
    [
        new("usom", "USOM", BlocklistKind.Usom, [UsomApiUrl, UsomLegacyListUrl, UsomMirrorUrl]),
        new("threat-intel", "Tehdit istihbaratı (HaGeZi TIF)", BlocklistKind.ThreatIntel, [ThreatIntelUrl])
    ];

    /// <summary>İndirilecek kara listeler. Boş liste verilirse yalnızca yerel liste kullanılır.</summary>
    public IReadOnlyList<BlocklistFeed> Feeds { get; init; } = DefaultFeeds;

    /// <summary>RDAP alan adı sorgu taban adresi (rdap.org ilgili kayıt otoritesine yönlendirir).</summary>
    public string RdapBaseUrl { get; init; } = "https://rdap.org/domain/";

    /// <summary>Bu süreden yeni kaydedilmiş alan adları işaretlenir.</summary>
    public int RecentlyRegisteredDays { get; init; } = 30;

    /// <summary>Kara listelerin ne sıklıkla yenileneceği.</summary>
    public TimeSpan BlocklistRefreshInterval { get; init; } = TimeSpan.FromHours(6);

    /// <summary>RDAP gibi tekil sorgular için zaman aşımı (analizi bekletmemesi için kısa tutulur).</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(4);

    /// <summary>Kara liste indirme zaman aşımı (listeler büyüktür, arka planda indirilir).</summary>
    public TimeSpan BlocklistDownloadTimeout { get; init; } = TimeSpan.FromSeconds(180);

    /// <summary>Hiçbir liste henüz yüklenmemişse bir analizin en fazla ne kadar bekleyeceği.</summary>
    public TimeSpan BlocklistWaitPerRequest { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>İndirilen listelerin kaydedileceği klasör (uygulama açılışında önce buradan yüklenir).</summary>
    public string? CacheDirectory { get; init; }

    /// <summary>İsteğe bağlı yerel kara liste dosyası (satır başına bir alan adı / URL).</summary>
    public string? LocalBlocklistPath { get; init; }
}

/// <summary>
/// Alan adını kara listelerde (USOM, tehdit istihbaratı, yerel liste) arar ve RDAP ile kayıt tarihini sorgular.
/// Listeler arka planda indirilir, diske kaydedilir ve bellekte 64 bit özet (hash) kümeleri olarak tutulur;
/// analiz sırasında dışarıya istek gitmez. Ağ hatalarında risk üretmez, <c>Unverified</c> bulgu ile bildirir.
/// Yalnızca alan adı sorgulanır (yol, parametre veya kullanıcı verisi dış servislere gönderilmez).
/// </summary>
public sealed class ReputationAnalyzer : IDisposable
{
    private const string LocalFeedId = "local";

    private readonly ReputationOptions _options;
    private readonly HttpClient _httpClient;
    private readonly HttpClient _downloadClient;
    private readonly IReadOnlyList<BlocklistFeed> _feeds;
    private readonly ConcurrentDictionary<string, FeedState> _states = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (DateTimeOffset At, TechnicalFinding? Finding)> _rdapCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _startGate = new();
    private Task? _refreshTask;
    private DateTimeOffset _lastRefreshStarted = DateTimeOffset.MinValue;

    private sealed class FeedState
    {
        public HashSet<ulong> Hashes { get; init; } = [];
        public DateTimeOffset? LoadedAt { get; init; }
        public string? Source { get; init; }
        public string? Error { get; set; }
    }

    public ReputationAnalyzer(ReputationOptions? options = null, HttpMessageHandler? handler = null)
    {
        _options = options ?? new ReputationOptions();
        var feeds = _options.Feeds.ToList();
        if (!string.IsNullOrWhiteSpace(_options.LocalBlocklistPath))
        {
            feeds.Add(new BlocklistFeed(LocalFeedId, "Yerel kara liste", BlocklistKind.Local, []));
        }

        _feeds = feeds;
        _httpClient = handler is null
            ? new HttpClient { Timeout = _options.RequestTimeout }
            : new HttpClient(handler, disposeHandler: false) { Timeout = _options.RequestTimeout };
        _downloadClient = handler is null
            ? new HttpClient { Timeout = _options.BlocklistDownloadTimeout }
            : new HttpClient(handler, disposeHandler: false) { Timeout = _options.BlocklistDownloadTimeout };

        // Bazı kamu sunucuları tanımadığı istemcileri reddeder; tarayıcı benzeri başlıklar kullanılır.
        foreach (var client in new[] { _httpClient, _downloadClient })
        {
            client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 HELQ-R/1.0");
            client.DefaultRequestHeaders.TryAddWithoutValidation("Accept", "application/json, text/plain, */*");
        }
    }

    /// <summary>Bellekteki toplam kara liste kaydı.</summary>
    public int BlocklistSize => _states.Values.Sum(s => s.Hashes.Count);

    /// <summary>Son liste yükleme hataları (tanılama için).</summary>
    public string? LastBlocklistError
    {
        get
        {
            var errors = GetStatus().Where(s => s.Error is not null).Select(s => $"{s.DisplayName}: {s.Error}").ToList();
            return errors.Count == 0 ? null : string.Join(" | ", errors);
        }
    }

    /// <summary>Her kara listenin kayıt sayısı, kaynağı ve hatası.</summary>
    public IReadOnlyList<BlocklistStatus> GetStatus() => _feeds
        .Select(f => _states.TryGetValue(f.Id, out var s)
            ? new BlocklistStatus(f.Id, f.DisplayName, s.Hashes.Count, s.LoadedAt, s.Source, s.Error)
            : new BlocklistStatus(f.Id, f.DisplayName, 0, null, null, null))
        .ToList();

    /// <summary>Uygulama açılırken çağrılır: listeler ilk analizi beklemeden arka planda yüklenir.</summary>
    public void StartBackgroundRefresh() => _ = GetOrStartRefresh(force: true);

    /// <summary>
    /// Verilen host için kara liste ve alan adı yaşı kontrollerini yapar.
    /// </summary>
    public async Task<IReadOnlyList<TechnicalFinding>> AnalyzeAsync(string? host, CancellationToken cancellationToken = default) =>
        await AnalyzeAsync(host, checkDomainAge: true, cancellationToken).ConfigureAwait(false);

    public async Task<IReadOnlyList<TechnicalFinding>> AnalyzeAsync(string? host, bool checkDomainAge, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(host) || System.Net.IPAddress.TryParse(host.Trim('[', ']'), out _))
        {
            return [];
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        var registrable = DomainAnalyzer.GetRegistrableDomain(normalized);
        var findings = new List<TechnicalFinding>();

        var isOfficial = DomainAnalyzer.IsOfficialBrandDomain(normalized);
        var blocklistTask = isOfficial
            ? Task.FromResult<TechnicalFinding?>(null)
            : CheckBlocklistAsync(normalized, registrable, cancellationToken);
        var ageTask = !checkDomainAge || isOfficial ||
                      DomainAnalyzer.TryGetFreeHostingPlatform(normalized, "/__host_only__", out _)
            ? Task.FromResult<TechnicalFinding?>(null)
            : CheckDomainAgeAsync(registrable, cancellationToken);

        var blocklistFinding = await blocklistTask.ConfigureAwait(false);
        var ageFinding = await ageTask.ConfigureAwait(false);

        if (blocklistFinding is not null)
        {
            findings.Add(blocklistFinding);
        }

        if (ageFinding is not null)
        {
            findings.Add(ageFinding);
        }

        return findings;
    }

    private async Task<TechnicalFinding?> CheckBlocklistAsync(string host, string registrable, CancellationToken ct)
    {
        await EnsureBlocklistAsync(ct).ConfigureAwait(false);

        var loadedFeeds = _feeds.Where(f => _states.TryGetValue(f.Id, out var s) && s.Hashes.Count > 0).ToList();
        if (loadedFeeds.Count == 0)
        {
            return TechnicalFinding.CreateUnverified(
                FindingCodes.ReputationCheckFailed,
                FindingCategory.Reputation,
                "Kara listeler (USOM, tehdit istihbaratı)",
                nameof(ReputationAnalyzer),
                LastBlocklistError ?? "Kara listeler arka planda yükleniyor; birkaç saniye sonra tekrar deneyin.");
        }

        // Host'un kendisi veya kayıtlı alan adına kadar üst alan adlarından biri listede mi?
        var labels = host.Split('.');
        for (var i = 0; i < labels.Length - 1; i++)
        {
            var candidate = string.Join('.', labels[i..]);
            var hash = Hash(candidate);
            foreach (var feed in loadedFeeds.OrderBy(f => f.Kind))
            {
                if (_states[feed.Id].Hashes.Contains(hash))
                {
                    return TechnicalFinding.CreateVerified(
                        FindingCodes.ReputationBlocklisted,
                        FindingCategory.Reputation,
                        $"{candidate} ({feed.DisplayName})",
                        nameof(ReputationAnalyzer),
                        new Dictionary<string, string>
                        {
                            ["source"] = feed.Kind.ToString(),
                            ["sourceName"] = feed.DisplayName,
                            ["matched"] = candidate
                        });
                }
            }

            if (candidate == registrable)
            {
                break;
            }
        }

        return null;
    }

    private async Task EnsureBlocklistAsync(CancellationToken ct)
    {
        var anyLoaded = _states.Values.Any(s => s.Hashes.Count > 0);
        // Hiç liste yüklenemediyse 2 dakikada bir yeniden denenir; yüklüyse belirlenen aralıkta yenilenir.
        var retryAfter = anyLoaded ? _options.BlocklistRefreshInterval : TimeSpan.FromMinutes(2);
        var stale = DateTimeOffset.UtcNow - _lastRefreshStarted > retryAfter;
        if (anyLoaded && !stale)
        {
            return;
        }

        var refresh = GetOrStartRefresh(force: stale);
        if (anyLoaded || refresh.IsCompleted)
        {
            // Eski liste elimizde: yenileme arka planda sürer, analiz bekletilmez.
            return;
        }

        // Hiç liste yok (uygulama yeni açıldı): kısa bir süre bekle, bitmezse analizi bekletme.
        await Task.WhenAny(refresh, Task.Delay(_options.BlocklistWaitPerRequest, ct)).ConfigureAwait(false);
    }

    private Task GetOrStartRefresh(bool force)
    {
        lock (_startGate)
        {
            if (_refreshTask is null || (_refreshTask.IsCompleted && force))
            {
                _lastRefreshStarted = DateTimeOffset.UtcNow;
                _refreshTask = Task.Run(RefreshAllAsync);
            }

            return _refreshTask;
        }
    }

    private async Task RefreshAllAsync()
    {
        // 1) Önce diskteki kopyalar: saniyeler içinde hazır olur, internet yokken de çalışır.
        foreach (var feed in _feeds)
        {
            if (!_states.ContainsKey(feed.Id))
            {
                await TryLoadFromDiskAsync(feed).ConfigureAwait(false);
            }
        }

        // 2) Sonra güncel listeler internetten, paralel olarak.
        await Task.WhenAll(_feeds.Select(DownloadFeedAsync)).ConfigureAwait(false);

        // İndirilen büyük metinler artık gereksiz: belleği geri ver.
        System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(2, GCCollectionMode.Forced, blocking: false, compacting: true);

        foreach (var status in GetStatus().Where(s => s.Id != LocalFeedId || s.EntryCount > 0))
        {
            Console.WriteLine(status.EntryCount > 0
                ? $"[HELQ-R] {status.DisplayName}: {status.EntryCount:N0} kayıt hazır ({status.Source})."
                : $"[HELQ-R] {status.DisplayName}: yüklenemedi. {status.Error}");
        }
    }

    private static readonly char[] SpecialLineChars = { '/', ':', ' ', '\t', '|', '*', '#', '!', '^', '[' };

    private async Task TryLoadFromDiskAsync(BlocklistFeed feed)
    {
        var path = feed.Kind == BlocklistKind.Local ? _options.LocalBlocklistPath : CachePath(feed);
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return;
        }

        try
        {
            var set = new HashSet<ulong>();
            using (var reader = new StreamReader(path))
            {
                // Kayıtlı kopya zaten normalize edilmiş alan adları içerir: doğrudan özetlenir (hızlı açılış).
                var preNormalized = feed.Kind != BlocklistKind.Local;
                while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
                {
                    var trimmed = line.Trim();
                    if (preNormalized && trimmed.Length > 0 && trimmed.IndexOfAny(SpecialLineChars) < 0)
                    {
                        set.Add(Hash(trimmed));
                    }
                    else if (TryNormalizeEntry(line, out var host))
                    {
                        set.Add(Hash(host));
                    }
                }
            }

            set.TrimExcess();
            if (set.Count > 0)
            {
                _states[feed.Id] = new FeedState
                {
                    Hashes = set,
                    LoadedAt = File.GetLastWriteTimeUtc(path),
                    Source = feed.Kind == BlocklistKind.Local ? "yerel dosya" : "kayıtlı kopya"
                };
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Bozuk önbellek analizi etkilemez; indirme denenecek.
        }
    }

    private async Task DownloadFeedAsync(BlocklistFeed feed)
    {
        if (feed.Kind == BlocklistKind.Local)
        {
            await TryLoadFromDiskAsync(feed).ConfigureAwait(false);
            return;
        }

        var errors = new List<string>();
        foreach (var url in feed.Urls)
        {
            try
            {
                // Satır satır işlenir: 800 bin kayıtlık liste bile belleğe bütün olarak alınmaz
                // (ücretsiz sunucuların 512 MB sınırında çalışabilmesi için).
                var set = new HashSet<ulong>();
                var cachePath = CachePath(feed);
                var tempPath = cachePath is null ? null : cachePath + ".tmp";
                StreamWriter? writer = null;
                try
                {
                    if (tempPath is not null)
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(tempPath)!);
                        writer = new StreamWriter(tempPath, append: false);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    writer = null;
                }

                try
                {
                    var lines = IsUsomApi(url) ? ToAsync(await DownloadUsomApiAsync(url).ConfigureAwait(false)) : StreamLinesAsync(url);
                    await foreach (var line in lines.ConfigureAwait(false))
                    {
                        if (TryNormalizeEntry(line, out var host) && set.Add(Hash(host)))
                        {
                            writer?.WriteLine(host);
                        }
                    }
                }
                finally
                {
                    writer?.Dispose();
                }

                if (set.Count == 0)
                {
                    TryDelete(tempPath);
                    errors.Add($"{new Uri(url).Host}: liste boş geldi (biçim değişmiş olabilir)");
                    continue;
                }

                set.TrimExcess();
                _states[feed.Id] = new FeedState
                {
                    Hashes = set,
                    LoadedAt = DateTimeOffset.UtcNow,
                    Source = new Uri(url).Host
                };
                if (writer is not null && tempPath is not null && cachePath is not null)
                {
                    try { File.Move(tempPath, cachePath, overwrite: true); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { TryDelete(tempPath); }
                }
                return;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException or InvalidOperationException)
            {
                errors.Add($"{new Uri(url).Host}: {Describe(ex)}");
            }
        }

        var error = "İndirilemedi: " + string.Join("; ", errors);
        if (_states.TryGetValue(feed.Id, out var existing))
        {
            existing.Error = error + " (kayıtlı kopya kullanılıyor)";
        }
        else
        {
            _states[feed.Id] = new FeedState { Error = error };
        }
    }

    private static bool IsUsomApi(string url) => url.Contains("/api/address/index", StringComparison.OrdinalIgnoreCase);

    private async IAsyncEnumerable<string> StreamLinesAsync(string url)
    {
        using var response = await _downloadClient.GetAsync(url, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"sunucu HTTP {(int)response.StatusCode} döndürdü");
        }

        await using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
        using var reader = new StreamReader(stream);
        while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
        {
            yield return line;
        }
    }

#pragma warning disable CS1998
    private static async IAsyncEnumerable<string> ToAsync(IEnumerable<string> items)
    {
        foreach (var item in items)
        {
            yield return item;
        }
    }
#pragma warning restore CS1998

    private static void TryDelete(string? path)
    {
        try
        {
            if (path is not null && File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private async Task<IEnumerable<string>> DownloadUsomApiAsync(string baseUrl)
    {
        var separator = baseUrl.Contains('?') ? "&" : "?";
        string PageUrl(int page) => $"{baseUrl}{separator}per-page=9999&page={page}";

        var (firstItems, pageCount) = await FetchUsomPageAsync(PageUrl(1)).ConfigureAwait(false);
        var all = new ConcurrentBag<string>(firstItems);
        if (pageCount > 1)
        {
            using var gate = new SemaphoreSlim(4);
            var tasks = Enumerable.Range(2, pageCount - 1).Select(async page =>
            {
                await gate.WaitAsync().ConfigureAwait(false);
                try
                {
                    var (items, _) = await FetchUsomPageAsync(PageUrl(page)).ConfigureAwait(false);
                    foreach (var item in items)
                    {
                        all.Add(item);
                    }
                }
                finally
                {
                    gate.Release();
                }
            });
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }

        return all;
    }

    private async Task<(List<string> Items, int PageCount)> FetchUsomPageAsync(string url)
    {
        using var response = await _downloadClient.GetAsync(url).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"sunucu HTTP {(int)response.StatusCode} döndürdü");
        }

        await using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
        using var doc = await JsonDocument.ParseAsync(stream).ConfigureAwait(false);
        var root = doc.RootElement;
        var items = new List<string>();
        if (root.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
        {
            foreach (var model in models.EnumerateArray())
            {
                if (model.TryGetProperty("url", out var u) && u.GetString() is { Length: > 0 } value)
                {
                    items.Add(value);
                }
            }
        }
        else
        {
            throw new InvalidOperationException("beklenen 'models' alanı yok");
        }

        var pageCount = root.TryGetProperty("pageCount", out var pc) && pc.TryGetInt32(out var n) ? n : 1;
        return (items, Math.Min(pageCount, 500));
    }

    private string? CachePath(BlocklistFeed feed) =>
        string.IsNullOrWhiteSpace(_options.CacheDirectory) ? null : Path.Combine(_options.CacheDirectory, feed.Id + ".txt");

    /// <summary>
    /// Bir kara liste satırını alan adına çevirir. Desteklenen biçimler: düz alan adı, URL,
    /// hosts dosyası ("0.0.0.0 alan.com"), Adblock ("||alan.com^") ve joker ("*.alan.com").
    /// </summary>
    public static bool TryNormalizeEntry(string raw, out string host)
    {
        host = string.Empty;
        var line = raw.Trim();
        if (line.Length == 0 || line[0] is '#' or '!' or '[')
        {
            return false;
        }

        var hashIndex = line.IndexOf(" #", StringComparison.Ordinal);
        if (hashIndex > 0)
        {
            line = line[..hashIndex].Trim();
        }

        var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && (parts[0] is "0.0.0.0" or "127.0.0.1" or "::"))
        {
            line = parts[1];
        }

        line = line.TrimStart('|').TrimEnd('^').TrimStart('*', '.');
        var candidate = line.Contains("://", StringComparison.Ordinal) ? line : "http://" + line;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host) || !uri.Host.Contains('.'))
        {
            return false;
        }

        host = uri.Host.TrimEnd('.').ToLowerInvariant();
        return host is not ("localhost" or "0.0.0.0");
    }

    /// <summary>Kara liste satırlarını normalize edip özet kümesine ekler.</summary>
    public static void AddEntries(HashSet<ulong> set, string text)
    {
        foreach (var raw in text.Split('\n'))
        {
            if (TryNormalizeEntry(raw, out var host))
            {
                set.Add(Hash(host));
            }
        }
    }

    /// <summary>FNV-1a 64 bit: milyonlarca alan adını bellekte küçük tutmak için (çakışma olasılığı ihmal edilebilir).</summary>
    public static ulong Hash(string value)
    {
        var hash = 14695981039346656037UL;
        foreach (var c in value)
        {
            hash ^= char.ToLowerInvariant(c);
            hash *= 1099511628211UL;
        }

        return hash;
    }

    /// <summary>Test ve çevrimdışı kullanım için USOM listesini doğrudan yükler.</summary>
    public void LoadBlocklistForTests(IEnumerable<string> entries, BlocklistKind kind = BlocklistKind.Usom)
    {
        var set = new HashSet<ulong>();
        AddEntries(set, string.Join('\n', entries));
        var feed = _feeds.FirstOrDefault(f => f.Kind == kind) ?? _feeds.First();
        _states[feed.Id] = new FeedState { Hashes = set, LoadedAt = DateTimeOffset.UtcNow, Source = "test" };
        lock (_startGate)
        {
            _lastRefreshStarted = DateTimeOffset.UtcNow;
            _refreshTask ??= Task.CompletedTask;
        }
    }

    private async Task<TechnicalFinding?> CheckDomainAgeAsync(string registrable, CancellationToken ct)
    {
        if (_rdapCache.TryGetValue(registrable, out var cached) && DateTimeOffset.UtcNow - cached.At < TimeSpan.FromHours(12))
        {
            return cached.Finding;
        }

        try
        {
            using var response = await _httpClient
                .GetAsync(_options.RdapBaseUrl + Uri.EscapeDataString(registrable), ct)
                .ConfigureAwait(false);

            if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                // Bazı uzantılar (ör. .tr) RDAP sunmaz; bu bir risk değildir, sessizce geçilir.
                _rdapCache[registrable] = (DateTimeOffset.UtcNow, null);
                return null;
            }

            if (!response.IsSuccessStatusCode)
            {
                return Unverified(registrable, $"RDAP sorgusu başarısız (HTTP {(int)response.StatusCode}).");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            var registered = TryGetRegistrationDate(doc.RootElement);
            TechnicalFinding? finding = null;
            if (registered is not null)
            {
                var ageDays = (DateTimeOffset.UtcNow - registered.Value).TotalDays;
                if (ageDays >= 0 && ageDays < _options.RecentlyRegisteredDays)
                {
                    finding = TechnicalFinding.CreateVerified(
                        FindingCodes.DomainRecentlyRegistered,
                        FindingCategory.Domain,
                        $"{registrable}: {(int)ageDays} gün önce kaydedilmiş ({registered:yyyy-MM-dd})",
                        nameof(ReputationAnalyzer),
                        new Dictionary<string, string> { ["registeredAt"] = registered.Value.ToString("O", CultureInfo.InvariantCulture) });
                }
            }

            _rdapCache[registrable] = (DateTimeOffset.UtcNow, finding);
            return finding;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return Unverified(registrable, ex is TaskCanceledException
                ? "Alan adı kayıt tarihi alınamadı: RDAP sunucusu zamanında yanıt vermedi."
                : $"Alan adı kayıt tarihi alınamadı: {Describe(ex)}");
        }
    }

    /// <summary>RDAP yanıtından "registration" olay tarihini çıkarır.</summary>
    public static DateTimeOffset? TryGetRegistrationDate(JsonElement root)
    {
        if (!root.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        foreach (var ev in events.EnumerateArray())
        {
            if (ev.TryGetProperty("eventAction", out var action) &&
                string.Equals(action.GetString(), "registration", StringComparison.OrdinalIgnoreCase) &&
                ev.TryGetProperty("eventDate", out var date) &&
                DateTimeOffset.TryParse(date.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed))
            {
                return parsed;
            }
        }

        return null;
    }

    private static string Describe(Exception ex)
    {
        if (ex is TaskCanceledException)
        {
            return "zaman aşımı";
        }

        var message = new StringBuilder(ex.Message);
        if (ex.InnerException is not null && !ex.Message.Contains(ex.InnerException.Message, StringComparison.Ordinal))
        {
            message.Append(" (").Append(ex.InnerException.Message).Append(')');
        }

        return message.ToString();
    }

    private static TechnicalFinding Unverified(string registrable, string reason) =>
        TechnicalFinding.CreateUnverified(
            FindingCodes.ReputationCheckFailed,
            FindingCategory.Reputation,
            $"{registrable} (alan adı yaşı)",
            nameof(ReputationAnalyzer),
            reason);

    public void Dispose()
    {
        _httpClient.Dispose();
        _downloadClient.Dispose();
    }
}
