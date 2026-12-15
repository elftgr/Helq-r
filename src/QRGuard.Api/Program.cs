using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using QRGuard.Api.Endpoints;
using QRGuard.Api.Services;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

var skipBrowser = args.Any(a => a.Equals("--no-browser", StringComparison.OrdinalIgnoreCase) ||
                              a.Equals("--no-browser=true", StringComparison.OrdinalIgnoreCase)) ||
                  string.Equals(Environment.GetEnvironmentVariable("QRGUARD_NO_BROWSER"), "1", StringComparison.Ordinal);

var hostArgs = args
    .Where(a => !a.Equals("--no-browser", StringComparison.OrdinalIgnoreCase) &&
                !a.Equals("--no-browser=true", StringComparison.OrdinalIgnoreCase))
    .ToArray();

var baseWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
var builder = Directory.Exists(baseWwwRoot)
    ? WebApplication.CreateBuilder(new WebApplicationOptions
    {
        Args = hostArgs,
        ContentRootPath = AppContext.BaseDirectory,
        WebRootPath = baseWwwRoot
    })
    : WebApplication.CreateBuilder(hostArgs);

var hasExplicitUrls =
    hostArgs.Any(a => a.Equals("--urls", StringComparison.OrdinalIgnoreCase) ||
                      a.StartsWith("--urls=", StringComparison.OrdinalIgnoreCase)) ||
    !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ASPNETCORE_URLS"));

if (!hasExplicitUrls)
{
    builder.WebHost.UseUrls("http://localhost:5050");
}

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

var qrGuardSection = builder.Configuration.GetSection("QRGuard");
var maxRedirectHops = qrGuardSection.GetValue("MaxRedirectHops", 5);
var redirectTimeoutMs = qrGuardSection.GetValue("RedirectTimeoutMs", 5000);
var ruleWeight = qrGuardSection.GetValue("RuleWeight", MethodCHybridEngine.DefaultRuleWeight);
var mlWeight = qrGuardSection.GetValue("MlWeight", MethodCHybridEngine.DefaultMlWeight);
var configuredModelPath = qrGuardSection.GetValue<string>("ModelPath") ?? "data/models/qrguard-url-model.zip";
var configuredExperimentLogPath = qrGuardSection.GetValue<string>("ExperimentLogPath") ?? "data/experiment_logs.jsonl";

var repoRoot = FindRepoRoot(builder.Environment.ContentRootPath);
var resolvedModelPath = ResolveRepoRelativePath(configuredModelPath, builder.Environment.ContentRootPath, repoRoot, requireExistingFile: true);
var resolvedExperimentLogPath = ResolveRepoRelativePath(configuredExperimentLogPath, builder.Environment.ContentRootPath, repoRoot, requireExistingFile: false);

builder.Services.AddSingleton<QrPayloadParser>();
builder.Services.AddSingleton<UrlLexicalAnalyzer>();
builder.Services.AddSingleton<DomainAnalyzer>();
builder.Services.AddSingleton<ShortenerAnalyzer>();
builder.Services.AddSingleton(new SsrfGuard(new SsrfGuardOptions
{
    MaxRedirectHops = maxRedirectHops,
    RequestTimeout = TimeSpan.FromMilliseconds(redirectTimeoutMs)
}));
builder.Services.AddSingleton<RedirectTraceAnalyzer>();
var pageInspectionEnabled = qrGuardSection.GetValue("PageInspectionEnabled", true);
var reputationEnabled = qrGuardSection.GetValue("ReputationEnabled", true);
builder.Services.AddSingleton(sp => new PageInspectionAnalyzer(
    sp.GetRequiredService<SsrfGuard>(),
    qrGuardSection.GetValue("PageInspectionMaxBytes", PageInspectionAnalyzer.DefaultMaxBytes)));
var configuredUsomUrls = qrGuardSection.GetSection("UsomUrls").Get<string[]>();
var reputationFeeds = new List<BlocklistFeed>
{
    new("usom", "USOM", BlocklistKind.Usom,
        configuredUsomUrls is { Length: > 0 } ? configuredUsomUrls : ReputationOptions.DefaultFeeds[0].Urls)
};
if (qrGuardSection.GetValue("ThreatIntelEnabled", true))
{
    reputationFeeds.Add(new("threat-intel", "Tehdit istihbaratı (HaGeZi TIF)", BlocklistKind.ThreatIntel,
        [qrGuardSection.GetValue<string>("ThreatIntelUrl") ?? ReputationOptions.ThreatIntelUrl]));
}

builder.Services.AddSingleton(_ => new ReputationAnalyzer(new ReputationOptions
{
    Feeds = reputationFeeds,
    RdapBaseUrl = qrGuardSection.GetValue<string>("RdapBaseUrl") ?? new ReputationOptions().RdapBaseUrl,
    RecentlyRegisteredDays = qrGuardSection.GetValue("RecentlyRegisteredDays", 30),
    LocalBlocklistPath = ResolveRepoRelativePath(
        qrGuardSection.GetValue<string>("LocalBlocklistPath") ?? "data/blocklist.txt",
        builder.Environment.ContentRootPath, repoRoot, requireExistingFile: false),
    CacheDirectory = ResolveRepoRelativePath(
        qrGuardSection.GetValue<string>("BlocklistCacheDirectory") ?? "data/blocklists",
        builder.Environment.ContentRootPath, repoRoot, requireExistingFile: false)
}));
builder.Services.AddSingleton<FeatureExtractor>();
builder.Services.AddSingleton<MethodARuleEngine>();
builder.Services.AddSingleton<EvidenceExplanationBuilder>();
builder.Services.AddSingleton(_ => new MethodBMlEngine(resolvedModelPath));
builder.Services.AddSingleton(sp => new MethodCHybridEngine(
    sp.GetRequiredService<EvidenceExplanationBuilder>(),
    ruleWeight,
    mlWeight));
builder.Services.AddSingleton(sp => new QrAnalysisService(
    sp.GetRequiredService<QrPayloadParser>(),
    sp.GetRequiredService<UrlLexicalAnalyzer>(),
    sp.GetRequiredService<DomainAnalyzer>(),
    sp.GetRequiredService<ShortenerAnalyzer>(),
    sp.GetRequiredService<RedirectTraceAnalyzer>(),
    sp.GetRequiredService<FeatureExtractor>(),
    sp.GetRequiredService<MethodARuleEngine>(),
    sp.GetRequiredService<MethodBMlEngine>(),
    sp.GetRequiredService<MethodCHybridEngine>(),
    pageInspectionEnabled ? sp.GetRequiredService<PageInspectionAnalyzer>() : null,
    reputationEnabled ? sp.GetRequiredService<ReputationAnalyzer>() : null));

var app = builder.Build();

app.UseDefaultFiles();
var staticContentTypes = new Microsoft.AspNetCore.StaticFiles.FileExtensionContentTypeProvider();
staticContentTypes.Mappings[".webmanifest"] = "application/manifest+json";

app.UseStaticFiles(new StaticFileOptions
{
    ContentTypeProvider = staticContentTypes,
    // Arayüz dosyaları güncellendiğinde tarayıcının eski JS/CSS kopyasını kullanmaması için önbellek kapalı.
    OnPrepareResponse = ctx =>
    {
        ctx.Context.Response.Headers.CacheControl = "no-cache, no-store, must-revalidate";
        ctx.Context.Response.Headers.Pragma = "no-cache";
        ctx.Context.Response.Headers.Expires = "0";
    }
});

app.MapAnalyzeEndpoints();
app.MapExperimentEndpoints(resolvedExperimentLogPath);

app.Lifetime.ApplicationStarted.Register(() =>
{
    if (reputationEnabled)
    {
        // USOM listesi büyük olduğu için ilk analizi beklemeden arka planda indirilir.
        app.Services.GetRequiredService<ReputationAnalyzer>().StartBackgroundRefresh();
    }

    var launchUrl = app.Urls.FirstOrDefault() ?? "http://localhost:5050";
    launchUrl = launchUrl
        .Replace("://0.0.0.0:", "://localhost:", StringComparison.OrdinalIgnoreCase)
        .Replace("://[::]:", "://localhost:", StringComparison.OrdinalIgnoreCase);

    Console.WriteLine($"HELQ-R başlatıldı: {launchUrl}");
    Console.WriteLine("Kapatmak için bu pencereyi kapatabilir veya Ctrl + C tuşlarına basabilirsiniz.");

    if (!skipBrowser)
    {
        try
        {
            Process.Start(new ProcessStartInfo(launchUrl) { UseShellExecute = true });
        }
        catch
        {
            // Tarayıcı otomatik açılamasa bile sunucu çalışmaya devam eder.
        }
    }
});

app.Run();

static string? FindRepoRoot(string startDirectory)
{
    var dir = new DirectoryInfo(startDirectory);
    while (dir is not null)
    {
        if (File.Exists(Path.Combine(dir.FullName, "QRGuard.sln")))
        {
            return dir.FullName;
        }

        dir = dir.Parent;
    }

    return null;
}

static string ResolveRepoRelativePath(string configuredPath, string contentRoot, string? repoRoot, bool requireExistingFile)
{
    if (Path.IsPathRooted(configuredPath))
    {
        return configuredPath;
    }

    var candidates = new List<string>
    {
        Path.GetFullPath(configuredPath, AppContext.BaseDirectory),
        Path.GetFullPath(configuredPath, Directory.GetCurrentDirectory()),
        Path.GetFullPath(configuredPath, contentRoot)
    };

    if (!string.IsNullOrWhiteSpace(repoRoot))
    {
        candidates.Add(Path.GetFullPath(configuredPath, repoRoot));
    }

    if (requireExistingFile)
    {
        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
    }

    return !string.IsNullOrWhiteSpace(repoRoot)
        ? Path.GetFullPath(configuredPath, repoRoot)
        : candidates[0];
}

public partial class Program { }
