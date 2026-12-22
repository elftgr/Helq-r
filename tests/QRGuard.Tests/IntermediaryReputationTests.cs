using System.Net;
using System.Text;
using QRGuard.Api.Services;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

/// <summary>Aradaki QR servisinin riski ile son durağın riskinin ayrı değerlendirildiğini doğrular.</summary>
public class IntermediaryReputationTests
{
    private const string Video = "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=RDdQw4w9WgXcQ&start_radio=1";

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private static HttpResponseMessage Text(string body, string type = "text/html") =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, type) };

    private static HttpResponseMessage RedirectTo(string location) =>
        new(HttpStatusCode.Found)
        {
            Headers = { Location = new Uri(location) },
            Content = new StringContent("<html><head><title>302 Moved</title></head></html>", Encoding.UTF8, "text/html")
        };

    private static async Task<AnalyzeResponse> AnalyzeAsync(
        string payload, Func<Uri, HttpResponseMessage> web, string listed, BlocklistKind kind = BlocklistKind.ThreatIntel,
        Func<Uri, HttpResponseMessage>? page = null)
    {
        var guard = new SsrfGuard(new SsrfGuardOptions(), (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        using var redirects = new RedirectTraceAnalyzer(guard, new StubHandler(r => web(r.RequestUri!)));
        using var reputation = new ReputationAnalyzer(
            new ReputationOptions { Feeds = [new BlocklistFeed("liste", "Deneme listesi", kind, ["https://liste.example/l.txt"])] },
            new StubHandler(r => r.RequestUri!.Host == "liste.example"
                ? Text(listed, "text/plain")
                : new HttpResponseMessage(HttpStatusCode.NotFound)));
        await reputation.AnalyzeAsync("isinma.example.com");
        var service = new QrAnalysisService(
            new QrPayloadParser(), new UrlLexicalAnalyzer(), new DomainAnalyzer(), new ShortenerAnalyzer(), redirects,
            new FeatureExtractor(), new MethodARuleEngine(), new MethodBMlEngine("yok.zip"), new MethodCHybridEngine(),
            new PageInspectionAnalyzer(guard, testHandler: new StubHandler(r => (page ?? web)(r.RequestUri!))), reputation);
        return await service.AnalyzeAsync(new AnalyzeRequest(payload, traceRedirects: true, inspectPage: true, checkReputation: true));
    }

    private static Func<Uri, HttpResponseMessage> Route(string from, string to) =>
        uri => uri.Host == from ? RedirectTo(to) : Text("<html><head><title>Menü</title></head></html>");

    private static HttpResponseMessage YouTubePage(Uri uri) => uri.AbsolutePath == "/oembed"
        ? Text("""{"title":"Deneme Videosu","type":"video"}""", "application/json")
        : RedirectTo("https://www.google.com/sorry/index");

    [Fact]
    public async Task ListedQrService_WithOfficialDestination_IsCaution_AndShowsVideoTitle()
    {
        var response = await AnalyzeAsync("https://scan.page/p/4pHoLt", Route("scan.page", Video), "scan.page", page: YouTubePage);

        Assert.Equal("caution", response.CitizenReport!.Verdict);
        Assert.Equal(RiskLevel.Medium, response.MethodC!.RiskLevel);
        Assert.Contains("www.youtube.com", response.CitizenReport.VerdictSubtitle);
        Assert.Contains(response.CitizenReport.Reasons, r => r.FindingCode == FindingCodes.ReputationIntermediaryListed);
        Assert.DoesNotContain(response.Findings, f => f.Code == FindingCodes.ReputationBlocklisted);
        Assert.Equal("Deneme Videosu", response.PageInspection!.PageTitle);
        Assert.True(response.PageInspection.TitleFromVideoService);
        Assert.DoesNotContain(response.CitizenReport.PassedChecks, c => c.Contains("form yok", StringComparison.Ordinal));
        Assert.Contains(response.CitizenReport.NotChecked, c => c.Contains("yönlendirdi", StringComparison.Ordinal));
        Assert.Equal(["listed", "official"], response.RouteStops.Select(s => s.Status));
    }

    [Fact]
    public async Task ListedQrService_WithUnlistedReadablePage_IsCaution()
    {
        var response = await AnalyzeAsync("https://scan.page/p/a", Route("scan.page", "https://kahveduragi.com.tr/menu"), "scan.page");

        Assert.Equal("caution", response.CitizenReport!.Verdict);
        Assert.Equal(["listed", "clean"], response.RouteStops.Select(s => s.Status));
    }

    [Theory]
    [InlineData("https://scan.page/p/a", "scan.page", "scan.page\nkahveduragi.com.tr", BlocklistKind.ThreatIntel)] // son durak da listede
    [InlineData("https://scan.page/p/a", "scan.page", "kahveduragi.com.tr", BlocklistKind.ThreatIntel)] // yalnızca son durak listede
    [InlineData("https://scan.page/p/a", "scan.page", "scan.page", BlocklistKind.Usom)] // resmi kayıt hafifletilmez
    [InlineData("https://bilinmeyen-yer.com/a", "bilinmeyen-yer.com", "bilinmeyen-yer.com", BlocklistKind.ThreatIntel)] // ortak servis değil
    public async Task OtherListings_StayDanger(string payload, string from, string listed, BlocklistKind kind)
    {
        var response = await AnalyzeAsync(payload, Route(from, "https://kahveduragi.com.tr/menu"), listed, kind);

        Assert.Equal("danger", response.CitizenReport!.Verdict);
        Assert.Contains(response.Findings, f => f.Code == FindingCodes.ReputationBlocklisted);
        Assert.DoesNotContain(response.Findings, f => f.Code == FindingCodes.ReputationIntermediaryListed);
    }

    [Fact]
    public async Task ListedDestination_IsTheOneNamedInTheReport()
    {
        var response = await AnalyzeAsync(
            "https://scan.page/p/a", Route("scan.page", "https://kahveduragi.com.tr/menu"), "scan.page\nkahveduragi.com.tr");

        var reason = Assert.Single(response.CitizenReport!.Reasons, r => r.FindingCode == FindingCodes.ReputationBlocklisted);
        Assert.Contains("kahveduragi.com.tr", reason.Text);
    }

    [Fact]
    public async Task DestinationThatSendsTheBrowserElsewhere_StaysDanger()
    {
        var response = await AnalyzeAsync("https://scan.page/p/a", Route("scan.page", "https://kahveduragi.com.tr/menu"), "scan.page",
            page: _ => RedirectTo("https://baska-yer.com/giris"));

        Assert.Equal("danger", response.CitizenReport!.Verdict);
        Assert.Null(response.PageInspection!.PageTitle);
    }

    [Fact]
    public async Task ListedMiddleHop_IsNotHidden()
    {
        var response = await AnalyzeAsync("https://scan.page/p/a", uri => uri.Host switch
        {
            "scan.page" => RedirectTo("https://kotu-ara-durak.com/x"),
            "kotu-ara-durak.com" => RedirectTo(Video),
            _ => Text("<html></html>")
        }, "scan.page\nkotu-ara-durak.com");

        Assert.Equal("danger", response.CitizenReport!.Verdict);
    }

    [Theory]
    [InlineData("https://www.youtube.com/watch?list=x&v=dQw4w9WgXcQ", "dQw4w9WgXcQ")]
    [InlineData("https://youtu.be/dQw4w9WgXcQ?t=4", "dQw4w9WgXcQ")]
    [InlineData("https://m.youtube.com/shorts/dQw4w9WgXcQ", "dQw4w9WgXcQ")]
    [InlineData("https://www.youtube.com/@kanal", null)]
    [InlineData("https://www.youtube.com/watch?v=kisa", null)]
    [InlineData("https://youtube.com.ornek.net/watch?v=dQw4w9WgXcQ", null)]
    public void YouTubeVideoId_IsReadOnlyFromYouTube(string url, string? expected) =>
        Assert.Equal(expected, PageInspectionAnalyzer.YouTubeVideoId(new Uri(url)));
}
