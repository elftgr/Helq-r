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

/// <summary>300 güvenilir siteyle yapılan denemede çıkan yanlış alarmların geri gelmediğini doğrular.</summary>
public class TrustedSiteFalseAlarmTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private static async Task<AnalyzeResponse> AnalyzeAsync(string url, params (string From, string To)[] redirects)
    {
        var guard = new SsrfGuard(new SsrfGuardOptions(), (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        using var tracer = new RedirectTraceAnalyzer(guard, new StubHandler(r =>
        {
            var hit = redirects.FirstOrDefault(x => x.From == r.RequestUri!.AbsoluteUri);
            var response = new HttpResponseMessage(hit.To is null ? HttpStatusCode.OK : HttpStatusCode.Found);
            if (hit.To is not null)
            {
                response.Headers.Location = new Uri(hit.To);
            }

            return response;
        }));
        var service = new QrAnalysisService(
            new QrPayloadParser(), new UrlLexicalAnalyzer(), new DomainAnalyzer(), new ShortenerAnalyzer(), tracer,
            new FeatureExtractor(), new MethodARuleEngine(), new MethodBMlEngine("yok.zip"), new MethodCHybridEngine());
        return await service.AnalyzeAsync(new AnalyzeRequest(url, traceRedirects: true, inspectPage: false, checkReputation: false));
    }

    private const string Login = "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fcalendar.google.com%2Fa%3Fb%3Dc&dsh=S1&followup=https%3A%2F%2Fcalendar.google.com&osid=1&passive=1&service=cl&flowName=Glif&ifkv=AbC";

    [Fact]
    public async Task LoginPageOfTheSameOwner_IsNotSuspicious()
    {
        var response = await AnalyzeAsync("https://calendar.google.com/calendar/u/0/r", ("https://calendar.google.com/calendar/u/0/r", Login));

        Assert.Equal("safe", response.CitizenReport!.Verdict);
    }

    [Fact]
    public async Task HttpStopInsideSameSite_IsNotDowngrade_WhenPathEndsOnHttps()
    {
        var response = await AnalyzeAsync("https://www.bilkent.edu.tr/",
            ("https://www.bilkent.edu.tr/", "http://w3.bilkent.edu.tr/bilkent/"),
            ("http://w3.bilkent.edu.tr/bilkent/", "https://w3.bilkent.edu.tr/tr/"));

        Assert.Equal("safe", response.CitizenReport!.Verdict);
    }

    [Theory]
    [InlineData("http://w3.bilkent.edu.tr/bilkent/")]
    [InlineData("http://baska-yer.com/")]
    public async Task EndingOnHttp_IsStillDowngrade(string target)
    {
        var response = await AnalyzeAsync("https://www.bilkent.edu.tr/", ("https://www.bilkent.edu.tr/", target));

        Assert.Contains(response.Findings, f => f.Code == FindingCodes.RedirectDowngradeToHttp);
    }

    [Fact]
    public async Task ShortLink_ToOrdinarySite_IsCaution_NotDanger()
    {
        var response = await AnalyzeAsync("https://bit.ly/3xYzAbC", ("https://bit.ly/3xYzAbC", "https://kahveduragi.com.tr/menu"));

        Assert.Equal(RiskLevel.Medium, response.MethodC!.RiskLevel);
        Assert.Contains(response.CitizenReport!.Reasons, r => r.FindingCode == FindingCodes.RedirectCrossDomain);
    }

    [Fact]
    public async Task ShortLink_ToFakeSite_IsStillDanger()
    {
        var response = await AnalyzeAsync("https://bit.ly/3xYzAbC", ("https://bit.ly/3xYzAbC", "https://paypa1.com/giris"));

        Assert.Equal("danger", response.CitizenReport!.Verdict);
    }

    [Theory]
    [InlineData("https://maps.app.goo.gl/AbCdEfGhIjKlMn123")]
    [InlineData("https://spotify.link/AbCdEfGhIj")]
    [InlineData("https://zoom.us/j/98765432101?pwd=QWJjRGVGZ0hpSmtMbU5vUHFSc1R1")]
    [InlineData("https://www.mastercard.com.tr/")]
    [InlineData("https://www.e-devlet.gov.tr/")]
    [InlineData("https://commons.wikimedia.org/wiki/Golden_Gate_Bridge")]
    [InlineData("https://email.mijndomein.nl/")]
    [InlineData("https://mobile.engadget.com/")]
    public void KnownAddresses_HaveNoFindings(string url)
    {
        var payload = new QrPayloadParser().Parse(url);

        Assert.Empty(new DomainAnalyzer().Analyze(payload));
        Assert.Empty(new ShortenerAnalyzer().Analyze(payload));
        Assert.Empty(new UrlLexicalAnalyzer().Analyze(payload));
    }

    [Theory]
    [InlineData("https://edevl3t.gov/sorgula")]
    [InlineData("https://zoom.us.giris-yap.com/")]
    [InlineData("https://yildiz.edu.tr.giris-yap.com/")]
    [InlineData("https://paypal-giris.github.io/")]
    [InlineData("https://maps.app.goo.gl.giris-yap.com/")]
    public void Lookalikes_AreNotTreatedAsKnown(string url)
    {
        var payload = new QrPayloadParser().Parse(url);

        Assert.False(DomainAnalyzer.IsKnownOwner(payload.Host));
        Assert.NotEmpty(new DomainAnalyzer().Analyze(payload));
    }

    [Theory]
    [InlineData("https://www.googletagmanager.com/ns.html?id=GTM-ABC", false)]
    [InlineData("//www.googletagmanager.com/ns.html?id=GTM-ABC", false)]
    [InlineData("https://www.googletagmanager.com.evil.net/x", true)]
    [InlineData("https://evil.net/x?www.googletagmanager.com", true)]
    public void MeasurementFrame_IsNotAHiddenPage(string src, bool expected)
    {
        var html = $"<iframe src=\"{src}\" height=\"0\" width=\"0\" style=\"display:none;visibility:hidden\"></iframe>";

        var findings = PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("https://ornek.com/"), html);

        Assert.Equal(expected, findings.Any(f => f.Code == FindingCodes.PageHiddenIframe));
    }

    [Fact]
    public void HiddenPage_NextToMeasurementFrame_IsStillFound()
    {
        const string html = "<iframe src=\"https://www.googletagmanager.com/ns.html?id=G\" height=\"0\"></iframe><iframe src=\"https://evil.net/x\" height=\"0\"></iframe>";

        Assert.Contains(PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("https://ornek.com/"), html),
            f => f.Code == FindingCodes.PageHiddenIframe && f.ObservedValue.Contains("evil.net"));
    }

    [Fact]
    public void ModelOnlyWarning_SaysNoSpecificSignWasFound()
    {
        var report = new PlainLanguageReportBuilder().Build(new QrPayloadParser().Parse("https://ornek-klinik.com/randevu"), [], RiskLevel.Medium);

        Assert.Empty(report.Reasons);
        Assert.Contains("Belirli bir tehlike işareti bulmadık", report.VerdictSubtitle);
    }

    [Fact]
    public async Task UniversityLoginPage_IsSafe()
    {
        const string start = "https://odtuclass.metu.edu.tr/login/index.php";
        var response = await AnalyzeAsync(start,
            (start, "http://odtuclass2026f.metu.edu.tr/login/index.php"),
            ("http://odtuclass2026f.metu.edu.tr/login/index.php", "https://odtuclass2026f.metu.edu.tr/login/index.php"));

        Assert.Equal("safe", response.CitizenReport!.Verdict);
    }

    /// <summary>HELQ-R'ın kendi ana sayfası, içindeki örnekler yüzünden saldırı sayfası sayılmamalı.</summary>
    [Fact]
    public void OwnHomePage_IsNotReportedAsAttack()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "QRGuard.sln")))
        {
            directory = directory.Parent;
        }

        var html = File.ReadAllText(Path.Combine(directory!.FullName, "src/QRGuard.Api/wwwroot/index.html"));

        Assert.Empty(PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("https://helq-r.onrender.com/"), html));
    }
}
