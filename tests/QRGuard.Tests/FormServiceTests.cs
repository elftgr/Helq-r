using System.Net;
using QRGuard.Api.Services;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

/// <summary>Resmi form servislerinin zararlı sayılmadığını, taklitlerinin ise yakalanmaya devam ettiğini doğrular.</summary>
public class FormServiceTests
{
    private const string Query = "/Pages/ResponsePage.aspx?id=CClghVvhukORSDi8dzqBbk1dlVpi8SBIh7yxnVeXd5dUNlMwVlE5NkdPU1pWV0tSTDNQMkhPT081Ui4u&origin=QRCode";

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private static async Task<AnalyzeResponse> AnalyzeAsync(string url, string? redirectTo = null)
    {
        var guard = new SsrfGuard(new SsrfGuardOptions(), (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        var first = new Uri(url).Host;
        using var redirects = new RedirectTraceAnalyzer(guard, new StubHandler(r =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK);
            if (redirectTo is not null && r.RequestUri!.Host == first)
            {
                response = new HttpResponseMessage(HttpStatusCode.MovedPermanently);
                response.Headers.Location = new Uri(redirectTo);
            }

            return response;
        }));
        var service = new QrAnalysisService(
            new QrPayloadParser(), new UrlLexicalAnalyzer(), new DomainAnalyzer(), new ShortenerAnalyzer(), redirects,
            new FeatureExtractor(), new MethodARuleEngine(), new MethodBMlEngine("yok.zip"), new MethodCHybridEngine());
        return await service.AnalyzeAsync(new AnalyzeRequest(url, traceRedirects: true, inspectPage: false, checkReputation: false));
    }

    [Theory]
    [InlineData("https://forms.office.com" + Query, "https://forms.cloud.microsoft" + Query, "Microsoft Forms")]
    [InlineData("https://forms.gle/abcDEF12345678901", "https://docs.google.com/forms/d/e/1FAIpQLSf3xYb8nQ2mZkJvT7wLrP5uHcXeGdA9sKiVoN4yBtRqW6jM0g/viewform", "Google Forms")]
    public async Task OfficialForm_IsCaution_WithoutFakeSiteReasons(string url, string target, string service)
    {
        var response = await AnalyzeAsync(url, target);

        Assert.Equal("caution", response.CitizenReport!.Verdict);
        Assert.Equal(RiskLevel.Medium, response.MethodC!.RiskLevel);
        Assert.Contains(service, response.CitizenReport.VerdictSubtitle);
        Assert.DoesNotContain(response.CitizenReport.Reasons, r => r.Severity == "critical");
        Assert.DoesNotContain(response.Findings, f => f.Code is FindingCodes.DomainTyposquatting
            or FindingCodes.DomainBrandImpersonation or FindingCodes.RedirectCrossDomain);
    }

    /// <summary>Adres kalıbı modeli çok yüksek puan verse de resmi form servisinde karar kurallara kalır; başka işaret varsa kalmaz.</summary>
    [Theory]
    [InlineData("https://forms.cloud.microsoft/r/AbCdEf1234", null, RiskLevel.Medium)]
    [InlineData("https://forms.cloud.microsoft/r/AbCdEf1234", FindingCodes.PageBrandContentMismatch, RiskLevel.High)]
    [InlineData("https://forms.cloud.microsoft/r/AbCdEf1234", FindingCodes.RedirectCrossDomain, RiskLevel.High)]
    public void Hybrid_IgnoresAddressPattern_OnlyOnCleanFormService(string url, string? extra, RiskLevel expected)
    {
        var payload = new QrPayloadParser().Parse(url);
        var findings = new DomainAnalyzer().Analyze(payload).ToList();
        if (extra is not null)
        {
            findings.Add(TechnicalFinding.CreateVerified(extra, FindingCategory.Redirect, "x", "test"));
        }

        var model = new MethodBResult(true, 99.9, 0.999f, RiskLevel.High);
        var result = new MethodCHybridEngine().Evaluate(payload, findings, new MethodARuleEngine().Evaluate(findings), model);

        Assert.Equal(expected, result.RiskLevel);
    }

    [Theory]
    [InlineData("https://teams.cloud.microsoft/")]
    [InlineData("https://www.cloud.com/")]
    public void CloudIsAnOrdinaryWord(string url) =>
        Assert.DoesNotContain(new DomainAnalyzer().Analyze(new QrPayloadParser().Parse(url)),
            f => f.Code is FindingCodes.DomainTyposquatting or FindingCodes.DomainBrandImpersonation);

    [Theory]
    [InlineData("https://icloud-giris.com/")]
    [InlineData("https://c1oud.com/")]
    [InlineData("https://iclod.com/")]
    [InlineData("https://forms.cloud.microsoft.giris-yap.com/")]
    [InlineData("https://forms-cloud-microsoft.com/")]
    public void Imitations_AreStillDetected(string url) =>
        Assert.Contains(new DomainAnalyzer().Analyze(new QrPayloadParser().Parse(url)),
            f => f.Code is FindingCodes.DomainTyposquatting or FindingCodes.DomainBrandImpersonation or FindingCodes.DomainEmbeddedTld);

    [Fact]
    public async Task RedirectFromFormServiceToAnotherSite_IsStillCrossDomain()
    {
        var response = await AnalyzeAsync("https://forms.gle/abcDEF12345678901", "https://baska-yer.com/giris");

        Assert.Contains(response.Findings, f => f.Code == FindingCodes.RedirectCrossDomain);
    }
}
