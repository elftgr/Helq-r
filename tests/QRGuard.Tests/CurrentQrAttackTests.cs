using System.Net;
using System.Text.Json;
using QRGuard.Api.Services;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

/// <summary>Hesap bağlama, iç içe, bölünmüş ve hedefi değişen QR saldırılarının engellendiğini doğrular.</summary>
public class CurrentQrAttackTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private static async Task<AnalyzeResponse> AnalyzeAsync(
        AnalyzeRequest request,
        Func<HttpRequestMessage, HttpResponseMessage>? responder = null)
    {
        var guard = new SsrfGuard(new SsrfGuardOptions(), (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        using var handler = new StubHandler(responder ?? (_ => new HttpResponseMessage(HttpStatusCode.OK)));
        using var redirects = new RedirectTraceAnalyzer(guard, handler);
        var service = new QrAnalysisService(
            new QrPayloadParser(), new UrlLexicalAnalyzer(), new DomainAnalyzer(), new ShortenerAnalyzer(), redirects,
            new FeatureExtractor(), new MethodARuleEngine(), new MethodBMlEngine("yok.zip"), new MethodCHybridEngine());
        return await service.AnalyzeAsync(request);
    }

    private static AnalyzeRequest Request(
        string payload, QrScanContext? scan = null, Dictionary<string, KnownDestination>? known = null) =>
        new(payload, traceRedirects: true, inspectPage: false, checkReputation: false, scan: scan, knownDestinations: known);

    private static HttpResponseMessage RedirectTo(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.TryAddWithoutValidation("Location", location);
        return response;
    }

    [Theory]
    [InlineData("sgnl://linkdevice?uuid=abc&pub_key=def", "Signal")]
    [InlineData("SGNL://LinkDevice?uuid=abc", "Signal")]
    [InlineData("tsdevice:/?uuid=abc&pub_key=def", "Signal")]
    [InlineData("tg://login?token=AQIDBAUG", "Telegram")]
    [InlineData("2@AbCdEfGhIjKlMnOpQrStUv==,AbCd+/12=,EfGh34=,IjKl56=,1", "WhatsApp")]
    [InlineData("https://wa.me/settings/linked_devices#2@abc,def,ghi", "WhatsApp")]
    [InlineData("https://discord.com/ra/abcDEF123", "Discord")]
    [InlineData("https://s.team/q/1/123456", "Steam")]
    [InlineData("https://ornek-davet.com/git?u=sgnl%3A%2F%2Flinkdevice%3Fuuid%3Dabc", "Signal")]
    public async Task DeviceLinkCode_IsHighRisk_AndOpeningIsBlocked(string payload, string service)
    {
        var response = await AnalyzeAsync(Request(payload));

        var finding = Assert.Single(response.Findings, f => f.Code == FindingCodes.PayloadDeviceLink);
        Assert.Contains(service, finding.ObservedValue);
        Assert.Equal(RiskLevel.High, response.MethodC!.RiskLevel);
        Assert.Equal("danger", response.CitizenReport!.Verdict);
        Assert.True(response.CitizenReport.OpenBlocked);
        Assert.Contains(response.CitizenReport.Reasons, r => r.Text.Contains(service, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("https://signal.group/#CjQKIabc")]
    [InlineData("https://signal.org/install")]
    [InlineData("https://web.whatsapp.com/")]
    [InlineData("https://wa.me/905551112233")]
    [InlineData("https://t.me/kanal")]
    [InlineData("https://discord.com/invite/abc")]
    [InlineData("https://www.google.com/search?q=sgnl")]
    public async Task OrdinaryMessengerLinks_AreNotFlaggedAsDeviceLink(string payload)
    {
        var response = await AnalyzeAsync(Request(payload));

        Assert.DoesNotContain(response.Findings, f => f.Code is FindingCodes.PayloadDeviceLink or FindingCodes.PayloadDeviceCodeLogin);
        Assert.False(response.CitizenReport!.OpenBlocked);
    }

    [Theory]
    [InlineData("https://microsoft.com/devicelogin")]
    [InlineData("https://login.microsoftonline.com/common/oauth2/deviceauth")]
    [InlineData("https://www.google.com/device")]
    [InlineData("https://github.com/login/device")]
    public async Task DeviceCodePages_WarnButDoNotBlock(string payload)
    {
        var response = await AnalyzeAsync(Request(payload));

        Assert.Contains(response.Findings, f => f.Code == FindingCodes.PayloadDeviceCodeLogin);
        Assert.NotEqual(RiskLevel.Low, response.MethodC!.RiskLevel);
        Assert.False(response.CitizenReport!.OpenBlocked);
    }

    [Theory]
    [InlineData("intent://scan/#Intent;scheme=zxing;end")]
    [InlineData("sgnl://signal.group/#abc")]
    [InlineData("bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")]
    public async Task OtherAppLinks_AreNoLongerReportedAsHarmlessText(string payload)
    {
        var response = await AnalyzeAsync(Request(payload));

        Assert.Equal(PayloadType.AppLink, response.Payload.PayloadType);
        Assert.Contains(response.Findings, f => f.Code == FindingCodes.PayloadAppDeepLink);
        Assert.Equal("caution", response.CitizenReport!.Verdict);
    }

    [Fact]
    public async Task HttpRedirectToDeviceLink_IsBlocked()
    {
        var response = await AnalyzeAsync(Request("https://ornek-grup.com/katil"), _ => RedirectTo("sgnl://linkdevice?uuid=abc&pub_key=def"));

        Assert.Contains(response.Findings, f => f.Code == FindingCodes.PayloadDeviceLink);
        Assert.True(response.CitizenReport!.OpenBlocked);
    }

    [Fact]
    public void PageScriptOpeningDeviceLink_IsDetected_ButPlainTextMentionIsNot()
    {
        var page = new Uri("https://ornek-grup.com/");
        var attack = PageInspectionAnalyzer.AnalyzeHtmlForTests(page,
            "<html><script>var redirect = 'sgnl://linkdevice?uuid=a'; window.location = redirect;</script></html>");
        var article = PageInspectionAnalyzer.AnalyzeHtmlForTests(page,
            "<html><p>Saldırganlar sgnl://linkdevice adresini kullanıyor.</p></html>");

        Assert.Contains(attack, f => f.Code == FindingCodes.PageDeviceLink);
        Assert.DoesNotContain(article, f => f.Code == FindingCodes.PageDeviceLink);
    }

    [Fact]
    public async Task NestedCodes_ReportTheRiskiestCode_AndBlock()
    {
        var response = await AnalyzeAsync(Request("https://www.google.com",
            new QrScanContext(QrScanLayout.Nested, ["miscoroft.com"])));

        Assert.Equal("miscoroft.com", response.Payload.RawText);
        Assert.Contains(response.Findings, f => f.Code == FindingCodes.QrNestedCodes);
        Assert.True(response.CitizenReport!.OpenBlocked);
        Assert.Equal(2, response.ScannedCodes.Count);
        Assert.Equal(RiskLevel.High, Assert.Single(response.ScannedCodes, c => c.IsPrimary).RiskLevel);
        Assert.Equal(RiskLevel.Low, Assert.Single(response.ScannedCodes, c => !c.IsPrimary).RiskLevel);
    }

    [Fact]
    public async Task SeparateCodesInOneImage_AreAllAnalyzed_WithoutBeingBlocked()
    {
        var response = await AnalyzeAsync(Request("https://www.google.com",
            new QrScanContext(QrScanLayout.Multiple, ["https://www.apple.com"])));

        Assert.Contains(response.Findings, f => f.Code == FindingCodes.QrMultipleCodes);
        Assert.Equal(RiskLevel.Low, response.MethodC!.RiskLevel);
        Assert.False(response.CitizenReport!.OpenBlocked);
    }

    [Fact]
    public async Task RepeatedIdenticalCode_IsNotTreatedAsNested()
    {
        var response = await AnalyzeAsync(Request("https://www.google.com",
            new QrScanContext(QrScanLayout.Nested, ["https://www.google.com"])));

        Assert.DoesNotContain(response.Findings, f => f.Code == FindingCodes.QrNestedCodes);
        Assert.Empty(response.ScannedCodes);
    }

    [Fact]
    public async Task ReassembledSplitCode_IsHighRisk_AndBlocked()
    {
        var response = await AnalyzeAsync(Request("https://www.google.com", new QrScanContext(reassembledFromParts: true)));

        Assert.Contains(response.Findings, f => f.Code == FindingCodes.QrSplitReassembled);
        Assert.Equal(RiskLevel.High, response.MethodC!.RiskLevel);
        Assert.True(response.CitizenReport!.OpenBlocked);
    }

    [Theory]
    [InlineData("https://eski-site.com/menu", true)]
    [InlineData("https://www.yeni-site.com/baska-sayfa", false)]
    public async Task ChangedDestination_WarnsOnlyWhenSiteDiffers(string firstDestination, bool expected)
    {
        const string code = "https://qr-servisi.com/a1";
        var known = new Dictionary<string, KnownDestination> { [code] = new(firstDestination, DateTimeOffset.UtcNow.AddDays(-7)) };

        var response = await AnalyzeAsync(Request(code, known: known), r =>
            r.RequestUri!.Host == "qr-servisi.com" ? RedirectTo("https://yeni-site.com/") : new HttpResponseMessage(HttpStatusCode.OK));

        Assert.Equal(expected, response.Findings.Any(f => f.Code == FindingCodes.QrDestinationChanged));
        if (expected)
        {
            Assert.NotEqual(RiskLevel.Low, response.MethodC!.RiskLevel);
            Assert.True(response.MethodC.RequiresExplicitConfirmation);
        }
    }

    [Fact]
    public void AnalyzeRequest_ReadsScanAndKnownDestinationsFromJson()
    {
        const string json = """
            {"rawPayload":"a.com","scan":{"layout":"Nested","otherPayloads":["b.com"],"reassembledFromParts":false},
             "knownDestinations":{"a.com":{"url":"https://a.com/","firstSeenUtc":"2026-12-01T10:00:00Z"}}}
            """;

        var request = JsonSerializer.Deserialize<AnalyzeRequest>(json, QrGuardJsonOptions.CreateDefault())!;

        Assert.Equal(QrScanLayout.Nested, request.Scan!.Layout);
        Assert.Equal("b.com", Assert.Single(request.Scan.OtherPayloads));
        Assert.Equal("https://a.com/", request.KnownDestinations!["a.com"].Url);
    }
}
