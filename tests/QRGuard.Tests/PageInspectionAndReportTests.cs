using System.Net;
using System.Text;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

namespace QRGuard.Tests;

/// <summary>
/// Güvenli ön ziyaret, itibar kontrolü, ücretsiz barındırma, URL içi saldırı kodu ve sade dil raporu testleri.
/// </summary>
public class PageInspectionAndReportTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private static SsrfGuard PublicDnsGuard() =>
        new(null, (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));

    private static HttpResponseMessage Html(string html, string contentType = "text/html") =>
        new(HttpStatusCode.OK) { Content = new StringContent(html, Encoding.UTF8, contentType) };

    private const string FakeBankLogin = """
        <html><head><title>Ziraat Bankası İnternet Şubesi</title></head>
        <body><h1>Ziraat Bankası</h1>
        <form action="/giris" method="post">
          <input name="tckn" placeholder="T.C. Kimlik No" />
          <input type="password" name="sifre" />
        </form></body></html>
        """;

    [Fact]
    public async Task HttpBankLoginPage_IsCriticalInsecureCredentialForm_AndBrandMismatch()
    {
        var inspector = new PageInspectionAnalyzer(PublicDnsGuard(), testHandler: new StubHandler(_ => Html(FakeBankLogin)));

        var result = await inspector.InspectAsync("http://ziraat-mobil-sube.com/giris");

        Assert.True(result.Summary.Completed);
        Assert.True(result.Summary.HasPasswordField);
        Assert.Contains(result.Findings, f => f.Code == FindingCodes.PageInsecureCredentialForm && f.IsVerified);
        Assert.Contains(result.Findings, f => f.Code == FindingCodes.PageBrandContentMismatch && f.IsVerified);

        var a = new MethodARuleEngine().Evaluate(result.Findings);
        Assert.Equal(RiskLevel.High, a.RiskLevel);
    }

    private static HttpResponseMessage RedirectTo(string location) =>
        new(HttpStatusCode.Found) { Headers = { Location = new Uri(location, UriKind.RelativeOrAbsolute) } };

    [Fact]
    public async Task SameSiteRedirect_IsFollowed_SoDocumentTitleIsRead()
    {
        var inspector = new PageInspectionAnalyzer(PublicDnsGuard(), testHandler: new StubHandler(req =>
            req.RequestUri!.AbsolutePath.EndsWith("/edit", StringComparison.Ordinal)
                ? RedirectTo("/document/d/abc/mobilebasic")
                : Html("<html><head><title>Ders Programı</title></head></html>")));

        var result = await inspector.InspectAsync("https://docs.google.com/document/d/abc/edit");

        Assert.Equal("Ders Programı", result.Summary.PageTitle);
        Assert.Equal("https://docs.google.com/document/d/abc/mobilebasic", result.Summary.Url);
    }

    [Fact]
    public async Task RedirectToMobileSubdomain_IsFollowed()
    {
        var inspector = new PageInspectionAnalyzer(PublicDnsGuard(), testHandler: new StubHandler(req =>
            req.RequestUri!.Host == "www.youtube.com"
                ? RedirectTo("https://m.youtube.com/watch")
                : Html("<html><head><title>Video</title></head></html>")));

        var result = await inspector.InspectAsync("https://www.youtube.com/watch");

        Assert.Equal("Video", result.Summary.PageTitle);
    }

    [Theory]
    [InlineData("https://baska-site.example/")]
    [InlineData("http://docs.google.com/")]
    [InlineData("/dongu")]
    public async Task OtherSiteDowngradeOrLoopRedirect_StopsWithoutTitle(string location)
    {
        var requests = new List<string>();
        var inspector = new PageInspectionAnalyzer(PublicDnsGuard(), testHandler: new StubHandler(req =>
        {
            requests.Add(req.RequestUri!.AbsoluteUri);
            return RedirectTo(location);
        }));

        var result = await inspector.InspectAsync("https://docs.google.com/a");

        Assert.Equal(302, result.Summary.StatusCode);
        Assert.Null(result.Summary.PageTitle);
        Assert.All(requests, url => Assert.StartsWith("https://docs.google.com/", url));
        Assert.InRange(requests.Count, 1, 4);
    }

    [Fact]
    public void OfficialBankDomain_WithLoginForm_OverHttps_IsNotFlagged()
    {
        var findings = PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("https://www.ziraatbank.com.tr/giris"), FakeBankLogin);
        Assert.Empty(findings);
    }

    [Fact]
    public void HttpsPage_PostingPasswordToHttp_IsInsecure()
    {
        const string html = """<form action="http://collector.example.net/x"><input type="password"></form>""";
        var findings = PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("https://login.example.org/"), html);
        Assert.Contains(findings, f => f.Code == FindingCodes.PageInsecureCredentialForm);
        Assert.Contains(findings, f => f.Code == FindingCodes.PageFormCrossDomainSubmit);
    }

    [Fact]
    public void HttpBankPage_WithoutForm_IsSensitiveOverHttp()
    {
        const string html = "<html><head><title>Garanti BBVA Kampanyalar</title></head><body>Hoş geldiniz</body></html>";
        var findings = PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("http://garanti-kampanya.net/"), html);
        Assert.Contains(findings, f => f.Code == FindingCodes.PageSensitiveOverHttp);
    }

    [Fact]
    public void HiddenIframe_ObfuscatedScript_AndMetaRefresh_AreDetected()
    {
        var html = """
            <iframe src="https://evil.example.net/x" width="0" height="0"></iframe>
            <script>eval(atob('YWxlcnQoMSk='))</script>
            <meta http-equiv="refresh" content="0; url=https://other-site.example.com/login">
            """;
        var findings = PageInspectionAnalyzer.AnalyzeHtmlForTests(new Uri("https://landing.example.org/"), html);
        Assert.Contains(findings, f => f.Code == FindingCodes.PageHiddenIframe);
        Assert.Contains(findings, f => f.Code == FindingCodes.PageObfuscatedScript);
        Assert.Contains(findings, f => f.Code == FindingCodes.PageMetaRefreshRedirect);
    }

    [Fact]
    public async Task ApkDownload_IsDetected()
    {
        var inspector = new PageInspectionAnalyzer(PublicDnsGuard(), testHandler: new StubHandler(_ =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) };
            r.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/vnd.android.package-archive");
            return r;
        }));

        var result = await inspector.InspectAsync("https://kargo-takip.example.com/uygulama.apk");
        Assert.Contains(result.Findings, f => f.Code == FindingCodes.PageAutoDownload);
    }

    [Fact]
    public async Task PrivateNetworkTarget_IsNotVisited_AndReportedUnverified()
    {
        var called = false;
        var inspector = new PageInspectionAnalyzer(new SsrfGuard(), testHandler: new StubHandler(_ => { called = true; return Html("x"); }));

        var result = await inspector.InspectAsync("http://127.0.0.1/admin");

        Assert.False(called);
        var f = Assert.Single(result.Findings);
        Assert.Equal(FindingCodes.PageInspectionFailed, f.Code);
        Assert.False(f.IsVerified);
    }

    [Fact]
    public async Task Reputation_BlocklistedDomain_IsVerifiedHighRisk()
    {
        using var rep = new ReputationAnalyzer(handler: new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound)));
        rep.LoadBlocklistForTests(["kotu-site.example.com", "https://phish.example.net/login"]);

        var findings = await rep.AnalyzeAsync("www.kotu-site.example.com");

        Assert.Contains(findings, f => f.Code == FindingCodes.ReputationBlocklisted && f.IsVerified);
        Assert.Equal(RiskLevel.High, new MethodARuleEngine().Evaluate(findings).RiskLevel);
    }

    [Fact]
    public async Task Reputation_RecentlyRegisteredDomain_IsFlagged()
    {
        var registered = DateTimeOffset.UtcNow.AddDays(-3).ToString("O");
        var rdapJson = $$"""{"events":[{"eventAction":"registration","eventDate":"{{registered}}"}]}""";
        using var rep = new ReputationAnalyzer(handler: new StubHandler(_ => Html(rdapJson, "application/rdap+json")));
        rep.LoadBlocklistForTests(["baska.example.org"]);

        var findings = await rep.AnalyzeAsync("yeni-kampanya-sitesi.com");

        Assert.Contains(findings, f => f.Code == FindingCodes.DomainRecentlyRegistered && f.IsVerified);
    }

    [Fact]
    public async Task Reputation_NetworkFailure_IsUnverified_NotScored()
    {
        using var rep = new ReputationAnalyzer(handler: new StubHandler(_ => throw new HttpRequestException("ağ yok")));

        var findings = await rep.AnalyzeAsync("ornek-site.com");

        Assert.All(findings, f => Assert.False(f.IsVerified));
        Assert.Equal(0, new MethodARuleEngine().Evaluate(findings).Score);
    }

    [Fact]
    public async Task Reputation_DownloadFails_UsesCachedCopy()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"bl-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        await File.WriteAllTextAsync(Path.Combine(dir, "usom.txt"), "kotu-site.example.com\nphish.example.net\n");
        try
        {
            using var rep = new ReputationAnalyzer(
                new ReputationOptions { CacheDirectory = dir },
                new StubHandler(_ => throw new HttpRequestException("ağ yok")));

            var findings = await rep.AnalyzeAsync("kotu-site.example.com");

            Assert.Contains(findings, f => f.Code == FindingCodes.ReputationBlocklisted && f.IsVerified);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task Reputation_ThreatIntelFeed_FlagsMalwareDomain()
    {
        // bleakmidnight.com gibi adı masum görünen ama tehdit istihbaratı listesinde olan alan adları.
        var feedText = "# Title: test\nm.0000461.com\nbleakmidnight.com\n";
        using var rep = new ReputationAnalyzer(
            new ReputationOptions(),
            new StubHandler(req => req.RequestUri!.AbsoluteUri == ReputationOptions.ThreatIntelUrl
                ? Html(feedText, "text/plain")
                : new HttpResponseMessage(HttpStatusCode.NotFound)));

        var findings = await rep.AnalyzeAsync("www.bleakmidnight.com");

        var hit = Assert.Single(findings, f => f.Code == FindingCodes.ReputationBlocklisted);
        Assert.Equal("ThreatIntel", hit.EvidenceMetadata["source"]);
        Assert.Equal(RiskLevel.High, new MethodARuleEngine().Evaluate(findings).RiskLevel);
    }

    [Fact]
    public async Task Reputation_UsomApi_IsPagedJson()
    {
        string Page(int p) => p == 1
            ? """{"models":[{"url":"kotu1.example.com"}],"pageCount":2}"""
            : """{"models":[{"url":"https://kotu2.example.com/giris"}],"pageCount":2}""";
        using var rep = new ReputationAnalyzer(
            new ReputationOptions { Feeds = [new BlocklistFeed("usom", "USOM", BlocklistKind.Usom, [ReputationOptions.UsomApiUrl])] },
            new StubHandler(req => req.RequestUri!.Host == "siberguvenlik.gov.tr"
                ? Html(Page(req.RequestUri.Query.Contains("page=2") ? 2 : 1), "application/json")
                : new HttpResponseMessage(HttpStatusCode.NotFound)));

        var findings = await rep.AnalyzeAsync("kotu2.example.com");

        Assert.Contains(findings, f => f.Code == FindingCodes.ReputationBlocklisted);
        Assert.Equal(2, rep.BlocklistSize);
    }

    [Theory]
    [InlineData("0.0.0.0 kotu.example.com", "kotu.example.com")]
    [InlineData("||kotu.example.com^", "kotu.example.com")]
    [InlineData("*.kotu.example.com", "kotu.example.com")]
    [InlineData("https://kotu.example.com/a?b=c", "kotu.example.com")]
    public void BlocklistLineFormats_AreNormalized(string line, string expected)
    {
        Assert.True(ReputationAnalyzer.TryNormalizeEntry(line, out var host));
        Assert.Equal(expected, host);
    }

    [Fact]
    public async Task Reputation_FailureMessage_ExplainsHttpStatus()
    {
        using var rep = new ReputationAnalyzer(handler: new StubHandler(req => req.RequestUri!.Host.Contains("usom")
            ? new HttpResponseMessage(HttpStatusCode.Forbidden)
            : new HttpResponseMessage(HttpStatusCode.NotFound)));

        var findings = await rep.AnalyzeAsync("ornek-site.com");

        var f = Assert.Single(findings, x => x.Code == FindingCodes.ReputationCheckFailed);
        Assert.Contains("403", f.FailureReason);
    }

    [Fact]
    public void CitizenReport_UnreachableSite_IsNotCalledSafe()
    {
        var payload = new QrPayloadParser().Parse("https://neverssl.com/");
        var findings = new List<TechnicalFinding>
        {
            TechnicalFinding.CreateUnverified(FindingCodes.RedirectCheckTimeout, FindingCategory.Redirect,
                "https://neverssl.com/", "RedirectTraceAnalyzer", "İstek zaman aşımına uğradı (5000 ms).")
        };

        var report = new PlainLanguageReportBuilder().Build(payload, findings, RiskLevel.Low);

        Assert.Equal("caution", report.Verdict);
        Assert.DoesNotContain(report.PassedChecks, p => p.Contains("https"));
    }

    [Fact]
    public void CitizenReport_PlainHttpSite_IsCaution()
    {
        var payload = new QrPayloadParser().Parse("http://neverssl.com/");
        var findings = new UrlLexicalAnalyzer().Analyze(payload).ToList();

        var report = new PlainLanguageReportBuilder().Build(payload, findings, RiskLevel.Low);

        Assert.Equal("caution", report.Verdict);
        Assert.Contains(report.Reasons, r => r.FindingCode == FindingCodes.UrlNonHttpsScheme);
    }

    [Theory]
    [InlineData("https://appspot.com")]
    [InlineData("https://paypal-giris.appspot.com/login")]
    [InlineData("https://ziraat-mobil.web.app")]
    [InlineData("https://edevlet-iade.github.io")]
    [InlineData("https://sites.google.com/view/edevlet-iade")]
    public void FreeHostingPlatforms_AreFlagged(string url)
    {
        var parser = new QrPayloadParser();
        var payload = parser.Parse(url);
        var findings = new DomainAnalyzer().Analyze(payload);
        Assert.Contains(findings, f => f.Code == FindingCodes.DomainFreeHosting);
    }

    [Fact]
    public void BrandOnFreeHosting_IsHighRisk()
    {
        var parser = new QrPayloadParser();
        var payload = parser.Parse("https://paypal-giris.appspot.com/login");
        var findings = new List<TechnicalFinding>();
        findings.AddRange(new UrlLexicalAnalyzer().Analyze(payload));
        findings.AddRange(new DomainAnalyzer().Analyze(payload));
        Assert.Equal(RiskLevel.High, new MethodARuleEngine().Evaluate(findings).RiskLevel);
    }

    [Theory]
    [InlineData("https://www.isbank.com.tr/arama?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", FindingCodes.UrlXssPayload)]
    [InlineData("https://site.example.com/p?x=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E", FindingCodes.UrlXssPayload)]
    [InlineData("https://shop.example.com/urun?id=5'%20OR%20'1'='1", FindingCodes.UrlSqliPayload)]
    [InlineData("https://shop.example.com/urun?id=1%20UNION%20SELECT%20username,password%20FROM%20users", FindingCodes.UrlSqliPayload)]
    [InlineData("https://files.example.com/download?f=../../../../etc/passwd", FindingCodes.UrlPathTraversal)]
    public void InjectionPayloadsInUrl_AreDetected(string url, string code)
    {
        var payload = new QrPayloadParser().Parse(url);
        var findings = new UrlLexicalAnalyzer().Analyze(payload);
        Assert.Contains(findings, f => f.Code == code);
    }

    [Theory]
    [InlineData("https://www.google.com/search?q=select+from+where+sql+tutorial")]
    [InlineData("https://www.hepsiburada.com/ara?q=laptop&sayfa=2")]
    [InlineData("https://tr.wikipedia.org/wiki/Kare_kod")]
    public void OrdinaryUrls_HaveNoInjectionFindings(string url)
    {
        var payload = new QrPayloadParser().Parse(url);
        var findings = new UrlLexicalAnalyzer().Analyze(payload);
        Assert.DoesNotContain(findings, f => f.Code is FindingCodes.UrlXssPayload or FindingCodes.UrlSqliPayload or FindingCodes.UrlPathTraversal);
    }

    [Fact]
    public void CitizenReport_ForTyposquat_IsDanger_WithPlainReason()
    {
        var parser = new QrPayloadParser();
        var payload = parser.Parse("miscoroft.com");
        var findings = new DomainAnalyzer().Analyze(payload);
        var report = new PlainLanguageReportBuilder().Build(payload, findings, RiskLevel.High);

        Assert.Equal("danger", report.Verdict);
        Assert.Contains(report.Reasons, r => r.FindingCode == FindingCodes.DomainTyposquatting && r.Text.Contains("microsoft"));
        Assert.NotEmpty(report.Advice);
        Assert.DoesNotContain(report.Reasons, r => r.Text.Contains("DOMAIN_", StringComparison.Ordinal));
    }

    [Fact]
    public void CitizenReport_NeverUsesUnverifiedFindingsAsReasons()
    {
        var payload = new QrPayloadParser().Parse("https://ornek.com");
        var findings = new[]
        {
            TechnicalFinding.CreateUnverified(FindingCodes.PageInspectionFailed, FindingCategory.Content, "https://ornek.com", "test", "zaman aşımı")
        };

        var report = new PlainLanguageReportBuilder().Build(payload, findings, RiskLevel.Low);

        Assert.Empty(report.Reasons);
        Assert.Single(report.NotChecked);
        Assert.Equal("safe", report.Verdict);
    }
}

/// <summary>
/// Gerçek soket yolu (ConnectCallback, gzip, okuma sınırı) yerel bir HTTP sunucusuyla uçtan uca denenir.
/// </summary>
public class PageInspectionLiveSocketTests
{
    [Fact]
    public async Task RealSocketPath_ReadsLocalHttpBankPage()
    {
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            var buf = new byte[4096];
            _ = await stream.ReadAsync(buf);
            var body = "<html><head><title>Halkbank Giriş</title></head><body><form action='/l'><input type='password'></form></body></html>";
            var bytes = System.Text.Encoding.UTF8.GetBytes(body);
            var header = $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(header));
            await stream.WriteAsync(bytes);
        });

        var inspector = new PageInspectionAnalyzer(new SsrfGuard()) { AllowLoopbackForTests = true };
        var result = await inspector.InspectAsync($"http://127.0.0.1:{port}/giris");
        await serverTask;

        Assert.True(result.Summary.Completed, result.Summary.FailureReason);
        Assert.Equal("Halkbank Giriş", result.Summary.PageTitle);
        Assert.Contains(result.Findings, f => f.Code == FindingCodes.PageInsecureCredentialForm);
    }

    [Theory]
    [InlineData(RiskLevel.Low, FindingCodes.UrlNonHttpsScheme, true)]
    [InlineData(RiskLevel.Medium, FindingCodes.UrlNonHttpsScheme, false)]
    [InlineData(RiskLevel.Low, FindingCodes.UrlHasAtSymbol, false)]
    public void MinorNotice_OnlyForLowRiskWithoutCriticalSign(RiskLevel risk, string code, bool expected)
    {
        var payload = new QrPayloadParser().Parse("http://ornek.com/");
        var finding = TechnicalFinding.CreateVerified(code, FindingCategory.Lexical, "http", "test");

        var report = new PlainLanguageReportBuilder().Build(payload, [finding], risk);

        Assert.Equal("caution", report.Verdict);
        Assert.Equal(expected, report.MinorNotice);
    }

    [Fact]
    public void MinorNotice_IsFalse_WhenSiteCouldNotBeReached()
    {
        var payload = new QrPayloadParser().Parse("https://ornek.com/");
        var finding = TechnicalFinding.CreateUnverified(
            FindingCodes.RedirectCheckTimeout, FindingCategory.Redirect, "https://ornek.com/", "test", "Zaman aşımı");

        Assert.False(new PlainLanguageReportBuilder().Build(payload, [finding], RiskLevel.Low).MinorNotice);
    }
}
