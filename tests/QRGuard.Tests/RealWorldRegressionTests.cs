using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Tests;

/// <summary>
/// Gerçek dünya ölçümünde gözden kaçan oltalama adresleri ve yanlış alarm veren meşru adresler için regresyon testleri.
/// </summary>
public class RealWorldRegressionTests
{
    private readonly QrPayloadParser _parser = new();
    private readonly UrlLexicalAnalyzer _lexical = new();
    private readonly DomainAnalyzer _domain = new();
    private readonly ShortenerAnalyzer _shortener = new();
    private readonly MethodARuleEngine _methodA = new();

    private (ParsedPayload Payload, List<TechnicalFinding> Findings) Analyze(string raw)
    {
        var payload = _parser.Parse(raw);
        var findings = new List<TechnicalFinding>();
        findings.AddRange(_parser.ExtractPayloadFindings(payload));
        findings.AddRange(_lexical.Analyze(payload));
        findings.AddRange(_domain.Analyze(payload));
        findings.AddRange(_shortener.Analyze(payload));
        return (payload, findings);
    }

    [Theory]
    [InlineData("https://usps.com-parcel-redelivery.vip/track")]
    [InlineData("https://paypal.com.account-verify.xyz/")]
    public void EmbeddedTld_IsDetected_AndScoredHigh(string url)
    {
        var (_, findings) = Analyze(url);
        Assert.Contains(findings, f => f.Code == FindingCodes.DomainEmbeddedTld);
        Assert.Equal(RiskLevel.High, _methodA.Evaluate(findings).RiskLevel);
    }

    [Fact]
    public void BrandInPath_WithSensitiveKeyword_IsDetected()
    {
        var (_, findings) = Analyze("https://random-host-123.top/paypal/webscr/login.php");
        Assert.Contains(findings, f => f.Code == FindingCodes.UrlBrandInPath);
        Assert.NotEqual(RiskLevel.Low, _methodA.Evaluate(findings).RiskLevel);
    }

    [Theory]
    [InlineData("https://www.amazon.eg/")]
    [InlineData("https://www.yahoo.co.jp/")]
    [InlineData("https://sube.garantibbva.com.tr/isube/login")]
    public void OfficialBrandDomains_AreRecognized(string url)
    {
        var (payload, findings) = Analyze(url);
        Assert.True(DomainAnalyzer.IsOfficialBrandDomain(payload.Host!));
        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.DomainBrandImpersonation);
        Assert.Equal(RiskLevel.Low, _methodA.Evaluate(findings).RiskLevel);
    }

    [Theory]
    [InlineData("https://bit.ly")]
    [InlineData("https://tinyurl.com/")]
    public void ShortenerHomepage_IsNotFlagged(string url)
    {
        var (_, findings) = Analyze(url);
        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.UrlShortenerDetected);
    }

    [Fact]
    public void ValidIanaTld_IsNotReportedAsTypo()
    {
        var (_, findings) = Analyze("https://example.bet/");
        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.DomainTldTypo);
    }

    [Fact]
    public void MethodC_OnOfficialDomain_IgnoresMlPatternScore()
    {
        var (payload, findings) = Analyze("https://sube.garantibbva.com.tr/isube/login/passwordentry");
        var a = _methodA.Evaluate(findings);
        var highMl = new MethodBResult(true, score: 95, maliciousProbability: 0.95f, riskLevel: RiskLevel.High);

        var c = new MethodCHybridEngine().Evaluate(payload, findings, a, highMl);

        Assert.Equal(a.Score, c.Score);
        Assert.Equal(RiskLevel.Low, c.RiskLevel);
        Assert.False(c.UsedMlComponent);
    }

    [Fact]
    public void MethodC_OnUnknownDomain_StillUsesMlScore()
    {
        var (payload, findings) = Analyze("https://secure-update-center.example-login.top/verify");
        var a = _methodA.Evaluate(findings);
        var highMl = new MethodBResult(true, score: 95, maliciousProbability: 0.95f, riskLevel: RiskLevel.High);

        var c = new MethodCHybridEngine().Evaluate(payload, findings, a, highMl);

        Assert.True(c.UsedMlComponent);
        Assert.True(c.Score >= a.Score);
    }

    [Fact]
    public void CanonicalUrlText_StripsSchemeAndMasksDigits()
    {
        Assert.Equal("example.com/a0/b", FeatureExtractor.CanonicalUrlText("https://Example.com/a2/b"));
        Assert.Equal("example.com", FeatureExtractor.CanonicalUrlText("http://example.com/"));
    }
}
