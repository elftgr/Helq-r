using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Tests;

/// <summary>
/// Harf hatalı marka taklitleri, hatalı TLD'ler, şemasız alan adları ve tehlikeli şemalar için regresyon testleri.
/// </summary>
public class LookalikeDomainTests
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
    [InlineData("https://miscoroft.com", "microsoft")]
    [InlineData("https://micorsoft.com", "microsoft")]
    [InlineData("https://edevelt.org", "edevlet")]
    [InlineData("https://gooogle.com", "google")]
    [InlineData("https://paypa1.com/signin", "paypal")]
    [InlineData("https://linkedln.com", "linkedin")]
    [InlineData("https://trendyoll.com", "trendyol")]
    public void Typosquat_IsDetected_AndScoredHigh(string url, string brand)
    {
        var (_, findings) = Analyze(url);

        var finding = Assert.Single(findings, f => f.Code == FindingCodes.DomainTyposquatting);
        Assert.Equal(brand, finding.EvidenceMetadata["brand"]);
        Assert.Equal(RiskLevel.High, _methodA.Evaluate(findings).RiskLevel);
    }

    [Theory]
    [InlineData("https://www.microsoft.com/tr-tr")]
    [InlineData("https://www.google.com")]
    [InlineData("https://giris.turkiye.gov.tr/Giris/")]
    [InlineData("https://login.microsoftonline.com/common")]
    [InlineData("https://www.hurriyet.com.tr/gundem/")]
    [InlineData("https://www.metu.edu.tr/tr")]
    [InlineData("https://github.com/login")]
    public void OfficialOrUnrelatedDomains_AreNotFlaggedAsTyposquat(string url)
    {
        var (_, findings) = Analyze(url);

        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.DomainTyposquatting);
        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.DomainTldTypo);
        Assert.Equal(RiskLevel.Low, _methodA.Evaluate(findings).RiskLevel);
    }

    [Theory]
    [InlineData("https://google.coms", "coms")]
    [InlineData("https://paypal.con/login", "con")]
    [InlineData("https://edevlet.orgs", "orgs")]
    [InlineData("https://bank.nett", "nett")]
    public void TldTypo_IsDetected(string url, string tld)
    {
        var (_, findings) = Analyze(url);

        var finding = Assert.Single(findings, f => f.Code == FindingCodes.DomainTldTypo);
        Assert.Equal(tld, finding.EvidenceMetadata["tld"]);
        Assert.NotEqual(RiskLevel.Low, _methodA.Evaluate(findings).RiskLevel);
    }

    [Theory]
    [InlineData("https://example.co")]
    [InlineData("https://example.com.tr")]
    [InlineData("https://example.org")]
    [InlineData("https://example.net")]
    public void ValidTlds_AreNotTldTypos(string url)
    {
        var (_, findings) = Analyze(url);
        Assert.DoesNotContain(findings, f => f.Code == FindingCodes.DomainTldTypo);
    }

    [Theory]
    [InlineData("miscoroft.com")]
    [InlineData("edevelt.org/giris")]
    [InlineData("google.coms")]
    public void BareDomain_IsParsedAsUrl_NotPlainText(string raw)
    {
        var payload = _parser.Parse(raw);
        Assert.Equal(PayloadType.Url, payload.PayloadType);
        Assert.False(string.IsNullOrWhiteSpace(payload.Host));
    }

    [Fact]
    public void PlainSentence_IsStillPlainText()
    {
        Assert.Equal(PayloadType.PlainText, _parser.Parse("Merhaba, menüye hoş geldiniz").PayloadType);
    }

    [Theory]
    [InlineData("javascript:alert(document.cookie)")]
    [InlineData("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")]
    [InlineData("file:///etc/passwd")]
    public void DangerousScheme_IsHighRisk(string raw)
    {
        var (_, findings) = Analyze(raw);
        Assert.Contains(findings, f => f.Code == FindingCodes.PayloadDangerousScheme);
        Assert.Equal(RiskLevel.High, _methodA.Evaluate(findings).RiskLevel);
    }

    [Fact]
    public void Shortener_AloneRequiresAtLeastMediumRisk()
    {
        var (_, findings) = Analyze("https://bit.ly/3xYzAbC");
        Assert.Equal(RiskLevel.Medium, _methodA.Evaluate(findings).RiskLevel);
    }

    [Fact]
    public void BrandLookalikeScore_IsZeroForOfficial_AndHighForLookalike()
    {
        Assert.Equal(0f, DomainAnalyzer.ComputeBrandLookalikeScore("www.microsoft.com"));
        Assert.True(DomainAnalyzer.ComputeBrandLookalikeScore("miscoroft.com") >= 0.85f);
    }

    [Fact]
    public void MethodC_DoesNotDiluteCriticalRuleEvidence()
    {
        var (payload, findings) = Analyze("https://miscoroft.com");
        var a = _methodA.Evaluate(findings);
        var lowMl = new MethodBResult(true, score: 1, maliciousProbability: 0.01f, riskLevel: RiskLevel.Low);

        var c = new MethodCHybridEngine().Evaluate(payload, findings, a, lowMl);

        Assert.Equal(a.Score, c.Score);
        Assert.Equal(RiskLevel.High, c.RiskLevel);
        Assert.NotNull(c.ScoreFloorReason);
    }
}
