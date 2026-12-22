using System.Diagnostics;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Yöntem C: Kural (Yöntem A) ve ML (Yöntem B) puanlarını şeffaf ağırlıklarla birleştirir;
/// yalnızca doğrulanmış teknik bulgulardan deterministik açıklamalar üretir ve doğrulanamayan kontrolleri ayrı raporlar.
/// </summary>
public sealed class MethodCHybridEngine
{
    public const double DefaultRuleWeight = 0.60;
    public const double DefaultMlWeight = 0.40;

    /// <summary>
    /// Tek başına güçlü kanıt sayılan bulgular. Bunlardan biri doğrulanmışsa hibrit skor, kural skorunun altına inemez;
    /// böylece ML bileşeni (ör. eğitim verisinde az görülmüş bir saldırı tipi) kesin bir kural kanıtını sulandıramaz.
    /// </summary>
    public static IReadOnlySet<string> CriticalFindingCodes { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        FindingCodes.PayloadDangerousScheme,
        FindingCodes.PayloadDeviceLink,
        FindingCodes.PageDeviceLink,
        FindingCodes.PayloadDeviceCodeLogin,
        FindingCodes.PayloadAppDeepLink,
        FindingCodes.QrNestedCodes,
        FindingCodes.QrSplitReassembled,
        FindingCodes.QrDestinationChanged,
        FindingCodes.DomainTyposquatting,
        FindingCodes.DomainTldTypo,
        FindingCodes.DomainPunycodeIdn,
        FindingCodes.UrlHasAtSymbol,
        FindingCodes.UrlUsesIpHost,
        FindingCodes.UrlShortenerDetected,
        FindingCodes.RedirectDowngradeToHttp,
        FindingCodes.ReputationBlocklisted,
        FindingCodes.ReputationIntermediaryListed,
        FindingCodes.UrlXssPayload,
        FindingCodes.UrlSqliPayload,
        FindingCodes.PageInsecureCredentialForm,
        FindingCodes.PageBrandContentMismatch,
        FindingCodes.TlsCertificateInvalid,
        FindingCodes.PageAutoDownload,
        FindingCodes.DomainFreeHosting,
        FindingCodes.DomainEmbeddedTld
    };

    private readonly EvidenceExplanationBuilder _explanationBuilder;
    private readonly double _ruleWeight;
    private readonly double _mlWeight;

    public MethodCHybridEngine(
        EvidenceExplanationBuilder? explanationBuilder = null,
        double ruleWeight = DefaultRuleWeight,
        double mlWeight = DefaultMlWeight)
    {
        if (double.IsNaN(ruleWeight) || ruleWeight < 0 || ruleWeight > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(ruleWeight), ruleWeight, "Rule weight must be between 0 and 1.");
        }

        if (double.IsNaN(mlWeight) || mlWeight < 0 || mlWeight > 1)
        {
            throw new ArgumentOutOfRangeException(nameof(mlWeight), mlWeight, "ML weight must be between 0 and 1.");
        }

        if (Math.Abs((ruleWeight + mlWeight) - 1.0) > 1e-6)
        {
            throw new ArgumentException("RuleWeight and MlWeight must sum to 1.0.");
        }

        _explanationBuilder = explanationBuilder ?? new EvidenceExplanationBuilder();
        _ruleWeight = ruleWeight;
        _mlWeight = mlWeight;
    }

    /// <summary>
    /// Yöntem A ve Yöntem B sonuçlarını birleştirip kanıt-temelli açıklamalar ve onay kapısı kararıyla <see cref="MethodCResult"/> üretir.
    /// </summary>
    public MethodCResult Evaluate(
        ParsedPayload payload,
        IEnumerable<TechnicalFinding> findings,
        MethodAResult methodA,
        MethodBResult methodB)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(methodA);
        ArgumentNullException.ThrowIfNull(methodB);

        var sw = Stopwatch.StartNew();

        var explanationResult = _explanationBuilder.Build(findings);

        double score;
        double effectiveRuleWeight;
        double effectiveMlWeight;
        bool usedMlComponent;

        var hasCriticalFinding = methodA.AppliedRules.Any(r => CriticalFindingCodes.Contains(r.FindingCode));
        var isVerifiedOfficialDomain =
            payload.PayloadType == PayloadType.Url &&
            !string.IsNullOrWhiteSpace(payload.Host) &&
            !hasCriticalFinding &&
            DomainAnalyzer.IsKnownOwner(payload.Host) &&
            methodA.AppliedRules.All(r => r.FindingCode != FindingCodes.RedirectCrossDomain);

        // Bilinen form servisi: adresin biçimini servis belirler, bu yüzden adres kalıbına bakan model yanıltıcıdır.
        // Başka bir siteye geçiş veya başka kritik bulgu varsa bu istisna uygulanmaz.
        var isFormService =
            payload.PayloadType == PayloadType.Url &&
            DomainAnalyzer.TryGetFormService(payload.Host, payload.Path, out _) &&
            methodA.AppliedRules.All(r => r.FindingCode != FindingCodes.RedirectCrossDomain &&
                (r.FindingCode == FindingCodes.DomainFreeHosting || !CriticalFindingCodes.Contains(r.FindingCode)));

        if (isVerifiedOfficialDomain || isFormService)
        {
            // Resmi marka alan adında (ör. garantibbva.com.tr) adres kalıbı "giriş/şifre" içerse bile
            // bu beklenen bir durumdur; karar yalnızca doğrulanabilir kural bulgularına bırakılır.
            score = methodA.Score;
            effectiveRuleWeight = 1.0;
            effectiveMlWeight = 0.0;
            usedMlComponent = false;
        }
        else if (methodB.ModelAvailable && methodB.Score.HasValue)
        {
            score = Math.Clamp(
                Math.Round((methodA.Score * _ruleWeight) + (methodB.Score.Value * _mlWeight), 2),
                0.0,
                100.0);
            effectiveRuleWeight = _ruleWeight;
            effectiveMlWeight = _mlWeight;
            usedMlComponent = true;
        }
        else
        {
            score = methodA.Score;
            effectiveRuleWeight = 1.0;
            effectiveMlWeight = 0.0;
            usedMlComponent = false;
        }

        string? floorReason = isVerifiedOfficialDomain
            ? "Adresin sahibi bilinen bir kurum veya hizmet; adres kalıbı puanı yerine yalnızca kural bulguları kullanıldı."
            : isFormService
                ? "Adres bilinen bir form servisine ait; adres kalıbı puanı yerine yalnızca kural bulguları kullanıldı."
                : null;
        var criticalCodes = methodA.AppliedRules
            .Select(r => r.FindingCode)
            .Where(CriticalFindingCodes.Contains)
            .ToList();
        if (criticalCodes.Count > 0 && methodA.Score > score)
        {
            score = methodA.Score;
            floorReason = $"Kritik kural bulgusu ({string.Join(", ", criticalCodes)}) nedeniyle hibrit skor kural skorunun altına indirilmedi.";
        }

        var riskLevel = MethodARuleEngine.ClassifyRiskLevel(score);
        var requiresExplicitConfirmation =
            riskLevel != RiskLevel.Low ||
            explanationResult.UnverifiedChecks.Count > 0 ||
            (payload.PayloadType == PayloadType.Url && score > 0);

        sw.Stop();

        return new MethodCResult(
            score: score,
            riskLevel: riskLevel,
            ruleWeight: effectiveRuleWeight,
            mlWeight: effectiveMlWeight,
            usedMlComponent: usedMlComponent,
            verifiedExplanations: explanationResult.VerifiedExplanations,
            unverifiedChecks: explanationResult.UnverifiedChecks,
            requiresExplicitConfirmation: requiresExplicitConfirmation,
            elapsedMs: sw.ElapsedMilliseconds,
            scoreFloorReason: floorReason);
    }
}
