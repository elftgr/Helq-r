using System.Diagnostics;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Api.Services;

/// <summary>
/// Ham QR içeriğini ayrıştırır, teknik analizörleri çalıştırır ve istenen değerlendirme moduna göre
/// (Yöntem A / Yöntem B / Yöntem C / Karşılaştır) <see cref="AnalyzeResponse"/> üretir.
/// </summary>
public sealed class QrAnalysisService
{
    private readonly QrPayloadParser _parser;
    private readonly UrlLexicalAnalyzer _lexicalAnalyzer;
    private readonly DomainAnalyzer _domainAnalyzer;
    private readonly ShortenerAnalyzer _shortenerAnalyzer;
    private readonly RedirectTraceAnalyzer _redirectTraceAnalyzer;
    private readonly FeatureExtractor _featureExtractor;
    private readonly MethodARuleEngine _methodAEngine;
    private readonly MethodBMlEngine _methodBEngine;
    private readonly MethodCHybridEngine _methodCEngine;
    private readonly PageInspectionAnalyzer? _pageInspector;
    private readonly ReputationAnalyzer? _reputationAnalyzer;
    private readonly PlainLanguageReportBuilder _plainReportBuilder = new();

    public QrAnalysisService(
        QrPayloadParser parser,
        UrlLexicalAnalyzer lexicalAnalyzer,
        DomainAnalyzer domainAnalyzer,
        ShortenerAnalyzer shortenerAnalyzer,
        RedirectTraceAnalyzer redirectTraceAnalyzer,
        FeatureExtractor featureExtractor,
        MethodARuleEngine methodAEngine,
        MethodBMlEngine methodBEngine,
        MethodCHybridEngine methodCEngine,
        PageInspectionAnalyzer? pageInspector = null,
        ReputationAnalyzer? reputationAnalyzer = null)
    {
        _pageInspector = pageInspector;
        _reputationAnalyzer = reputationAnalyzer;
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));
        _lexicalAnalyzer = lexicalAnalyzer ?? throw new ArgumentNullException(nameof(lexicalAnalyzer));
        _domainAnalyzer = domainAnalyzer ?? throw new ArgumentNullException(nameof(domainAnalyzer));
        _shortenerAnalyzer = shortenerAnalyzer ?? throw new ArgumentNullException(nameof(shortenerAnalyzer));
        _redirectTraceAnalyzer = redirectTraceAnalyzer ?? throw new ArgumentNullException(nameof(redirectTraceAnalyzer));
        _featureExtractor = featureExtractor ?? throw new ArgumentNullException(nameof(featureExtractor));
        _methodAEngine = methodAEngine ?? throw new ArgumentNullException(nameof(methodAEngine));
        _methodBEngine = methodBEngine ?? throw new ArgumentNullException(nameof(methodBEngine));
        _methodCEngine = methodCEngine ?? throw new ArgumentNullException(nameof(methodCEngine));
    }

    /// <summary>
    /// Kısaltılmış veya yönlendirilen bağlantılarda asıl risk son hedeftedir (ör. bit.ly -> paypa1.com).
    /// Yönlendirme zinciri doğrulanmış biçimde başka bir alan adına ulaştıysa son hedef URL de aynı statik
    /// analizörlerden geçirilir ve henüz bulunmamış bulgular "hedef:" önekiyle eklenir.
    /// </summary>
    private IEnumerable<TechnicalFinding> AnalyzeFinalDestination(
        ParsedPayload original,
        RedirectTrace? trace,
        IReadOnlyCollection<TechnicalFinding> existing)
    {
        if (trace is null || string.IsNullOrWhiteSpace(trace.FinalUrl) || string.IsNullOrWhiteSpace(original.Host))
        {
            return [];
        }

        var finalPayload = _parser.Parse(trace.FinalUrl);
        if (finalPayload.PayloadType != PayloadType.Url ||
            string.IsNullOrWhiteSpace(finalPayload.Host) ||
            string.Equals(finalPayload.Host, original.Host, StringComparison.OrdinalIgnoreCase))
        {
            return [];
        }

        var existingCodes = existing.Where(f => f.IsVerified).Select(f => f.Code).ToHashSet(StringComparer.Ordinal);
        var destinationFindings = new List<TechnicalFinding>();
        destinationFindings.AddRange(_parser.ExtractPayloadFindings(finalPayload));
        destinationFindings.AddRange(_lexicalAnalyzer.Analyze(finalPayload));
        destinationFindings.AddRange(_domainAnalyzer.Analyze(finalPayload));

        return destinationFindings
            .Where(f => f.IsVerified && existingCodes.Add(f.Code))
            .Select(f => TechnicalFinding.CreateVerified(
                f.Code,
                f.Category,
                $"hedef: {f.ObservedValue}",
                f.SourceAnalyzer,
                new Dictionary<string, string>(f.EvidenceMetadata) { ["finalUrl"] = trace.FinalUrl! }))
            .ToList();
    }

    private List<TechnicalFinding> BuildStaticFindings(ParsedPayload payload)
    {
        var findings = new List<TechnicalFinding>();
        findings.AddRange(_parser.ExtractPayloadFindings(payload));
        findings.AddRange(_lexicalAnalyzer.Analyze(payload));
        findings.AddRange(_domainAnalyzer.Analyze(payload));
        findings.AddRange(_shortenerAnalyzer.Analyze(payload));
        return findings;
    }

    private static void AddNew(List<TechnicalFinding> findings, IEnumerable<TechnicalFinding> additions)
    {
        foreach (var f in additions)
        {
            if (!findings.Any(e => e.Code == f.Code && e.Status == f.Status))
            {
                findings.Add(f);
            }
        }
    }

    /// <summary>
    /// İsteği analiz eder. Görüntüde birden fazla kod okunduysa hepsi incelenir ve en riskli olanın raporu döner;
    /// böylece masum görünen kod, yanındaki veya içindeki zararlı kodu gizleyemez.
    /// </summary>
    public async Task<AnalyzeResponse> AnalyzeAsync(
        AnalyzeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.RawPayload))
        {
            throw new ArgumentException("QR içeriği boş olamaz.", nameof(request));
        }

        var payloads = new[] { request.RawPayload }
            .Concat(request.Scan?.OtherPayloads ?? [])
            .Select(p => p.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (payloads.Count == 1)
        {
            // Diğer kodlar asıl kodun aynısıysa (ör. yinelenen etiket) ikinci bir kod yok demektir.
            var single = new QrScanContext(reassembledFromParts: request.Scan?.ReassembledFromParts ?? false);
            return await AnalyzePayloadAsync(request, request.RawPayload, single, cancellationToken).ConfigureAwait(false);
        }

        var watch = Stopwatch.StartNew();
        var responses = await Task.WhenAll(payloads.Select(p => AnalyzePayloadAsync(
            request,
            p,
            new QrScanContext(request.Scan!.Layout, payloads.Where(o => o != p).ToList(), request.Scan.ReassembledFromParts),
            cancellationToken))).ConfigureAwait(false);

        // Sıralama kodların kendi içeriğine göredir; "iç içe" gibi görüntü bulguları hepsinde ortaktır ve ayırt etmez.
        var primary = responses.MaxBy(r => r.ScannedCodes[0].Score)!;
        return new AnalyzeResponse(
            primary.AnalyzedAtUtc, primary.RequestedMode, primary.Payload, primary.RedirectTrace, primary.Findings,
            primary.Features, primary.MethodA, primary.MethodB, primary.MethodC, watch.ElapsedMilliseconds,
            primary.PageInspection, primary.CitizenReport, primary.StageTimingsMs)
        {
            ScannedCodes = responses.Select(r => r.ScannedCodes[0] with { IsPrimary = ReferenceEquals(r, primary) }).ToList()
        };
    }

    /// <summary>Kodun, görüntüdeki yerleşimden bağımsız kendi riskini özetler.</summary>
    private ScannedCodeSummary SummarizeCode(
        ParsedPayload payload, IEnumerable<TechnicalFinding> findings, UrlFeatureRow features, RedirectTrace? trace)
    {
        var own = findings.Where(f => f.SourceAnalyzer != nameof(ScanContextAnalyzer) || f.Code == FindingCodes.QrDestinationChanged).ToList();
        var result = _methodCEngine.Evaluate(payload, own, _methodAEngine.Evaluate(own), _methodBEngine.Evaluate(features));
        return new ScannedCodeSummary(
            payload.RawText, result.RiskLevel, result.Score, trace is { Completed: true } ? trace.FinalUrl : null, IsPrimary: false);
    }

    /// <summary>Yönlendirme zinciri http dışı bir hesap bağlama adresine (ör. sgnl://linkdevice) çıkıyorsa bulgu üretir.</summary>
    private static IEnumerable<TechnicalFinding> DetectDeviceLinkInRedirects(RedirectTrace? trace)
    {
        foreach (var hop in trace?.Hops ?? [])
        {
            if (DeviceLinkDetector.TryDetect(hop.LocationHeader, out var action) && action.Kind == AccountActionKind.DeviceLink)
            {
                return [QrPayloadParser.CreateAccountActionFinding(action, nameof(DeviceLinkDetector), "yönlendirme: ")];
            }
        }

        return [];
    }

    private async Task<AnalyzeResponse> AnalyzePayloadAsync(
        AnalyzeRequest request,
        string rawPayload,
        QrScanContext? scan,
        CancellationToken cancellationToken)
    {
        var totalStopwatch = Stopwatch.StartNew();

        var payload = _parser.Parse(rawPayload);
        var timings = new Dictionary<string, long>(StringComparer.Ordinal);

        static bool IsWebUrl(ParsedPayload p) =>
            p.PayloadType == PayloadType.Url && p.Scheme is "http" or "https" && !string.IsNullOrWhiteSpace(p.Host);

        // Kara liste ve alan adı yaşı yalnızca alan adına bağlıdır: yönlendirme izlenirken paralel başlatılır.
        var reputationTasks = new Dictionary<string, Task<IReadOnlyList<TechnicalFinding>>>(StringComparer.OrdinalIgnoreCase);
        void StartReputation(string? host)
        {
            if (request.ShouldCheckReputation && _reputationAnalyzer is not null &&
                !string.IsNullOrWhiteSpace(host) && !reputationTasks.ContainsKey(host))
            {
                reputationTasks[host] = _reputationAnalyzer.AnalyzeAsync(host, cancellationToken);
            }
        }

        if (IsWebUrl(payload))
        {
            StartReputation(payload.Host);
        }

        // Şemasız girilen adres (ör. "neverssl.com"): HTTPS ve HTTP aynı anda denenir. HTTPS yanıt verirse o
        // kullanılır; vermezse (site yalnızca HTTP sunuyorsa) beklemeden HTTP sonucu alınır ve analiz şifresiz
        // adres üzerinden yapılır, "şifresiz bağlantı" bulgusu da doğal olarak üretilir.
        var stageWatch = Stopwatch.StartNew();
        var redirectTask = _redirectTraceAnalyzer.AnalyzeAsync(payload, request.TraceRedirects, cancellationToken);
        ParsedPayload? httpPayload = null;
        Task<RedirectAnalysisResult>? httpTask = null;
        if (request.TraceRedirects &&
            payload.Metadata.TryGetValue("implicitScheme", out var implicitScheme) && implicitScheme == "true")
        {
            httpPayload = _parser.Parse("http://" + payload.RawText.Trim());
            if (IsWebUrl(httpPayload))
            {
                httpTask = _redirectTraceAnalyzer.AnalyzeAsync(httpPayload, true, cancellationToken);
            }
        }

        static bool Unreached(RedirectAnalysisResult r) => r.Findings.Any(f => f.Code is FindingCodes.RedirectCheckTimeout
            or FindingCodes.RedirectCheckNetworkError or FindingCodes.RedirectCheckDnsFailed);

        var redirectResult = await redirectTask.ConfigureAwait(false);
        if (httpTask is not null)
        {
            if (Unreached(redirectResult))
            {
                var httpResult = await httpTask.ConfigureAwait(false);
                if (!Unreached(httpResult))
                {
                    payload = httpPayload!;
                    redirectResult = httpResult;
                }
            }
            else
            {
                // HTTPS çalıştı: HTTP denemesinin sonucu kullanılmaz (hatası gözlemlenip yutulur).
                _ = httpTask.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            }
        }

        timings["redirect"] = stageWatch.ElapsedMilliseconds;

        var findings = BuildStaticFindings(payload);
        findings.AddRange(redirectResult.Findings);
        findings.AddRange(AnalyzeFinalDestination(payload, redirectResult.Trace, findings));
        AddNew(findings, DetectDeviceLinkInRedirects(redirectResult.Trace));
        AddNew(findings, ScanContextAnalyzer.Analyze(scan, rawPayload));
        if (ScanContextAnalyzer.CompareDestination(
                request.KnownDestinations?.GetValueOrDefault(rawPayload.Trim()), redirectResult.Trace) is { } changed)
        {
            findings.Add(changed);
        }


        // Güvenli ön ziyaret + itibar: yalnızca kullanıcı izin verdiyse ve URL http(s) ise.
        PageInspectionSummary? inspectionSummary = null;
        var reputationChecked = false;
        if (IsWebUrl(payload))
        {
            stageWatch.Restart();
            var unreachable = redirectResult.Findings.Any(f =>
                f.Code is FindingCodes.RedirectCheckDnsFailed or FindingCodes.RedirectCheckSsrfBlocked
                    or FindingCodes.RedirectCheckTimeout);
            var targetUrl = redirectResult.Trace?.FinalUrl ?? payload.NormalizedUrl!;
            var targetHost = Uri.TryCreate(targetUrl, UriKind.Absolute, out var targetUri) ? targetUri.Host : payload.Host;
            StartReputation(payload.Host);
            StartReputation(targetHost);

            var inspectionTask = request.ShouldInspectPage && _pageInspector is not null && !unreachable
                ? _pageInspector.InspectAsync(targetUrl, cancellationToken)
                : Task.FromResult<PageInspectionResult?>(null)!;

            var inspection = await inspectionTask.ConfigureAwait(false);
            if (inspection is not null)
            {
                inspectionSummary = inspection.Summary;
                AddNew(findings, inspection.Findings);
            }

            timings["pageInspection"] = stageWatch.ElapsedMilliseconds;

            foreach (var task in reputationTasks.Values)
            {
                var repFindings = await task.ConfigureAwait(false);
                reputationChecked |= !repFindings.Any(f => f.Code == FindingCodes.ReputationCheckFailed &&
                    f.ObservedValue.StartsWith("Kara liste", StringComparison.Ordinal));
                AddNew(findings, repFindings);
            }

            timings["reputation"] = stageWatch.ElapsedMilliseconds;
        }

        var features = _featureExtractor.Extract(payload, findings, redirectResult.Trace);

        MethodAResult? methodA = null;
        MethodBResult? methodB = null;
        MethodCResult? methodC = null;

        switch (request.Mode)
        {
            case AnalysisMode.MethodA:
                methodA = _methodAEngine.Evaluate(findings);
                break;

            case AnalysisMode.MethodB:
                methodB = _methodBEngine.Evaluate(features);
                break;

            case AnalysisMode.MethodC:
                var internalA = _methodAEngine.Evaluate(findings);
                var internalB = _methodBEngine.Evaluate(features);
                methodC = _methodCEngine.Evaluate(payload, findings, internalA, internalB);
                break;

            case AnalysisMode.Compare:
            default:
                methodA = _methodAEngine.Evaluate(findings);
                methodB = _methodBEngine.Evaluate(features);
                methodC = _methodCEngine.Evaluate(payload, findings, methodA, methodB);
                break;
        }

        var overallRisk = methodC?.RiskLevel ?? methodA?.RiskLevel ?? methodB?.RiskLevel
            ?? _methodAEngine.Evaluate(findings).RiskLevel;
        var citizenReport = _plainReportBuilder.Build(payload, findings, overallRisk, inspectionSummary, reputationChecked);

        totalStopwatch.Stop();

        return new AnalyzeResponse(
            analyzedAtUtc: DateTimeOffset.UtcNow,
            requestedMode: request.Mode,
            payload: payload,
            redirectTrace: redirectResult.Trace,
            findings: findings,
            features: features,
            methodA: methodA,
            methodB: methodB,
            methodC: methodC,
            totalElapsedMs: totalStopwatch.ElapsedMilliseconds,
            pageInspection: inspectionSummary,
            citizenReport: citizenReport,
            stageTimingsMs: timings)
        {
            ScannedCodes = scan is { OtherPayloads.Count: > 0 }
                ? [SummarizeCode(payload, findings, features, redirectResult.Trace)]
                : []
        };
    }
}
