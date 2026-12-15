using System.Globalization;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Evaluation;

const string DefaultDatasetPath = "data/dataset_v2.csv";
const string DefaultModelPath = "data/models/qrguard-url-model.zip";
const string DefaultReportDir = "data/reports";

if (args.Length == 0)
{
    PrintUsage();
    return 0;
}

var command = args[0].Trim().ToLowerInvariant();
switch (command)
{
    case "train":
        return RunTrain(args[1..]);

    case "benchmark":
        return RunBenchmark(args[1..]);

    case "analyze":
        return RunAnalyze(args[1..]);

    case "dump-findings":
        return RunDumpFindings(args[1..]);

    default:
        Console.Error.WriteLine($"Bilinmeyen komut: {args[0]}");
        PrintUsage();
        return 1;
}

static int RunTrain(string[] commandArgs)
{
    var dataPath = GetOption(commandArgs, "--data") ?? DefaultDatasetPath;
    var outPath = GetOption(commandArgs, "--out") ?? DefaultModelPath;

    try
    {
        var l2 = float.Parse(GetOption(commandArgs, "--l2") ?? "0.1", CultureInfo.InvariantCulture);
        var l1 = float.Parse(GetOption(commandArgs, "--l1") ?? "0.01", CultureInfo.InvariantCulture);
        var trainer = new MlModelTrainer { L2Regularization = l2, L1Regularization = l1 };
        var metrics = trainer.TrainFromCsv(dataPath, outPath);

        Console.WriteLine("ML.NET Model Eğitimi Tamamlandı");
        Console.WriteLine($"  Toplam Satır : {metrics.TotalRows} (Eğitim: {metrics.TrainRows}, Test: {metrics.TestRows})");
        Console.WriteLine($"  Accuracy     : {metrics.Accuracy:P2}");
        Console.WriteLine($"  Precision    : {metrics.Precision:P2}");
        Console.WriteLine($"  Recall       : {metrics.Recall:P2}");
        Console.WriteLine($"  F1 Score     : {metrics.F1Score:P2}");
        Console.WriteLine($"  AUC          : {metrics.AreaUnderRocCurve:F4}");
        Console.WriteLine($"  Model Yolu   : {metrics.ModelPath}");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Eğitim hatası: {ex.Message}");
        return 1;
    }
}

static int RunBenchmark(string[] commandArgs)
{
    var modelPath = GetOption(commandArgs, "--model") ?? DefaultModelPath;
    // Varsayılan olarak eğitimde hiç görülmemiş hold-out test bölümü kullanılır (eğitim verisinde ölçüm yanıltıcıdır).
    var heldOut = MlModelTrainer.GetTestSplitPath(modelPath);
    var dataPath = GetOption(commandArgs, "--data") ?? (File.Exists(heldOut) ? heldOut : DefaultDatasetPath);
    var outDir = GetOption(commandArgs, "--out-dir") ?? DefaultReportDir;
    var thresholdRaw = GetOption(commandArgs, "--threshold");

    var threshold = MethodARuleEngine.MediumRiskThreshold;
    if (!string.IsNullOrWhiteSpace(thresholdRaw) &&
        !double.TryParse(thresholdRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out threshold))
    {
        Console.Error.WriteLine($"Geçersiz --threshold değeri: '{thresholdRaw}'.");
        return 1;
    }

    try
    {
        var runner = new BenchmarkRunner();
        var report = runner.Run(dataPath, modelPath, threshold);
        var writer = new ReportWriter();
        var paths = writer.WriteReports(report, outDir);

        Console.WriteLine($"QRGuard Karşılaştırmalı Ölçüm Tamamlandı ({report.TotalSamples} örnek, Eşik: {report.DecisionThreshold:0.##})");
        foreach (var m in report.Methods)
        {
            if (!m.IsAvailable)
            {
                Console.WriteLine($"  {m.MethodName}: Devre dışı");
                continue;
            }

            Console.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "  {0,-8} | Acc={1:P2} | Prec={2:P2} | Rec={3:P2} | F1={4:P2} | FPR={5:P2} | Avg={6:F3}ms | Grounded={7:P0}",
                m.MethodName, m.Accuracy, m.Precision, m.Recall, m.F1Score, m.FalsePositiveRate, m.AverageLatencyMs, m.GroundedExplanationRate));
        }

        Console.WriteLine($"  Markdown Raporu : {paths.MarkdownPath}");
        Console.WriteLine($"  Özet CSV        : {paths.SummaryCsvPath}");
        Console.WriteLine($"  Örnekler CSV    : {paths.SamplesCsvPath}");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Benchmark hatası: {ex.Message}");
        return 1;
    }
}

static int RunAnalyze(string[] commandArgs)
{
    var modelPath = GetOption(commandArgs, "--model") ?? DefaultModelPath;
    var inputs = commandArgs
        .Where((a, i) => !a.StartsWith("--", StringComparison.Ordinal) && (i == 0 || !commandArgs[i - 1].StartsWith("--", StringComparison.Ordinal)))
        .ToList();
    if (inputs.Count == 0)
    {
        Console.Error.WriteLine("Analiz edilecek en az bir QR içeriği / URL verin.");
        return 1;
    }

    var parser = new QRGuard.Core.Parsing.QrPayloadParser();
    var lexical = new QRGuard.Core.Analyzers.UrlLexicalAnalyzer();
    var domain = new QRGuard.Core.Analyzers.DomainAnalyzer();
    var shortener = new QRGuard.Core.Analyzers.ShortenerAnalyzer();
    var extractor = new FeatureExtractor();
    var methodA = new MethodARuleEngine();
    using var methodB = new MethodBMlEngine(modelPath);
    var methodC = new MethodCHybridEngine();

    foreach (var input in inputs)
    {
        var payload = parser.Parse(input);
        var findings = new List<QRGuard.Core.Models.TechnicalFinding>();
        findings.AddRange(parser.ExtractPayloadFindings(payload));
        findings.AddRange(lexical.Analyze(payload));
        findings.AddRange(domain.Analyze(payload));
        findings.AddRange(shortener.Analyze(payload));
        var features = extractor.Extract(payload, findings);
        var a = methodA.Evaluate(findings);
        var b = methodB.Evaluate(features);
        var c = methodC.Evaluate(payload, findings, a, b);

        Console.WriteLine($"=== {input}  [{payload.PayloadType}]");
        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
            "  A={0,6:0.0} {1,-6} | B={2,6} {3,-6} | C={4,6:0.0} {5}",
            a.Score, a.RiskLevel, b.Score?.ToString("0.0", CultureInfo.InvariantCulture) ?? "-", b.RiskLevel?.ToString() ?? "-", c.Score, c.RiskLevel));
        foreach (var r in a.AppliedRules)
        {
            Console.WriteLine($"    kural +{r.Weight,-3} {r.FindingCode}: {r.ObservedValue}");
        }

        foreach (var line in b.XaiExplanations)
        {
            Console.WriteLine($"    xai: {line}");
        }
    }

    if (!methodB.IsModelAvailable)
    {
        Console.WriteLine($"  (Yöntem B devre dışı: {methodB.UnavailableReason})");
    }

    return 0;
}

static int RunDumpFindings(string[] commandArgs)
{
    // Kural kalibrasyonu için: her URL'nin doğrulanmış bulgu kodlarını CSV olarak yazar (url,label,codes).
    var dataPath = GetOption(commandArgs, "--data") ?? DefaultDatasetPath;
    var outPath = GetOption(commandArgs, "--out") ?? "findings.csv";
    var trainer = new MlModelTrainer();
    var parser = new QRGuard.Core.Parsing.QrPayloadParser();
    var lexical = new QRGuard.Core.Analyzers.UrlLexicalAnalyzer();
    var domain = new QRGuard.Core.Analyzers.DomainAnalyzer();
    var shortener = new QRGuard.Core.Analyzers.ShortenerAnalyzer();
    using var w = new StreamWriter(outPath);
    w.WriteLine("url,label,codes");
    foreach (var (url, label) in trainer.LoadDatasetCsv(dataPath))
    {
        var payload = parser.Parse(url);
        var codes = new List<string>();
        codes.AddRange(parser.ExtractPayloadFindings(payload).Where(f => f.IsVerified).Select(f => f.Code));
        codes.AddRange(lexical.Analyze(payload).Where(f => f.IsVerified).Select(f => f.Code));
        codes.AddRange(domain.Analyze(payload).Where(f => f.IsVerified).Select(f => f.Code));
        codes.AddRange(shortener.Analyze(payload).Where(f => f.IsVerified).Select(f => f.Code));
        var platform = QRGuard.Core.Analyzers.DomainAnalyzer.TryGetFreeHostingPlatform(payload.Host, payload.Path, out var pf) ? pf : "";
        w.WriteLine($"\"{url.Replace("\"", "\"\"")}\",{(label ? 1 : 0)},{string.Join('|', codes.Distinct())}|PF={platform}");
    }

    return 0;
}

static string? GetOption(string[] commandArgs, string optionName)
{
    for (var i = 0; i < commandArgs.Length - 1; i++)
    {
        if (string.Equals(commandArgs[i], optionName, StringComparison.OrdinalIgnoreCase))
        {
            return commandArgs[i + 1];
        }
    }

    return null;
}

static void PrintUsage()
{
    Console.WriteLine("QRGuard.Evaluation CLI");
    Console.WriteLine("Kullanım:");
    Console.WriteLine("  train     --data <csv-yolu> --out <model-zip-yolu>");
    Console.WriteLine("  benchmark --data <csv-yolu> --model <model-zip-yolu> --out-dir <rapor-klasoru> [--threshold 30]");
}
