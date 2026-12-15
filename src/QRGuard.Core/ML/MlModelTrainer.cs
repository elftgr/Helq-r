using Microsoft.ML;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Models;
using QRGuard.Core.Parsing;

namespace QRGuard.Core.ML;

/// <summary>
/// ML.NET eğitim ve doğrulama metrikleri özeti.
/// </summary>
public sealed record TrainingMetrics(
    int TotalRows,
    int TrainRows,
    int TestRows,
    double Accuracy,
    double Precision,
    double Recall,
    double F1Score,
    double AreaUnderRocCurve,
    string ModelPath);

/// <summary>
/// CSV veri setinden çevrimdışı statik özellik çıkarımı yaparak ML.NET <c>LbfgsLogisticRegression</c> modeli eğitir.
/// </summary>
public sealed class MlModelTrainer
{
    public float L2Regularization { get; init; } = 0.1f;
    public float L1Regularization { get; init; } = 0.01f;

    private readonly QrPayloadParser _parser = new();
    private readonly UrlLexicalAnalyzer _lexicalAnalyzer = new();
    private readonly DomainAnalyzer _domainAnalyzer = new();
    private readonly ShortenerAnalyzer _shortenerAnalyzer = new();
    private readonly FeatureExtractor _featureExtractor = new();

    /// <summary>
    /// <c>url,label</c> biçimindeki CSV dosyasını okuyup doğrular.
    /// </summary>
    public IReadOnlyList<(string Url, bool Label)> LoadDatasetCsv(string csvPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(csvPath);
        if (!File.Exists(csvPath))
        {
            throw new FileNotFoundException($"Veri seti CSV dosyası bulunamadı: {csvPath}", csvPath);
        }

        var rows = new List<(string Url, bool Label)>();
        var lineNumber = 0;
        var headerValidated = false;

        foreach (var rawLine in File.ReadLines(csvPath))
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            var fields = ParseCsvLine(rawLine);
            if (fields.Count < 2)
            {
                throw new FormatException($"CSV satır {lineNumber} geçersiz sütun sayısına sahip (beklenen: url,label).");
            }

            if (!headerValidated)
            {
                if (!fields[0].Trim().Equals("url", StringComparison.OrdinalIgnoreCase) ||
                    !fields[1].Trim().Equals("label", StringComparison.OrdinalIgnoreCase))
                {
                    throw new FormatException($"CSV başlığı 'url,label' olmalıdır (bulunan: {rawLine}).");
                }

                headerValidated = true;
                continue;
            }

            var url = fields[0].Trim();
            if (string.IsNullOrWhiteSpace(url))
            {
                throw new FormatException($"CSV satır {lineNumber} boş URL içeriyor.");
            }

            var label = ParseLabel(fields[1].Trim(), lineNumber);
            rows.Add((url, label));
        }

        if (!headerValidated || rows.Count == 0)
        {
            throw new InvalidOperationException("Veri seti CSV dosyası hiç veri satırı içermiyor.");
        }

        return rows;
    }

    /// <summary>
    /// Tek bir URL'yi ağ isteği yapmadan statik analizörlerden geçirerek <see cref="UrlFeatureRow"/> üretir.
    /// </summary>
    public UrlFeatureRow ExtractFeatureRow(string url, bool label)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);

        var payload = _parser.Parse(url);
        var findings = new List<TechnicalFinding>();
        findings.AddRange(_parser.ExtractPayloadFindings(payload));
        findings.AddRange(_lexicalAnalyzer.Analyze(payload));
        findings.AddRange(_domainAnalyzer.Analyze(payload));
        findings.AddRange(_shortenerAnalyzer.Analyze(payload));

        return _featureExtractor.Extract(payload, findings, redirectTrace: null, label: label);
    }

    /// <summary>
    /// CSV veri setini yükler, alan adına göre gruplanmış (sızıntısız) eğitim/test bölmesi yapar,
    /// ML.NET lojistik regresyon modelini eğitip <c>.zip</c> artefaktı ve XAI taban çizgisi (<c>.baseline.json</c>) olarak kaydeder.
    /// Test bölümü <c>&lt;model&gt;.test.csv</c> olarak yazılır; benchmark bu dosyada çalıştırılmalıdır.
    /// </summary>
    public TrainingMetrics TrainFromCsv(
        string csvPath,
        string outputModelPath,
        int seed = 42,
        double testFraction = 0.2)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputModelPath);
        if (testFraction <= 0 || testFraction >= 1)
        {
            throw new ArgumentOutOfRangeException(nameof(testFraction), testFraction, "TestFraction must be strictly between 0 and 1.");
        }

        var dataset = LoadDatasetCsv(csvPath);
        var hasPositive = dataset.Any(r => r.Label);
        var hasNegative = dataset.Any(r => !r.Label);
        if (!hasPositive || !hasNegative)
        {
            throw new InvalidOperationException("Eğitim veri seti hem zararlı (1) hem zararsız (0) örnekler içermelidir.");
        }

        // Alan adı sızıntısını önle: aynı kayıtlı alan adına ait tüm URL'ler ya eğitimde ya testte olur.
        var (trainSet, testSet) = GroupedSplit(dataset, testFraction, seed);
        if (!trainSet.Any(r => r.Label) || !trainSet.Any(r => !r.Label))
        {
            throw new InvalidOperationException("Eğitim bölümü iki sınıfı da içermiyor; veri setini büyütün.");
        }

        var trainRows = trainSet.Select(r => ExtractFeatureRow(r.Url, r.Label)).ToList();
        var testRows = testSet.Select(r => ExtractFeatureRow(r.Url, r.Label)).ToList();

        var mlContext = new MLContext(seed: seed);
        var trainData = mlContext.Data.LoadFromEnumerable(trainRows);
        var testData = mlContext.Data.LoadFromEnumerable(testRows);

        var pipeline = BuildPipeline(mlContext);

        var model = pipeline.Fit(trainData);

        var directory = Path.GetDirectoryName(Path.GetFullPath(outputModelPath));
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        mlContext.Model.Save(model, trainData.Schema, outputModelPath);
        XaiBaseline.Save(XaiBaseline.Compute(mlContext, model, trainData), XaiBaseline.GetPath(outputModelPath));
        WriteCsv(GetTestSplitPath(outputModelPath), testSet);

        double accuracy = 0, precision = 0, recall = 0, f1 = 0, auc = 0;
        if (testRows.Any(r => r.Label) && testRows.Any(r => !r.Label))
        {
            var metrics = mlContext.BinaryClassification.Evaluate(model.Transform(testData), labelColumnName: nameof(UrlFeatureRow.Label));
            (accuracy, precision, recall, f1, auc) = (metrics.Accuracy, metrics.PositivePrecision, metrics.PositiveRecall, metrics.F1Score, metrics.AreaUnderRocCurve);
        }

        return new TrainingMetrics(
            TotalRows: dataset.Count,
            TrainRows: trainRows.Count,
            TestRows: testRows.Count,
            Accuracy: SanitizeMetric(accuracy),
            Precision: SanitizeMetric(precision),
            Recall: SanitizeMetric(recall),
            F1Score: SanitizeMetric(f1),
            AreaUnderRocCurve: SanitizeMetric(auc),
            ModelPath: Path.GetFullPath(outputModelPath));
    }

    /// <summary>Eğitimde ayrılan hold-out test bölümünün yazıldığı CSV yolu.</summary>
    /// <summary>Ayrık sayısal özellikler + karakter n-gram'ları birleştirilmiş tek doğrusal model.</summary>
    public const string NumericColumn = "NumericFeatures";
    public const string NgramColumn = "UrlNgrams";

    private IEstimator<ITransformer> BuildPipeline(MLContext mlContext)
    {
        var textOptions = new Microsoft.ML.Transforms.Text.TextFeaturizingEstimator.Options
        {
            CaseMode = Microsoft.ML.Transforms.Text.TextNormalizingEstimator.CaseMode.Lower,
            KeepDiacritics = true,
            KeepPunctuations = true,
            KeepNumbers = true,
            WordFeatureExtractor = null,
            CharFeatureExtractor = new Microsoft.ML.Transforms.Text.WordBagEstimator.Options
            {
                NgramLength = NgramLength,
                UseAllLengths = true,
                MaximumNgramsCount = Enumerable.Range(1, NgramLength).Select(n => n <= 2 ? 2000 : MaxNgramsPerLength).ToArray(),
                Weighting = Microsoft.ML.Transforms.Text.NgramExtractingEstimator.WeightingCriteria.TfIdf
            },
            Norm = Microsoft.ML.Transforms.Text.TextFeaturizingEstimator.NormFunction.L2
        };

        // Sayısal ölçümler bölmeli normalizasyonla 0–1'e getirilir; karakter kalıpları TF-IDF ile ağırlıklandırılır.
        // İkisi tek bir doğrusal (lojistik regresyon) modelde birleşir: her katkı yine kesin SHAP ile açıklanabilir.
        return mlContext.Transforms
            .Concatenate(NumericColumn, UrlFeatureRow.FeatureColumnNames)
            .Append(mlContext.Transforms.NormalizeBinning(NumericColumn, maximumBinCount: 16))
            .Append(mlContext.Transforms.Text.FeaturizeText(NgramColumn, textOptions, nameof(UrlFeatureRow.UrlText)))
            .Append(mlContext.Transforms.Concatenate("Features", NumericColumn, NgramColumn))
            .Append(mlContext.BinaryClassification.Trainers.LbfgsLogisticRegression(
                labelColumnName: nameof(UrlFeatureRow.Label),
                featureColumnName: "Features",
                l2Regularization: L2Regularization,
                l1Regularization: L1Regularization));
    }

    public int NgramLength { get; init; } = 5;
    public int MaxNgramsPerLength { get; init; } = 15000;

    public static string GetTestSplitPath(string modelPath) =>
        Path.ChangeExtension(modelPath, null) + ".test.csv";

    private static (List<(string Url, bool Label)> Train, List<(string Url, bool Label)> Test) GroupedSplit(
        IReadOnlyList<(string Url, bool Label)> dataset,
        double testFraction,
        int seed)
    {
        static string GroupKey(string url)
        {
            var candidate = url.Contains("://", StringComparison.Ordinal) ? url : "https://" + url;
            return Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host)
                ? DomainAnalyzer.GetRegistrableDomain(uri.Host)
                : url;
        }

        var train = new List<(string Url, bool Label)>();
        var test = new List<(string Url, bool Label)>();
        var rng = new Random(seed);

        // Sınıf dengesini korumak için her sınıfı ayrı ayrı grupla ve böl.
        foreach (var classRows in dataset.GroupBy(r => r.Label))
        {
            var groups = classRows.GroupBy(r => GroupKey(r.Url)).OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
            var shuffled = groups.OrderBy(_ => rng.Next()).ToList();
            var target = (int)Math.Round(classRows.Count() * testFraction);
            var taken = 0;
            foreach (var g in shuffled)
            {
                if (taken < target)
                {
                    test.AddRange(g);
                    taken += g.Count();
                }
                else
                {
                    train.AddRange(g);
                }
            }
        }

        return (train, test);
    }

    private static void WriteCsv(string path, IEnumerable<(string Url, bool Label)> rows)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        using var writer = new StreamWriter(path, false, new System.Text.UTF8Encoding(false));
        writer.WriteLine("url,label");
        foreach (var (url, label) in rows)
        {
            var escaped = url.Contains(',') || url.Contains('"') ? "\"" + url.Replace("\"", "\"\"") + "\"" : url;
            writer.WriteLine($"{escaped},{(label ? 1 : 0)}");
        }
    }

    private static double SanitizeMetric(double value) =>
        double.IsNaN(value) || double.IsInfinity(value) ? 0d : value;

    private static bool ParseLabel(string rawLabel, int lineNumber)
    {
        if (rawLabel is "1" ||
            rawLabel.Equals("true", StringComparison.OrdinalIgnoreCase) ||
            rawLabel.Equals("malicious", StringComparison.OrdinalIgnoreCase) ||
            rawLabel.Equals("phishing", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (rawLabel is "0" ||
            rawLabel.Equals("false", StringComparison.OrdinalIgnoreCase) ||
            rawLabel.Equals("benign", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        throw new FormatException($"CSV satır {lineNumber} geçersiz etiket değeri içeriyor: '{rawLabel}'.");
    }

    private static List<string> ParseCsvLine(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (ch == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (ch == ',' && !inQuotes)
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }

        fields.Add(current.ToString());
        return fields;
    }
}
