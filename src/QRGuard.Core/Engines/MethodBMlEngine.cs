using System.Diagnostics;
using Microsoft.ML;
using Microsoft.ML.Calibrators;
using Microsoft.ML.Data;
using Microsoft.ML.Trainers;
using QRGuard.Core.ML;
using QRGuard.Core.Models;

namespace QRGuard.Core.Engines;

/// <summary>
/// Yöntem B: Eğitilmiş ML.NET modeli ile zararlı olasılığı (0–100) ve yerel özellik katkıları üretir.
/// Model bulunamaz veya yüklenemezse güvenli biçimde devre dışı (<c>ModelAvailable = false</c>) döner.
/// </summary>
public sealed class MethodBMlEngine : IDisposable
{
    private readonly object _predictLock = new();
    private readonly PredictionEngine<UrlFeatureRow, UrlPrediction>? _predictionEngine;
    private readonly float[]? _linearWeights;
    private readonly string[]? _slotNames;
    private readonly float _bias;
    private readonly Func<float, float>? _calibrate;
    private readonly XaiBaseline? _baseline;

    public bool IsModelAvailable { get; }
    public string? UnavailableReason { get; }

    public MethodBMlEngine(string? modelPath)
    {
        if (string.IsNullOrWhiteSpace(modelPath))
        {
            IsModelAvailable = false;
            UnavailableReason = "ML model yolu belirtilmedi.";
            return;
        }

        if (!File.Exists(modelPath))
        {
            IsModelAvailable = false;
            UnavailableReason = $"Eğitilmiş ML modeli bulunamadı: {modelPath}";
            return;
        }

        try
        {
            var mlContext = new MLContext(seed: 42);
            var loadedModel = mlContext.Model.Load(modelPath, out var inputSchema);
            _predictionEngine = mlContext.Model.CreatePredictionEngine<UrlFeatureRow, UrlPrediction>(loadedModel);
            (_linearWeights, _bias, _calibrate) = TryExtractLinearModel(loadedModel);
            _slotNames = TryGetSlotNames(loadedModel, inputSchema);
            _baseline = XaiBaseline.TryLoad(modelPath);
            IsModelAvailable = true;
            UnavailableReason = null;
        }
        catch (Exception ex)
        {
            _predictionEngine?.Dispose();
            _predictionEngine = null;
            _linearWeights = null;
            IsModelAvailable = false;
            UnavailableReason = $"ML modeli yüklenemedi: {ex.Message}";
        }
    }

    private MethodBMlEngine(string unavailableReason, bool _)
    {
        IsModelAvailable = false;
        UnavailableReason = unavailableReason;
    }

    public static MethodBMlEngine CreateUnavailable(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        return new MethodBMlEngine(reason.Trim(), false);
    }

    /// <summary>
    /// Verilen sayısal özellik vektörünü ML.NET modeliyle puanlar ve en etkili yerel özellikleri döndürür.
    /// </summary>
    public MethodBResult Evaluate(UrlFeatureRow features, int topContributionCount = 5)
    {
        ArgumentNullException.ThrowIfNull(features);
        if (topContributionCount < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(topContributionCount), topContributionCount, "Count cannot be negative.");
        }

        var sw = Stopwatch.StartNew();

        if (!IsModelAvailable || _predictionEngine is null)
        {
            sw.Stop();
            return new MethodBResult(
                modelAvailable: false,
                unavailableReason: UnavailableReason ?? "ML modeli kullanılamıyor.",
                elapsedMs: sw.ElapsedMilliseconds);
        }

        UrlPrediction prediction;
        lock (_predictLock)
        {
            prediction = _predictionEngine.Predict(features);
        }

        var probability = Math.Clamp(prediction.Probability, 0f, 1f);
        var score = Math.Round(probability * 100.0, 2);
        var riskLevel = MethodARuleEngine.ClassifyRiskLevel(score);
        var allContributions = ComputeShapContributions(features, prediction.Features);
        var contributions = allContributions
            .OrderByDescending(c => Math.Abs(c.Contribution))
            .Take(topContributionCount)
            .ToArray();

        // Karşı-olgusal (counterfactual) analiz: riski en çok artıran özellik ortalama değerinde olsaydı skor ne olurdu?
        CounterfactualInsight? counterfactual = null;
        var topRisk = allContributions.Where(c => c.Contribution > 0).OrderByDescending(c => c.Contribution).FirstOrDefault();
        if (topRisk is not null && _calibrate is not null)
        {
            var cfProbability = Math.Clamp(_calibrate(prediction.Score - topRisk.Contribution), 0f, 1f);
            counterfactual = new CounterfactualInsight(topRisk.FeatureName, Math.Round(cfProbability * 100.0, 1));
        }

        var builder = new EvidenceExplanationBuilder();
        var isRisky = riskLevel != RiskLevel.Low;
        var xaiExplanations = builder.BuildMachineLearningXai(allContributions, isRisky, score, counterfactual, _baseline is not null);

        sw.Stop();

        return new MethodBResult(
            modelAvailable: true,
            score: score,
            maliciousProbability: probability,
            riskLevel: riskLevel,
            topFeatureContributions: contributions,
            xaiExplanations: xaiExplanations, // XAI Raporunu DTO'ya ekledik
            elapsedMs: sw.ElapsedMilliseconds);
    }

    public void Dispose()
    {
        lock (_predictLock)
        {
            _predictionEngine?.Dispose();
        }
    }

    /// <summary>
    /// Doğrusal model için kesin (exact) SHAP değerleri: φ_i = w_i · (z_i − E[z_i]).
    /// Toplamları, bu örneğin logit skorunun eğitim ortalamasından farkına eşittir (yerel doğruluk / additivity).
    /// Taban çizgisi dosyası yoksa E[z_i] = 0 kabul edilir (eski davranış: w_i · z_i).
    /// </summary>
    private IReadOnlyList<FeatureContribution> ComputeShapContributions(UrlFeatureRow rawRow, float[]? transformedFeatures)
    {
        var numericCount = UrlFeatureRow.FeatureColumnNames.Length;
        if (_linearWeights is null ||
            transformedFeatures is null ||
            _linearWeights.Length < numericCount ||
            transformedFeatures.Length != _linearWeights.Length)
        {
            return Array.Empty<FeatureContribution>();
        }

        var rawValues = FeatureExtractor.GetFeatureValues(rawRow);
        var list = new List<FeatureContribution>(numericCount + 1);

        float Mean(int i) => _baseline is not null && i < _baseline.TransformedMeans.Length ? _baseline.TransformedMeans[i] : 0f;

        for (var i = 0; i < numericCount; i++)
        {
            var contribution = _linearWeights[i] * (transformedFeatures[i] - Mean(i));
            if (Math.Abs(contribution) <= 1e-4f)
            {
                continue;
            }

            list.Add(new FeatureContribution(
                UrlFeatureRow.FeatureColumnNames[i],
                rawValues[i],
                (float)Math.Round(contribution, 4)));
        }

        // Karakter kalıpları: her n-gram'ın kesin SHAP katkısı toplanır; en etkili kalıplar ayrıntı olarak verilir.
        if (_linearWeights.Length > numericCount)
        {
            double total = 0;
            var present = new List<(int Index, double Contribution)>();
            for (var i = numericCount; i < _linearWeights.Length; i++)
            {
                var c = _linearWeights[i] * (transformedFeatures[i] - Mean(i));
                total += c;
                if (transformedFeatures[i] > 0f)
                {
                    present.Add((i, c));
                }
            }

            if (Math.Abs(total) > 1e-4)
            {
                var sign = Math.Sign(total);
                var top = present
                    .Where(p => Math.Sign(p.Contribution) == sign)
                    .OrderByDescending(p => Math.Abs(p.Contribution))
                    .Select(p => _slotNames is not null && p.Index < _slotNames.Length ? CleanNgram(_slotNames[p.Index]) : null)
                    .Where(n => !string.IsNullOrWhiteSpace(n))
                    .Distinct()
                    .Take(4)
                    .ToList();

                list.Add(new FeatureContribution(
                    UrlFeatureRow.UrlPatternsFeatureName,
                    present.Count,
                    (float)Math.Round(total, 4),
                    top.Count > 0 ? string.Join(", ", top.Select(t => $"'{t}'")) : null));
            }
        }

        return list;
    }

    /// <summary>ML.NET n-gram yuva adını ("NgramColumn.l|o|g" gibi) okunur kalıba çevirir.</summary>
    private static string? CleanNgram(string slot)
    {
        var name = slot;
        var dot = name.IndexOf('.');
        if (name.StartsWith(MlModelTrainer.NgramColumn + ".", StringComparison.Ordinal) && dot >= 0)
        {
            name = name[(dot + 1)..];
        }

        name = name.Replace("|", string.Empty).Replace("<\u2402>", "^").Replace("<\u2403>", "$").Replace("<␂>", "^").Replace("<␃>", "$");
        name = name.Replace("\u2402", "^").Replace("\u2403", "$").Replace("␂", "^").Replace("␃", "$").Replace("<", string.Empty).Replace(">", string.Empty);
        name = name.Replace("^", string.Empty).Replace("$", string.Empty).Trim();
        return name.Length >= 2 ? name : null;
    }

    private static string[]? TryGetSlotNames(ITransformer model, DataViewSchema inputSchema)
    {
        try
        {
            var schema = model.GetOutputSchema(inputSchema);
            var column = schema["Features"];
            VBuffer<ReadOnlyMemory<char>> names = default;
            column.GetSlotNames(ref names);
            return names.DenseValues().Select(v => v.ToString()).ToArray();
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static (float[]? Weights, float Bias, Func<float, float>? Calibrate) TryExtractLinearModel(ITransformer model)
    {
        if (model is IEnumerable<ITransformer> chain)
        {
            foreach (var transformer in chain)
            {
                var result = ExtractFromSingleTransformer(transformer);
                if (result.Weights is not null)
                {
                    return result;
                }
            }
        }

        return ExtractFromSingleTransformer(model);
    }

    private static (float[]? Weights, float Bias, Func<float, float>? Calibrate) ExtractFromSingleTransformer(ITransformer transformer)
    {
        if (transformer is not ISingleFeaturePredictionTransformer<object> predictionTransformer)
        {
            return (null, 0f, null);
        }

        var modelParams = predictionTransformer.Model;
        if (modelParams is CalibratedModelParametersBase<LinearBinaryModelParameters, PlattCalibrator> calibrated)
        {
            var calibrator = calibrated.Calibrator;
            return (calibrated.SubModel.Weights.ToArray(), calibrated.SubModel.Bias, calibrator.PredictProbability);
        }

        if (modelParams is LinearBinaryModelParameters linear)
        {
            return (linear.Weights.ToArray(), linear.Bias, score => 1f / (1f + MathF.Exp(-score)));
        }

        return (null, 0f, null);
    }

    private sealed class UrlPrediction
    {
        [ColumnName("PredictedLabel")]
        public bool PredictedLabel { get; set; }

        public float Probability { get; set; }

        public float Score { get; set; }

        public float[]? Features { get; set; }
    }
}