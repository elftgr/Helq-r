using System.Text.Json;
using Microsoft.ML;
using Microsoft.ML.Data;
using QRGuard.Core.Models;

namespace QRGuard.Core.ML;

/// <summary>
/// Doğrusal SHAP açıklamaları için eğitim verisinden hesaplanan taban çizgisi (beklenen değer).
/// Doğrusal bir modelde SHAP değeri tam olarak <c>w_i * (x_i - E[x_i])</c> ile hesaplanır; burada
/// <c>E[x_i]</c>, normalize edilmiş eğitim verisindeki ortalamadır. Model ile aynı klasöre
/// <c>&lt;model&gt;.baseline.json</c> olarak kaydedilir.
/// </summary>
public sealed class XaiBaseline
{
    public string[] FeatureNames { get; set; } = [];
    public float[] TransformedMeans { get; set; } = [];
    public int TrainRowCount { get; set; }
    public double PositiveRate { get; set; }

    public static string GetPath(string modelPath) =>
        Path.ChangeExtension(modelPath, null) + ".baseline.json";

    public static XaiBaseline Compute(MLContext mlContext, ITransformer model, IDataView trainData)
    {
        ArgumentNullException.ThrowIfNull(mlContext);
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(trainData);

        var transformed = model.Transform(trainData);
        var featureColumn = transformed.Schema["Features"];
        var labelColumn = transformed.Schema[nameof(UrlFeatureRow.Label)];
        var vectorSize = featureColumn.Type is VectorDataViewType vt && vt.Size > 0 ? vt.Size : UrlFeatureRow.FeatureColumnNames.Length;
        var sums = new double[vectorSize];
        var count = 0;
        var positives = 0;

        using (var cursor = transformed.GetRowCursor(new[] { featureColumn, labelColumn }))
        {
            var getter = cursor.GetGetter<VBuffer<float>>(featureColumn);
            var labelGetter = cursor.GetGetter<bool>(labelColumn);
            VBuffer<float> buffer = default;
            bool label = default;
            while (cursor.MoveNext())
            {
                getter(ref buffer);
                labelGetter(ref label);
                if (buffer.IsDense)
                {
                    var values = buffer.GetValues();
                    for (var i = 0; i < sums.Length && i < values.Length; i++)
                    {
                        sums[i] += values[i];
                    }
                }
                else
                {
                    var values = buffer.GetValues();
                    var indices = buffer.GetIndices();
                    for (var k = 0; k < values.Length; k++)
                    {
                        if (indices[k] < sums.Length)
                        {
                            sums[indices[k]] += values[k];
                        }
                    }
                }

                count++;
                if (label)
                {
                    positives++;
                }
            }
        }

        return new XaiBaseline
        {
            FeatureNames = UrlFeatureRow.FeatureColumnNames.ToArray(),
            TransformedMeans = sums.Select(s => count == 0 ? 0f : (float)(s / count)).ToArray(),
            TrainRowCount = count,
            PositiveRate = count == 0 ? 0 : (double)positives / count
        };
    }

    public static void Save(XaiBaseline baseline, string path)
    {
        File.WriteAllText(path, JsonSerializer.Serialize(baseline, new JsonSerializerOptions { WriteIndented = true }));
    }

    public static XaiBaseline? TryLoad(string modelPath)
    {
        try
        {
            var path = GetPath(modelPath);
            if (!File.Exists(path))
            {
                return null;
            }

            var baseline = JsonSerializer.Deserialize<XaiBaseline>(File.ReadAllText(path));
            return baseline is not null &&
                   baseline.FeatureNames.SequenceEqual(UrlFeatureRow.FeatureColumnNames) &&
                   baseline.TransformedMeans.Length >= UrlFeatureRow.FeatureColumnNames.Length
                ? baseline
                : null;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
