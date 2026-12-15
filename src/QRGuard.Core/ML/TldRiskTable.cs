namespace QRGuard.Core.ML;

/// <summary>
/// Uzantı (TLD) başına oltalama oranı: yalnızca eğitim bölümünden, küçük örneklerde ortalamaya çekilerek
/// (m-tahmini, m=30) hesaplandı. Ücretsiz platform son ekleri (github.io, pages.dev…) hesaba katılmadı; görülmemiş uzantılar için genel oran kullanılır. Test bölümü bu tabloya katılmadı.
/// </summary>
internal static class TldRiskTable
{
    public const float DefaultRisk = 0.455f;

    public static readonly Dictionary<string, float> Rates = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ae"] = 0.601f, ["ai"] = 0.333f, ["al"] = 0.505f, ["am"] = 0.518f, ["app"] = 0.637f, ["ar"] = 0.480f, ["art"] = 0.492f, ["asia"] = 0.561f,
        ["at"] = 0.367f, ["au"] = 0.583f, ["autos"] = 0.544f, ["az"] = 0.459f, ["ba"] = 0.540f, ["bar"] = 0.504f, ["bd"] = 0.449f, ["be"] = 0.491f,
        ["best"] = 0.517f, ["bet"] = 0.360f, ["bg"] = 0.305f, ["biz"] = 0.529f, ["blog"] = 0.455f, ["bond"] = 0.597f, ["br"] = 0.569f, ["buzz"] = 0.794f,
        ["by"] = 0.415f, ["ca"] = 0.178f, ["cam"] = 0.504f, ["cat"] = 0.448f, ["cc"] = 0.624f, ["center"] = 0.476f, ["cf"] = 0.830f, ["cfd"] = 0.673f,
        ["ch"] = 0.477f, ["chat"] = 0.476f, ["cl"] = 0.629f, ["click"] = 0.797f, ["cloud"] = 0.682f, ["club"] = 0.777f, ["cn"] = 0.908f, ["co"] = 0.615f,
        ["com"] = 0.397f, ["cool"] = 0.448f, ["cx"] = 0.419f, ["cyou"] = 0.732f, ["cz"] = 0.237f, ["de"] = 0.505f, ["dev"] = 0.514f, ["digital"] = 0.567f,
        ["dk"] = 0.514f, ["do"] = 0.504f, ["dz"] = 0.396f, ["ec"] = 0.413f, ["edu"] = 0.049f, ["ee"] = 0.350f, ["eg"] = 0.427f, ["email"] = 0.517f,
        ["es"] = 0.353f, ["eu"] = 0.507f, ["fi"] = 0.278f, ["fit"] = 0.528f, ["fm"] = 0.396f, ["fr"] = 0.465f, ["fun"] = 0.427f, ["ga"] = 0.877f,
        ["games"] = 0.423f, ["gd"] = 0.533f, ["ge"] = 0.465f, ["gg"] = 0.390f, ["gov"] = 0.101f, ["gq"] = 0.837f, ["gr"] = 0.462f, ["gt"] = 0.369f,
        ["guru"] = 0.367f, ["help"] = 0.570f, ["hk"] = 0.479f, ["hr"] = 0.401f, ["hu"] = 0.363f, ["icu"] = 0.828f, ["id"] = 0.731f, ["ie"] = 0.422f,
        ["il"] = 0.393f, ["im"] = 0.467f, ["in"] = 0.494f, ["info"] = 0.683f, ["ink"] = 0.550f, ["io"] = 0.492f, ["ir"] = 0.388f, ["is"] = 0.453f,
        ["it"] = 0.330f, ["jp"] = 0.125f, ["ke"] = 0.557f, ["kr"] = 0.319f, ["kz"] = 0.412f, ["la"] = 0.476f, ["lat"] = 0.477f, ["li"] = 0.544f,
        ["life"] = 0.642f, ["link"] = 0.723f, ["live"] = 0.705f, ["lk"] = 0.480f, ["lol"] = 0.493f, ["lt"] = 0.411f, ["ltd"] = 0.558f, ["lv"] = 0.358f,
        ["ma"] = 0.492f, ["me"] = 0.633f, ["mil"] = 0.369f, ["mk"] = 0.491f, ["ml"] = 0.902f, ["mn"] = 0.533f, ["mobi"] = 0.397f, ["mom"] = 0.546f,
        ["monster"] = 0.567f, ["mt"] = 0.505f, ["mx"] = 0.588f, ["my"] = 0.383f, ["mz"] = 0.419f, ["net"] = 0.338f, ["news"] = 0.491f, ["ng"] = 0.541f,
        ["nl"] = 0.422f, ["no"] = 0.393f, ["np"] = 0.528f, ["nu"] = 0.435f, ["nz"] = 0.415f, ["one"] = 0.585f, ["online"] = 0.674f, ["org"] = 0.232f,
        ["page"] = 0.477f, ["pe"] = 0.319f, ["ph"] = 0.371f, ["pk"] = 0.464f, ["pl"] = 0.569f, ["pro"] = 0.667f, ["pt"] = 0.391f, ["pw"] = 0.531f,
        ["py"] = 0.455f, ["re"] = 0.602f, ["review"] = 0.533f, ["ro"] = 0.353f, ["rocks"] = 0.533f, ["rs"] = 0.446f, ["ru"] = 0.624f, ["sa"] = 0.427f,
        ["sbs"] = 0.621f, ["se"] = 0.404f, ["sg"] = 0.457f, ["shop"] = 0.798f, ["si"] = 0.472f, ["site"] = 0.528f, ["sk"] = 0.390f, ["space"] = 0.455f,
        ["st"] = 0.407f, ["store"] = 0.376f, ["su"] = 0.577f, ["support"] = 0.645f, ["sv"] = 0.533f, ["tc"] = 0.518f, ["tech"] = 0.558f, ["th"] = 0.470f,
        ["tk"] = 0.923f, ["tn"] = 0.450f, ["to"] = 0.398f, ["today"] = 0.396f, ["tokyo"] = 0.561f, ["top"] = 0.949f, ["tr"] = 0.443f, ["tv"] = 0.309f,
        ["tw"] = 0.299f, ["tz"] = 0.448f, ["ua"] = 0.347f, ["ug"] = 0.491f, ["uk"] = 0.326f, ["us"] = 0.504f, ["uz"] = 0.558f, ["ve"] = 0.439f,
        ["vip"] = 0.589f, ["vn"] = 0.631f, ["website"] = 0.531f, ["wiki"] = 0.465f, ["win"] = 0.459f, ["work"] = 0.672f, ["world"] = 0.538f, ["ws"] = 0.444f,
        ["xin"] = 0.491f, ["xyz"] = 0.887f, ["za"] = 0.459f,
    };

    public static float Get(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return DefaultRisk;
        }

        var h = host.Trim().TrimEnd('.');
        var idx = h.LastIndexOf('.');
        if (idx < 0 || System.Net.IPAddress.TryParse(h.Trim('[', ']'), out _))
        {
            return DefaultRisk;
        }

        return Rates.TryGetValue(h[(idx + 1)..], out var v) ? v : DefaultRisk;
    }
}
