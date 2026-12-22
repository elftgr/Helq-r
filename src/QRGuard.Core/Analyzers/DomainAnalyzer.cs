using System.Net;
using QRGuard.Core.Models;

namespace QRGuard.Core.Analyzers;

/// <summary>
/// Alan adı (domain) düzeyindeki Punycode/IDN, TLD, marka taklidi ve yapısal anomalileri inceler.
/// </summary>
public sealed class DomainAnalyzer
{
    private static readonly HashSet<string> TwoLevelCcTldSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.tr", "gov.tr", "org.tr", "edu.tr", "net.tr", "bel.tr", "k12.tr",
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "com.br", "co.jp", "co.in", "ne.jp", "or.jp", "gov.br", "com.cn", "co.kr", "com.mx", "av.tr", "gen.tr", "web.tr", "biz.tr", "info.tr", "tsk.tr", "pol.tr"
    };

    private static readonly HashSet<string> SuspiciousTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip",
        "mov", "loan", "buzz", "rest", "icu", "cam", "cfd", "sbs", "shop",
        "online", "site", "vip", "club", "live", "support", "help", "cyou", "bond", "lol", "quest",
        "monster", "autos", "boats", "beauty", "hair", "skin", "makeup", "yachts", "pics", "mom", "pw",
        "rest", "bar", "wang", "win", "bid", "loan", "date", "racing", "review", "stream", "download",
        "country", "kim", "gdn", "men", "su", "ws", "cc", "today", "digital", "space", "fun", "website", "life", "world"
    };

    private static readonly Dictionary<string, string[]> BrandOfficialDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        // Global teknoloji / sosyal medya
        ["google"] = ["google.com", "google.com.tr", "googleapis.com", "gstatic.com", "accounts.google.com", "youtube.com", "youtu.be", "gmail.com", "forms.gle",
            // Yalnızca Google hizmetlerine açılan kısa adresler (harita, fotoğraf, takvim, işletme sayfası).
            "maps.app.goo.gl", "photos.app.goo.gl", "calendar.app.google", "g.co", "g.page"],
        ["gmail"] = ["gmail.com", "google.com"],
        ["youtube"] = ["youtube.com", "youtu.be"],
        ["apple"] = ["apple.com", "icloud.com"],
        ["icloud"] = ["icloud.com", "apple.com"],
        ["microsoft"] = ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "office365.com", "msn.com", "bing.com", "azure.com", "windows.com", "xbox.com", "cloud.microsoft", "mcas.ms"],
        ["office365"] = ["office.com", "microsoft.com", "microsoftonline.com", "office365.com", "cloud.microsoft"],
        ["paypal"] = ["paypal.com", "paypal.me"],
        ["amazon"] = ["amazon.com", "amazon.com.tr", "aws.amazon.com", "amazon.de", "amazon.co.uk"],
        ["netflix"] = ["netflix.com", "netflixstudios.com", "nflxext.com"],
        ["instagram"] = ["instagram.com"],
        ["whatsapp"] = ["whatsapp.com", "whatsapp.net", "wa.me"],
        ["facebook"] = ["facebook.com", "fb.com", "fb.me"],
        ["twitter"] = ["twitter.com", "x.com", "t.co"],
        ["linkedin"] = ["linkedin.com", "lnkd.in"],
        ["github"] = ["github.com", "github.io", "githubusercontent.com"],
        ["dropbox"] = ["dropbox.com"],
        ["binance"] = ["binance.com", "binance.tr"],
        ["steampowered"] = ["steampowered.com"],
        ["steamcommunity"] = ["steamcommunity.com"],
        ["yahoo"] = ["yahoo.com"],
        ["spotify"] = ["spotify.com", "spotify.link"],
        ["telegram"] = ["telegram.org", "t.me"],
        ["wikipedia"] = ["wikipedia.org"],
        ["openai"] = ["openai.com", "chatgpt.com"],
        // Türkiye kamu
        ["edevlet"] = ["turkiye.gov.tr"],
        ["turkiye"] = ["turkiye.gov.tr"],
        ["sgk"] = ["sgk.gov.tr"],
        ["mhrs"] = ["mhrs.gov.tr"],
        ["ptt"] = ["ptt.gov.tr", "pttem.com", "pttbank.gov.tr"],
        ["pttavm"] = ["pttavm.com"],
        // Türkiye bankalar
        ["garanti"] = ["garantibbva.com.tr", "garanti.com.tr", "garantiemeklilik.com.tr", "garantibbvayatirim.com.tr"],
        ["garantibbva"] = ["garantibbva.com.tr"],
        ["ziraat"] = ["ziraatbank.com.tr", "ziraat.com.tr", "ziraatkatilim.com.tr", "ziraatyatirim.com.tr", "ziraatemeklilik.com.tr"],
        ["ziraatbank"] = ["ziraatbank.com.tr"],
        ["isbank"] = ["isbank.com.tr", "isbankasi.com.tr"],
        ["akbank"] = ["akbank.com", "akbank.com.tr"],
        ["yapikredi"] = ["yapikredi.com.tr"],
        ["halkbank"] = ["halkbank.com.tr"],
        ["vakifbank"] = ["vakifbank.com.tr"],
        ["denizbank"] = ["denizbank.com"],
        ["enpara"] = ["enpara.com"],
        ["qnbfinansbank"] = ["qnbfinansbank.com", "qnb.com.tr"],
        ["papara"] = ["papara.com"],
        // Türkiye e-ticaret / kargo / operatör
        ["turkcell"] = ["turkcell.com.tr"],
        ["vodafone"] = ["vodafone.com.tr", "vodafone.com"],
        ["turktelekom"] = ["turktelekom.com.tr"],
        ["trendyol"] = ["trendyol.com", "trendyolexpress.com"],
        ["hepsiburada"] = ["hepsiburada.com"],
        ["sahibinden"] = ["sahibinden.com"],
        ["yemeksepeti"] = ["yemeksepeti.com"],
        ["getir"] = ["getir.com"],
        ["araskargo"] = ["araskargo.com.tr"],
        ["yurtici"] = ["yurticikargo.com"],
        ["yurticikargo"] = ["yurticikargo.com"],
        ["mngkargo"] = ["mngkargo.com.tr"],
        ["thy"] = ["thy.com", "turkishairlines.com"],
        ["turkishairlines"] = ["turkishairlines.com", "thy.com"],
        // Dünyada oltalamada en sık taklit edilen markalar (gerçek oltalama listelerinden)
        ["dhl"] = ["dhl.com", "dhl.de", "dhl.com.tr", "dhlparcel.nl", "dhl.co.uk", "dhlecommerce.com", "deutschepost.de"],
        ["usps"] = ["usps.com", "usps.gov"],
        ["fedex"] = ["fedex.com"],
        ["royalmail"] = ["royalmail.com", "royalmail.co.uk"],
        ["auspost"] = ["auspost.com.au"],
        ["canadapost"] = ["canadapost.ca", "canadapost-postescanada.ca"],
        ["correos"] = ["correos.es", "correos.com"],
        ["laposte"] = ["laposte.fr", "laposte.net"],
        ["evri"] = ["evri.com"],
        ["chase"] = ["chase.com", "jpmorganchase.com", "jpmorgan.com"],
        ["wellsfargo"] = ["wellsfargo.com"],
        ["bankofamerica"] = ["bankofamerica.com", "bofa.com"],
        ["citibank"] = ["citibank.com", "citi.com"],
        ["hsbc"] = ["hsbc.com", "hsbc.co.uk", "hsbc.com.tr"],
        ["santander"] = ["santander.com", "santander.co.uk", "santander.com.br", "santander.es", "santander.de"],
        ["barclays"] = ["barclays.co.uk", "barclays.com"],
        ["natwest"] = ["natwest.com"],
        ["lloyds"] = ["lloydsbank.com", "lloydsbank.co.uk", "lloydsbankinggroup.com"],
        ["cibc"] = ["cibc.com"],
        ["scotiabank"] = ["scotiabank.com"],
        ["desjardins"] = ["desjardins.com"],
        ["interac"] = ["interac.ca"],
        ["bradesco"] = ["bradesco.com.br"],
        ["itau"] = ["itau.com.br"],
        ["caixa"] = ["caixa.gov.br", "caixabank.es", "caixabank.com"],
        ["nubank"] = ["nubank.com.br", "nu.com.mx"],
        ["bbva"] = ["bbva.com", "bbva.es", "bbva.mx", "garantibbva.com.tr"],
        ["sparkasse"] = ["sparkasse.de"],
        ["commbank"] = ["commbank.com.au"],
        ["westpac"] = ["westpac.com.au"],
        ["americanexpress"] = ["americanexpress.com", "aexp.com"],
        ["mastercard"] = ["mastercard.com", "mastercard.com.tr"],
        ["venmo"] = ["venmo.com"],
        ["cashapp"] = ["cash.app", "cashapp.com"],
        ["zelle"] = ["zellepay.com"],
        ["coinbase"] = ["coinbase.com"],
        ["metamask"] = ["metamask.io"],
        ["trustwallet"] = ["trustwallet.com"],
        ["kraken"] = ["kraken.com"],
        ["opensea"] = ["opensea.io"],
        ["walletconnect"] = ["walletconnect.com", "walletconnect.org", "reown.com"],
        ["uniswap"] = ["uniswap.org", "app.uniswap.org"],
        ["pancakeswap"] = ["pancakeswap.finance"],
        ["outlook"] = ["outlook.com", "live.com", "office.com", "microsoft.com", "office365.com"],
        ["onedrive"] = ["onedrive.com", "live.com", "microsoft.com"],
        ["sharepoint"] = ["sharepoint.com", "microsoft.com"],
        ["adobe"] = ["adobe.com", "adobe.io", "adobelogin.com"],
        ["docusign"] = ["docusign.com", "docusign.net"],
        ["wetransfer"] = ["wetransfer.com", "we.tl"],
        ["ebay"] = ["ebay.com", "ebay.co.uk", "ebay.de"],
        ["alibaba"] = ["alibaba.com"],
        ["aliexpress"] = ["aliexpress.com", "aliexpress.us"],
        ["mercadolibre"] = ["mercadolibre.com", "mercadolibre.com.ar", "mercadolibre.com.mx"],
        ["mercadopago"] = ["mercadopago.com", "mercadopago.com.ar", "mercadopago.com.br"],
        ["verizon"] = ["verizon.com", "verizonwireless.com"],
        ["tmobile"] = ["t-mobile.com"],
        ["xfinity"] = ["xfinity.com", "comcast.net"],
        ["roblox"] = ["roblox.com"],
        ["tiktok"] = ["tiktok.com"],
        ["snapchat"] = ["snapchat.com"],
        ["irs"] = ["irs.gov"],
        ["hmrc"] = ["gov.uk"],
        ["ameli"] = ["ameli.fr"],
        ["swisscom"] = ["swisscom.ch"],
        ["postnl"] = ["postnl.nl"],
        ["bpost"] = ["bpost.be"],
        ["poste"] = ["poste.it", "posteitaliane.it"],
        ["posteitaliane"] = ["poste.it", "posteitaliane.it"],
        ["aol"] = ["aol.com"],
        ["att"] = ["att.com", "att.net"]
    };

    /// <summary>
    /// Herkesin ücretsiz alt alan adı / sayfa açabildiği barındırma platformları. Bu platformlarda
    /// "kayıtlı alan adı" platformun kendisi değil, altındaki kullanıcı etiketidir (ör. paypal-giris.appspot.com).
    /// </summary>
    private static readonly string[] FreeHostingSuffixes =
    [
        "appspot.com", "firebaseapp.com", "web.app", "github.io", "gitlab.io", "netlify.app", "vercel.app",
        "pages.dev", "workers.dev", "r2.dev", "herokuapp.com", "glitch.me", "repl.co", "replit.app", "replit.dev",
        "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "blogspot.com", "wordpress.com",
        "wixsite.com", "weebly.com", "000webhostapp.com", "azurewebsites.net", "cloudapp.azure.com", "onrender.com", "fly.dev", "surge.sh",
        "square.site", "godaddysites.com", "webflow.io", "framer.website", "framer.app", "translate.goog",
        "storage.googleapis.com", "firebasestorage.googleapis.com", "s3.amazonaws.com", "blob.core.windows.net",
        "ipfs.io", "dweb.link", "carrd.co", "mystrikingly.com", "jimdosite.com", "site123.me",
        "weeblysite.com", "wixstudio.io", "ewp.live", "cf-ipfs.com", "w3s.link", "nftstorage.link", "ipfs.w3s.link",
        "fleek.co", "on.fleek.co", "4everland.app", "pythonanywhere.com", "duckdns.org", "ddns.net", "hopto.org",
        "zapto.org", "no-ip.org", "github.dev", "codesandbox.io", "csb.app", "backendless.app", "webcindario.com",
        "yolasite.com", "mobirisesite.com", "notion.site", "gitbook.io", "my.canva.site", "canva.site", "ukit.me",
        "webnode.page", "zohosites.com", "tiiny.site", "wcomhost.com", "000webhost.com", "byethost.com",
        "freewebhostmost.com", "infinityfreeapp.com", "rf.gd", "epizy.com", "great-site.net", "lovable.app",
        "bolt.host", "temp.swtest.ru", "myftp.org", "servehttp.com", "sytes.net", "teachable.com", "typedream.app",
        "softr.app", "bubbleapps.io", "glide.page", "adalo.com", "squarespace.com", "editorx.io", "webflow.com",
        "firebaseio.com", "cloudfront.net", "amplifyapp.com", "b-cdn.net", "kinsta.cloud", "wpengine.com",
        "pantheonsite.io", "deno.dev", "vercel.dev", "render.com", "railway.app", "up.railway.app", "koyeb.app",
        "cyclic.app", "adaptable.app", "qoddiapp.com", "wix.com", "jotform.com", "formstack.com", "typeform.com",
        "hubspotpagebuilder.com", "hs-sites.com", "mailchimpsites.com", "mailchi.mp"
    ];

    /// <summary>Yol (path) tabanlı ücretsiz içerik platformları: host resmi olsa da içerik herkese açıktır.</summary>
    private static readonly (string Host, string PathPrefix)[] PathBasedFreeHosting =
    [
        ("sites.google.com", "/"),
        ("docs.google.com", "/forms"),
        ("forms.gle", "/"),
        ("forms.office.com", "/"),
        // Microsoft 365 uygulamalarının yeni resmi alan adı (learn.microsoft.com: cloud-microsoft-domain).
        ("forms.cloud.microsoft", "/"),
        ("storage.googleapis.com", "/"),
        ("www.surveymonkey.com", "/r/"),
        ("tr.surveymonkey.com", "/r/")
    ];

    /// <summary>
    /// Host'un ücretsiz barındırma platformuna ait olup olmadığını döndürür.
    /// </summary>
    public static bool TryGetFreeHostingPlatform(string? host, string? path, out string platform)
    {
        platform = string.Empty;
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var suffix in FreeHostingSuffixes)
        {
            if (normalized == suffix || normalized.EndsWith("." + suffix, StringComparison.Ordinal))
            {
                platform = suffix;
                return true;
            }
        }

        var p = string.IsNullOrEmpty(path) ? "/" : path;
        foreach (var (h, prefix) in PathBasedFreeHosting)
        {
            if (normalized == h && p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                platform = h + (prefix == "/" ? string.Empty : prefix);
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Bilinen bir form servisi mi (Google, Microsoft, Typeform...)? Adres şirketin resmi adresidir ve uzun, karışık form kimliğini servis
    /// kendisi üretir; formu ise herkes hazırlayabilir.
    /// </summary>
    public static bool TryGetFormService(string? host, string? path, out string service)
    {
        service = TryGetFreeHostingPlatform(host, path, out var platform)
            ? platform switch
            {
                "forms.office.com" or "forms.cloud.microsoft" => "Microsoft Forms",
                "docs.google.com/forms" or "forms.gle" => "Google Forms",
                "typeform.com" => "Typeform",
                "jotform.com" => "Jotform",
                "www.surveymonkey.com/r/" or "tr.surveymonkey.com/r/" => "SurveyMonkey",
                _ => string.Empty
            }
            : string.Empty;
        return service.Length > 0;
    }

    /// <summary>İki adres de aynı kurumun resmi adresi mi (ör. forms.office.com ve forms.cloud.microsoft)?</summary>
    public static bool AreSameOwner(string firstHost, string secondHost) =>
        BrandOfficialDomains.Keys.Any(b => IsOfficialDomainForBrand(firstHost, b) && IsOfficialDomainForBrand(secondHost, b)) ||
        (IsMeta(firstHost) && IsMeta(secondHost));

    private static bool IsMeta(string host) =>
        new[] { "facebook", "instagram", "whatsapp" }.Any(b => IsOfficialDomainForBrand(host, b));

    /// <summary>
    /// Kişisel blog platformları: gerçek veride büyük çoğunluğu meşru. Yalnızca kullanıcı etiketi marka adı
    /// veya hassas işlem kelimesi içerdiğinde (ör. paypal-giris.blogspot.com) işaretlenir.
    /// </summary>
    private static readonly HashSet<string> BlogPlatforms = new(StringComparer.OrdinalIgnoreCase)
    {
        "blogspot.com", "wordpress.com", "medium.com", "tumblr.com", "livejournal.com", "substack.com"
    };

    private static readonly string[] SensitiveLabelWords =
    [
        "login", "signin", "verify", "secure", "account", "update", "confirm", "bank", "wallet", "password",
        "support", "billing", "payment", "giris", "dogrula", "hesap", "odeme", "kargo", "iade", "destek"
    ];

    private static bool HostLabelLooksSensitive(string host, string platform)
    {
        var label = host.Length > platform.Length ? host[..^(platform.Length + 1)] : host;
        if (SensitiveLabelWords.Any(w => label.Contains(w, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        var cleaned = NormalizeLeetSpeak(label.Replace("-", string.Empty).Replace(".", string.Empty));
        return BrandOfficialDomains.Keys.Any(b => b.Length >= 5 && !ExactTokenOnlyBrands.Contains(b) && cleaned.Contains(b, StringComparison.Ordinal)) ||
               label.Split('-', '.').Any(t => BrandOfficialDomains.ContainsKey(NormalizeLeetSpeak(t)));
    }

    private static string? GetFreeHostingSuffix(string normalizedHost) =>
        FreeHostingSuffixes.FirstOrDefault(sfx => normalizedHost.EndsWith("." + sfx, StringComparison.Ordinal));

    /// <summary>
    /// Bir markaya harf olarak benzeyen ancak meşru olduğu bilinen bağımsız alan adları (yanlış pozitif istisnaları).
    /// </summary>
    private static readonly HashSet<string> KnownLegitimateLookalikes = new(StringComparer.OrdinalIgnoreCase)
    {
        "paypay.ne.jp", "goggle.com", "amazonas.gov.br", "applied.com"
    };

    /// <summary>
    /// Yaygın ve gerçek üst düzey alan adları. Yalnızca "harf hatalı TLD" (ör. .coms, .con) tespitinde
    /// bir adayın gerçekte geçerli bir uzantı olup olmadığını ayırt etmek için kullanılır.
    /// </summary>
    private static readonly HashSet<string> KnownValidTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "io", "co", "me", "tv", "ai", "app", "dev",
        "tr", "uk", "de", "fr", "it", "es", "nl", "be", "ch", "at", "us", "ca", "au", "jp", "cn", "ru", "in", "br",
        "cm", "om", "cc", "ws", "nu", "ng", "ne", "no", "mo", "ma", "mg", "mk", "mn", "ms", "mt", "mu", "mv", "mw",
        "mx", "my", "mz", "na", "nc", "nf", "ni", "np", "nr", "nz", "eu", "asia", "pro", "name", "mobi", "jobs",
        "org", "ong", "ngo", "one", "online", "site", "store", "shop", "tech", "xyz", "top", "club", "vip", "icu",
        "cam", "cfd", "sbs", "buzz", "rest", "work", "zip", "mov", "loan", "click", "link", "live", "news", "blog",
        "cloud", "page", "art", "global", "world", "today", "com.tr", "gov.tr", "edu.tr", "org.tr", "net.tr",
        "coop", "aero", "museum", "travel", "cat", "tel", "post", "gal", "moe", "law", "bank", "insure", "orange",
        "comcast", "comsec", "commbank", "community", "company", "computer", "construction", "contact", "codes",
        "coffee", "college", "network", "netbank", "netflix", "organic", "education", "government", "gives", "golf",
        "new", "now", "bid", "bio", "box", "inc", "ink", "ing", "eco", "eus", "gop", "fox", "wed", "win", "web",
        "mom", "gmbh", "ltd", "llc", "srl", "sa", "se", "fi", "dk", "pl", "cz", "gr", "ro", "hu", "pt", "ie", "il",
        "ir", "iq", "az", "kz", "ua", "by", "ge", "am", "kr", "tw", "hk", "sg", "th", "vn", "id", "ph", "pk", "bd",
        "za", "eg", "ae", "sa", "qa", "kw", "bh", "jo", "lb", "cy", "ly", "tn", "dz", "ar", "cl", "pe", "ve", "uy",
        "to", "tk", "ml", "ga", "cf", "gq", "ly", "gg", "im", "is", "li", "lu", "lv", "lt", "ee", "si", "sk", "hr",
        "rs", "ba", "bg", "md", "al", "me", "fm", "am", "sh", "ac", "io", "ly", "so", "st", "sx", "vc", "ag", "gs"
    };

    /// <summary>
    /// Kısa veya genel anlamı olan marka adları: alt dize (Contains) eşleşmesi yanlış pozitif ürettiği için
    /// yalnızca tam belirteç (token) eşleşmesiyle kontrol edilir (ör. "turkiyefinans" meşru, "turkiye-iade" şüpheli).
    /// </summary>
    private static readonly HashSet<string> ExactTokenOnlyBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "turkiye", "getir", "yahoo", "apple", "thy", "ptt", "sgk", "mhrs", "steam", "gmail",
        "chase", "ledger", "visa", "orange", "office", "poste", "caixa", "itau", "evri", "zelle", "kraken",
        "blockchain", "discord", "interac", "correos", "irs", "hmrc", "aol", "att", "dhl", "usps", "fedex",
        "hsbc", "cibc", "bbva", "ameli", "bpost", "webmail", "outlook", "adobe", "lloyds", "verizon", "roblox"
    };

    /// <summary>
    /// Sıradan kelimelere çok benzeyen marka adları: harf hatası kontrolüne alınmaz (ör. "correo", "officer", "floyds").
    /// </summary>
    private static readonly HashSet<string> TyposquatExcludedBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "lloyds", "correos", "laposte", "postnl", "tiktok", "roblox", "nubank", "verizon", "outlook", "alibaba",
        "opensea", "kraken", "poste", "cashapp", "adobe", "swisscom", "westpac", "bradesco", "uniswap", "interac",
        "auspost", "chase", "santander", "barclays", "natwest", "onedrive", "xfinity", "tmobile", "snapchat"
    };

    /// <summary>Bir markaya bir harf uzaklıkta olsa da tek başına taklit sayılmayan sıradan kelimeler ("cloud" ve "icloud").</summary>
    private static readonly HashSet<string> OrdinaryWords = new(StringComparer.OrdinalIgnoreCase) 
    {
        "cloud", "ecloud", "email", "mobile", "finance", "telegraph", "telegraf", "openapi",
        "ibank", "homebank", "postal"
    };

    /// <summary>
    /// Yalnızca kurumlara belgeyle verilen uzantılar (kamu, üniversite, belediye, okul, emniyet, ordu).
    /// Herkes alamadığı için bu adreslerde marka taklidi aranmaz ve adres kalıbı modeli kullanılmaz.
    /// </summary>
    private static readonly string[] InstitutionSuffixes =
        [".gov.tr", ".edu.tr", ".bel.tr", ".k12.tr", ".pol.tr", ".tsk.tr"];

    /// <summary>
    /// QR kodlarda sık görülen, kime ait olduğu bilinen hizmetler. Adres kalıbı modeli bunların kısa veya uzun
    /// kimlikli bağlantılarını zararlı sanabildiği için karar kurallara bırakılır. Kara liste denetimi aynen sürer.
    /// </summary>
    private static readonly HashSet<string> WellKnownServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "zoom.us", "discord.com", "discord.gg", "pinterest.com", "biletix.com", "passo.com.tr", "ups.com", "uber.com",
        "booking.com", "airbnb.com", "figma.com", "menti.com", "kahoot.it", "eventbrite.com", "stackoverflow.com",
        "wikimedia.org", "telegraph.co.uk", "icicibank.com", "mercadolivre.com.br", "correios.com.br",
        "enerjisa.com.tr", "epson.com.tr", "hp.com", "canon.com.tr", "samsung.com", "obilet.com", "enuygun.com",
        "kizilay.org.tr", "ispark.istanbul", "istanbulkart.istanbul", "ibb.istanbul", "metro.istanbul", "iett.istanbul",
        "ty.gl", "amzn.to", "amzn.eu"
    };

    /// <summary>Uzantısı yalnızca kurumlara verilen bir adres mi (ör. yildiz.edu.tr, gib.gov.tr)?</summary>
    public static bool IsInstitutionDomain(string? host) =>
        !string.IsNullOrWhiteSpace(host) &&
        InstitutionSuffixes.Any(s => host.Trim().TrimEnd('.').EndsWith(s, StringComparison.OrdinalIgnoreCase));

    /// <summary>Sahibi bilinen adres mi: resmi marka, kurum uzantısı veya yaygın hizmet.</summary>
    public static bool IsKnownOwner(string? host) =>
        !string.IsNullOrWhiteSpace(host) &&
        (IsOfficialBrandDomain(host) || IsInstitutionDomain(host) || WellKnownServices.Contains(GetRegistrableDomain(host)));

    /// <summary>
    /// Büyük küresel markaların ülke uzantılı resmi siteleri (ör. amazon.eg, yahoo.co.jp, google.de) için
    /// marka adı ile birebir aynı kayıtlı etiket + ülke uzantısı resmi kabul edilir. Kötüye kullanımı yaygın
    /// ücretsiz ülke uzantıları bu istisnanın dışındadır.
    /// </summary>
    private static readonly HashSet<string> CcTldExceptionBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "google", "youtube", "apple", "microsoft", "amazon", "netflix", "facebook", "instagram", "yahoo", "linkedin",
        "ebay", "paypal", "spotify", "dhl", "santander", "hsbc", "bbva", "mercadolibre", "mercadopago", "aliexpress",
        "samsung", "wikipedia", "vodafone", "tiktok", "booking", "adobe", "twitter", "whatsapp", "bing", "msn"
    };

    private static readonly HashSet<string> AbusedCcTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "tk", "ml", "ga", "cf", "gq", "cc", "ws", "su", "pw", "to", "ly", "cm", "st", "nu"
    };

    /// <summary>
    /// "amazon.eg", "yahoo.co.jp" gibi: kayıtlı etiket bir küresel markayla birebir aynı ve uzantı bir ülke uzantısı mı?
    /// </summary>
    internal static bool IsBrandCountryDomain(string host, out string brand)
    {
        brand = string.Empty;
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (GetFreeHostingSuffix(normalized) is not null)
        {
            return false;
        }

        var registrable = GetRegistrableDomain(normalized);
        var parts = registrable.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return false;
        }

        var label = parts[0];
        var suffixLabels = parts.Skip(1).ToArray();
        var cc = suffixLabels[^1];
        if (cc.Length != 2 || AbusedCcTlds.Contains(cc))
        {
            return false;
        }

        // "co.jp", "com.mx" gibi iki seviyeli ülke uzantılarına da izin ver (ilk seviye: co/com/com/ne/or).
        if (suffixLabels.Length == 2 && suffixLabels[0] is not ("co" or "com" or "ne" or "or" or "org" or "net"))
        {
            return false;
        }

        if (suffixLabels.Length > 2)
        {
            return false;
        }

        if (CcTldExceptionBrands.Contains(label))
        {
            brand = label;
            return true;
        }

        return false;
    }

    /// <summary>
    /// Alt alan adına gömülü sahte uzantı: "usps.com-parcel.vip", "paypal.com.guvenlik-kontrol.xyz" gibi.
    /// Saldırgan adresin başını gerçek bir alan adı gibi gösterip asıl alan adını sona saklar.
    /// </summary>
    public static bool TryDetectEmbeddedTld(string host, out string fakeDomain)
    {
        fakeDomain = string.Empty;
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(normalized.Trim('[', ']'), out _) || IsOfficialBrandDomain(normalized))
        {
            return false;
        }

        var registrable = GetRegistrableDomain(normalized);
        var labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var registrableLabelCount = registrable.Split('.', StringSplitOptions.RemoveEmptyEntries).Length;

        // 1) "usps.com-parcelyjrrc.vip": bir etiket "com-", "net-", "org-" ile başlıyor ve öncesinde bir etiket var.
        for (var i = 1; i < labels.Length; i++)
        {
            var l = labels[i];
            if ((l.StartsWith("com-", StringComparison.Ordinal) || l.StartsWith("net-", StringComparison.Ordinal) ||
                 l.StartsWith("org-", StringComparison.Ordinal) || l.StartsWith("gov-", StringComparison.Ordinal)) &&
                labels[i - 1].Length >= 3)
            {
                fakeDomain = $"{labels[i - 1]}.{l[..3]}";
                return true;
            }
        }

        // 2) "paypal.com.guvenlik.xyz": alt alan adı kısmında "marka.com" şeklinde tam bir alan adı var.
        var subLabels = labels.Take(Math.Max(0, labels.Length - registrableLabelCount)).ToArray();
        for (var i = 1; i < subLabels.Length; i++)
        {
            if (subLabels[i] is "com" or "net" or "org" or "gov" && subLabels[i - 1].Length >= 3 &&
                BrandOfficialDomains.ContainsKey(NormalizeLeetSpeak(subLabels[i - 1])))
            {
                fakeDomain = $"{subLabels[i - 1]}.{subLabels[i]}";
                return true;
            }
        }

        // 3) "yildiz.edu.tr.giris-yap.com": başta sahibi bilinen tam bir adres var ama asıl alan adı başkasının.
        if (!IsKnownOwner(normalized))
        {
            for (var length = 2; length <= subLabels.Length; length++)
            {
                var candidate = string.Join('.', subLabels.Take(length));
                if (IsKnownOwner(candidate))
                {
                    fakeDomain = candidate;
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Harf hatası (typosquat) karşılaştırmasına girecek en kısa marka uzunluğu (kısa adlar yanlış pozitif üretir).</summary>
    private const int MinTyposquatBrandLength = 6;

    /// <summary>Taklit edilmesi en olası yaygın uzantılar (TLD typo kontrolünün referans kümesi).</summary>
    private static readonly string[] CommonTlds = ["com", "org", "net", "edu", "gov", "info", "biz"];

    /// <summary>
    /// Alan adı düzeyindeki doğrulanmış bulguları toplar; skor kararı vermez.
    /// </summary>
    public IReadOnlyList<TechnicalFinding> Analyze(ParsedPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.PayloadType != PayloadType.Url || string.IsNullOrWhiteSpace(payload.Host))
        {
            return [];
        }

        var host = payload.Host.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(host.Trim('[', ']'), out _))
        {
            return [];
        }

        var idnHost = payload.Metadata.TryGetValue("idnHost", out var rawIdn) && !string.IsNullOrWhiteSpace(rawIdn)
            ? rawIdn.Trim().TrimEnd('.').ToLowerInvariant()
            : host;

        var findings = new List<TechnicalFinding>();

        if (HasPunycodeOrNonAscii(host, idnHost))
        {
            var observed = string.Equals(host, idnHost, StringComparison.OrdinalIgnoreCase)
                ? host
                : $"{host} ({idnHost})";

            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainPunycodeIdn,
                FindingCategory.Domain,
                observed,
                nameof(DomainAnalyzer)));
        }

        var tld = GetTopLevelDomain(idnHost);
        if (!string.IsNullOrEmpty(tld) && SuspiciousTlds.Contains(tld))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainSuspiciousTld,
                FindingCategory.Domain,
                $".{tld}",
                nameof(DomainAnalyzer)));
        }

        if (!IsKnownOwner(idnHost) && TryDetectBrandImpersonation(idnHost, out var matchedBrand))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainBrandImpersonation,
                FindingCategory.Domain,
                $"{matchedBrand} -> {idnHost}",
                nameof(DomainAnalyzer),
                new Dictionary<string, string> { ["brand"] = matchedBrand }));
        }

        if (!IsKnownOwner(idnHost) && TryDetectTyposquatting(idnHost, out var typoBrand, out var typoLabel, out var typoMethod))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainTyposquatting,
                FindingCategory.Domain,
                $"'{typoLabel}' ≈ '{typoBrand}' ({typoMethod}; resmi: {string.Join(", ", BrandOfficialDomains[typoBrand].Take(2))})",
                nameof(DomainAnalyzer),
                new Dictionary<string, string> { ["brand"] = typoBrand, ["label"] = typoLabel, ["method"] = typoMethod }));
        }

        if (TryDetectTldTypo(idnHost, out var badTld, out var intendedTld))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainTldTypo,
                FindingCategory.Domain,
                $".{badTld} (muhtemel taklit: .{intendedTld})",
                nameof(DomainAnalyzer),
                new Dictionary<string, string> { ["tld"] = badTld, ["intended"] = intendedTld }));
        }

        if (TryDetectEmbeddedTld(idnHost, out var fakeDomain))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainEmbeddedTld,
                FindingCategory.Domain,
                $"'{fakeDomain}' adresin başında, asıl alan adı: {GetRegistrableDomain(idnHost)}",
                nameof(DomainAnalyzer),
                new Dictionary<string, string> { ["fake"] = fakeDomain, ["real"] = GetRegistrableDomain(idnHost) }));
        }

        if (TryGetFreeHostingPlatform(idnHost, payload.Path, out var platform) &&
            (!BlogPlatforms.Contains(platform) || HostLabelLooksSensitive(idnHost, platform)))
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainFreeHosting,
                FindingCategory.Domain,
                idnHost == platform || platform.StartsWith(idnHost, StringComparison.Ordinal) ? platform : $"{platform} ({idnHost})",
                nameof(DomainAnalyzer),
                TryGetFormService(idnHost, payload.Path, out var formService)
                    ? new Dictionary<string, string> { ["platform"] = platform, ["formService"] = formService }
                    : new Dictionary<string, string> { ["platform"] = platform }));
        }

        var hyphenCount = host.Count(c => c == '-');
        if (hyphenCount >= 3)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainExcessiveHyphens,
                FindingCategory.Domain,
                $"{hyphenCount} tire ({host})",
                nameof(DomainAnalyzer)));
        }

        var nonDotChars = host.Count(c => c != '.');
        var digitCount = host.Count(char.IsDigit);
        if (nonDotChars > 0 && digitCount >= 4 && (double)digitCount / nonDotChars >= 0.40)
        {
            findings.Add(TechnicalFinding.CreateVerified(
                FindingCodes.DomainNumericHeavy,
                FindingCategory.Domain,
                $"{digitCount}/{nonDotChars} rakam ({host})",
                nameof(DomainAnalyzer)));
        }

        return findings;
    }

    internal static string GetRegistrableDomain(string host)
    {
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();

        // Ücretsiz barındırma platformlarında kullanıcı etiketi + platform bir "site" sayılır.
        var hostingSuffix = GetFreeHostingSuffix(normalized);
        if (hostingSuffix is not null)
        {
            var prefix = normalized[..^(hostingSuffix.Length + 1)];
            var userLabel = prefix.Split('.', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
            return string.IsNullOrEmpty(userLabel) ? hostingSuffix : $"{userLabel}.{hostingSuffix}";
        }

        var labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length <= 2)
        {
            return normalized;
        }

        var lastTwo = $"{labels[^2]}.{labels[^1]}";
        if (TwoLevelCcTldSuffixes.Contains(lastTwo) && labels.Length >= 3)
        {
            return $"{labels[^3]}.{lastTwo}";
        }

        return lastTwo;
    }

    internal static int CountSubdomains(string host)
    {
        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (normalized.StartsWith("www.", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        var registrable = GetRegistrableDomain(normalized);
        if (normalized.Length <= registrable.Length)
        {
            return 0;
        }

        var prefix = normalized[..^registrable.Length].TrimEnd('.');
        if (string.IsNullOrEmpty(prefix))
        {
            return 0;
        }

        return prefix.Split('.', StringSplitOptions.RemoveEmptyEntries).Length;
    }

    /// <summary>Latin harflerine görsel olarak çok benzeyen Kiril / Yunan karakterleri (homograf saldırısı).</summary>
    private const string LatinConfusables = "аеорсухіјѕԁɡӏкмнтвапѵԝѡьаοαρτυνκιεχβνγ";

    private static bool HasPunycodeOrNonAscii(string host, string idnHost)
    {
        // Yalnızca Latin harflerini taklit edebilecek karakterler (homograf) şüphelidir. Japonca, Çince, Arapça gibi
        // tamamen yerel alfabeyle yazılmış meşru alan adları (ör. xn--...com) işaretlenmez.
        string unicodeHost;
        try
        {
            unicodeHost = new System.Globalization.IdnMapping().GetUnicode(host.Any(c => c > 127) ? new System.Globalization.IdnMapping().GetAscii(host) : host);
        }
        catch (ArgumentException)
        {
            return host.Any(c => c > 127) || host.Contains("xn--", StringComparison.OrdinalIgnoreCase);
        }

        foreach (var label in unicodeHost.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!label.Any(c => c > 127))
            {
                continue;
            }

            var hasAsciiLetter = label.Any(c => c < 128 && char.IsLetter(c));
            var hasConfusable = label.Any(c => LatinConfusables.Contains(c));
            var allLatinLike = label.All(c => c < 128 || LatinConfusables.Contains(c) || IsLatinWithDiacritic(c));

            // Karışık alfabe (Latin + Kiril/Yunan) ya da tamamen Latin görünümlü etiket: homograf şüphesi.
            if ((hasAsciiLetter && hasConfusable) || (hasConfusable && allLatinLike))
            {
                return true;
            }

            // Aksanlı harfle yazılmış marka (ör. pаypal yerine paypäl): aksanlar kaldırınca markaya eşitse.
            var stripped = RemoveDiacritics(label);
            if (BrandOfficialDomains.ContainsKey(stripped) && !string.Equals(stripped, label, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsLatinWithDiacritic(char c) => c is >= '\u00C0' and <= '\u024F';

    private static string RemoveDiacritics(string text)
    {
        var normalized = text.Normalize(System.Text.NormalizationForm.FormD);
        var sb = new System.Text.StringBuilder(normalized.Length);
        foreach (var ch in normalized)
        {
            if (System.Globalization.CharUnicodeInfo.GetUnicodeCategory(ch) != System.Globalization.UnicodeCategory.NonSpacingMark)
            {
                sb.Append(ch switch { 'ı' => 'i', _ => ch });
            }
        }

        return sb.ToString().Normalize(System.Text.NormalizationForm.FormC);
    }

    private static string? GetTopLevelDomain(string host)
    {
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return labels.Length >= 2 ? labels[^1] : null;
    }

    private static bool TryDetectBrandImpersonation(string host, out string matchedBrand)
    {
        var registrable = GetRegistrableDomain(host);
        // "ad.github.io" adresinde github platformun kendi adıdır; yalnızca kullanıcının seçtiği kısma bakılır.
        if (GetFreeHostingSuffix(host) is { } platformSuffix)
        {
            host = host[..^(platformSuffix.Length + 1)];
        }

        var hostLabels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);

        foreach (var (brand, officialDomains) in BrandOfficialDomains)
        {
            if (officialDomains.Any(official =>
                    string.Equals(registrable, official, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(host, official, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var substringAllowed = !ExactTokenOnlyBrands.Contains(brand);

            if (substringAllowed && brand.Length >= 5 && host.Contains(brand, StringComparison.OrdinalIgnoreCase))
            {
                matchedBrand = brand;
                return true;
            }

            foreach (var label in hostLabels)
            {
                if (OrdinaryWords.Contains(label))
                {
                    continue;
                }

                var normalizedLabel = NormalizeLeetSpeak(label);
                if (normalizedLabel.Length >= 5 &&
                    ((substringAllowed && brand.Length >= 5 && normalizedLabel.Contains(brand, StringComparison.OrdinalIgnoreCase)) ||
                     (Math.Abs(normalizedLabel.Length - brand.Length) <= 1 &&
                      ComputeLevenshteinDistance(normalizedLabel, brand) <= 1)))
                {
                    matchedBrand = brand;
                    return true;
                }

                var subTokens = label.Split('-', StringSplitOptions.RemoveEmptyEntries);
                foreach (var subToken in subTokens)
                {
                    var normalizedToken = NormalizeLeetSpeak(subToken);
                    if (string.Equals(normalizedToken, brand, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedBrand = brand;
                        return true;
                    }

                    if (normalizedToken.Length >= 5 &&
                        Math.Abs(normalizedToken.Length - brand.Length) <= 1 &&
                        ComputeLevenshteinDistance(normalizedToken, brand) <= 1)
                    {
                        matchedBrand = brand;
                        return true;
                    }
                }
            }
        }

        matchedBrand = string.Empty;
        return false;
    }

    /// <summary>
    /// Metindeki (yol / sorgu) belirteçlerden biri bilinen bir marka adı mı? Host o markanın resmi alanıysa sayılmaz.
    /// Örn: "giris-yap.xyz/santander/login" → santander.
    /// </summary>
    public static bool TryFindBrandToken(string? text, string? host, out string brand)
    {
        brand = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var tokens = text.ToLowerInvariant().Split(BrandTokenSeparators, StringSplitOptions.RemoveEmptyEntries);
        foreach (var raw in tokens)
        {
            if (raw.Length < 3 || raw.Length > 40)
            {
                continue;
            }

            var token = NormalizeLeetSpeak(raw);
            foreach (var b in BrandOfficialDomains.Keys)
            {
                if (b.Length < 4)
                {
                    continue;
                }

                var hit = string.Equals(token, b, StringComparison.Ordinal) ||
                          (b.Length >= 6 && !ExactTokenOnlyBrands.Contains(b) && token.Contains(b, StringComparison.Ordinal));
                if (hit && (string.IsNullOrWhiteSpace(host) || !IsOfficialDomainForBrand(host, b)))
                {
                    brand = b;
                    return true;
                }
            }
        }

        return false;
    }

    private static readonly char[] BrandTokenSeparators = ['/', '?', '&', '=', '-', '_', '.', '+', '%', '#', ':', '~', ',', ';', '@', '!'];

    /// <summary>
    /// Alan adının bilinen markalardan birine ait resmi alan adı olup olmadığını döndürür.
    /// </summary>
    public static bool IsOfficialBrandDomain(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (GetFreeHostingSuffix(normalized) is not null)
        {
            // paypal-giris.github.io gibi kullanıcı siteleri, platform markaya ait olsa bile resmi değildir.
            return false;
        }

        var registrable = GetRegistrableDomain(normalized);
        if (KnownLegitimateLookalikes.Contains(registrable) || KnownLegitimateLookalikes.Contains(normalized))
        {
            return true;
        }

        if (IsBrandCountryDomain(normalized, out _))
        {
            return true;
        }

        return BrandOfficialDomains.Values.Any(list => list.Any(official =>
            string.Equals(registrable, official, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(normalized, official, StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith("." + official, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>
    /// Host'un belirtilen markanın resmi alan adlarından birine ait olup olmadığını döndürür.
    /// </summary>
    public static bool IsOfficialDomainForBrand(string host, string brand)
    {
        if (string.IsNullOrWhiteSpace(host) || !BrandOfficialDomains.TryGetValue(brand, out var officials))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (GetFreeHostingSuffix(normalized) is not null)
        {
            return false;
        }

        var registrable = GetRegistrableDomain(normalized);
        if (IsBrandCountryDomain(normalized, out var countryBrand) && string.Equals(countryBrand, brand, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return officials.Any(o =>
            string.Equals(registrable, o, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(normalized, o, StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith("." + o, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// ML özelliği için: alan adı etiketlerinin, resmi alanı olmadığı en yakın markaya benzerliği (0–1).
    /// Resmi marka alan adlarında ve tam aynı olmayan ilgisiz alanlarda düşük değer döner.
    /// </summary>
    public static float ComputeBrandLookalikeScore(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return 0f;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(normalized.Trim('[', ']'), out _) || IsOfficialBrandDomain(normalized))
        {
            return 0f;
        }

        var best = 0.0;
        foreach (var candidate in GetCandidateLabels(normalized))
        {
            var cleaned = NormalizeLeetSpeak(candidate);
            if (cleaned.Length < 4)
            {
                continue;
            }

            foreach (var brand in BrandOfficialDomains.Keys)
            {
                if (brand.Length < 5)
                {
                    continue;
                }

                double sim;
                if (string.Equals(cleaned, brand, StringComparison.Ordinal) ||
                    (!ExactTokenOnlyBrands.Contains(brand) && cleaned.Contains(brand, StringComparison.Ordinal)))
                {
                    sim = 1.0;
                }
                else
                {
                    var dist = ComputeOsaDistance(cleaned, brand);
                    sim = 1.0 - (double)dist / Math.Max(cleaned.Length, brand.Length);
                    if (cleaned.Length == brand.Length && IsScrambledVariant(cleaned, brand))
                    {
                        sim = Math.Max(sim, 0.9);
                    }
                }

                best = Math.Max(best, sim);
            }
        }

        return (float)Math.Round(best, 4);
    }

    /// <summary>
    /// Alan adı etiketlerinden biri bilinen bir markanın harf hatalı, harfleri karıştırılmış veya
    /// rakamla değiştirilmiş taklidi mi (ör. miscoroft, edevelt, gooogle, paypa1) kontrol eder.
    /// </summary>
    public static bool TryDetectTyposquatting(string host, out string matchedBrand, out string matchedLabel, out string method)
    {
        matchedBrand = string.Empty;
        matchedLabel = string.Empty;
        method = string.Empty;

        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(normalized.Trim('[', ']'), out _) || IsOfficialBrandDomain(normalized))
        {
            return false;
        }

        foreach (var rawLabel in GetCandidateLabels(normalized))
        {
            if (OrdinaryWords.Contains(rawLabel))
            {
                continue;
            }

            var leet = NormalizeLeetSpeak(rawLabel);
            foreach (var brand in BrandOfficialDomains.Keys)
            {
                if (brand.Length < MinTyposquatBrandLength || TyposquatExcludedBrands.Contains(brand) ||
                    string.Equals(rawLabel, brand, StringComparison.Ordinal))
                {
                    continue;
                }

                // 1) Rakam ikamesi: paypa1 -> paypal, g00gle -> google
                if (!string.Equals(rawLabel, leet, StringComparison.Ordinal) && string.Equals(leet, brand, StringComparison.Ordinal))
                {
                    (matchedBrand, matchedLabel, method) = (brand, rawLabel, "rakam/harf ikamesi");
                    return true;
                }

                if (Math.Abs(leet.Length - brand.Length) > 2)
                {
                    continue;
                }

                // 2) Harf ekleme / silme / değiştirme / komşu harf yer değiştirmesi
                var maxDistance = brand.Length >= 8 ? 2 : 1;
                var distance = ComputeOsaDistance(leet, brand);
                if (distance > 0 && distance <= maxDistance)
                {
                    (matchedBrand, matchedLabel, method) = (brand, rawLabel, $"{distance} harf farkı");
                    return true;
                }

                // 3) Aynı harflerin karıştırılması (miscoroft -> microsoft)
                if (leet.Length == brand.Length && IsScrambledVariant(leet, brand))
                {
                    (matchedBrand, matchedLabel, method) = (brand, rawLabel, "harfleri karıştırılmış");
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Son etiketin gerçekte var olmayan ancak yaygın bir uzantıya çok benzeyen bir TLD olup olmadığını kontrol eder
    /// (ör. .coms, .con, .cmo, .orgs, .nett).
    /// </summary>
    public static bool TryDetectTldTypo(string host, out string badTld, out string intendedTld)
    {
        badTld = string.Empty;
        intendedTld = string.Empty;

        var tld = GetTopLevelDomain(host.Trim().TrimEnd('.').ToLowerInvariant());
        if (string.IsNullOrEmpty(tld) || KnownValidTlds.Contains(tld) || KnownTlds.All.Contains(tld) || tld.StartsWith("xn--", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var common in CommonTlds)
        {
            var isNear = ComputeOsaDistance(tld, common) <= 1 ||
                         (tld.Length <= common.Length + 2 && tld.StartsWith(common, StringComparison.Ordinal)) ||
                         (tld.Length == common.Length && IsScrambledVariant(tld, common));
            if (isNear)
            {
                badTld = tld;
                intendedTld = common;
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<string> GetCandidateLabels(string host)
    {
        var registrable = GetRegistrableDomain(host);
        var registrableLabel = registrable.Split('.', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? registrable;
        var seen = new HashSet<string>(StringComparer.Ordinal);

        IEnumerable<string> Expand(string label)
        {
            yield return label;
            foreach (var token in label.Split('-', StringSplitOptions.RemoveEmptyEntries))
            {
                yield return token;
            }
        }

        foreach (var c in Expand(registrableLabel))
        {
            if (seen.Add(c))
            {
                yield return c;
            }
        }

        // Alt alan adları (ör. paypa1.secure-check.com) da taklit için kullanılabilir.
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        foreach (var label in labels.Take(Math.Max(0, labels.Length - registrable.Split('.').Length)))
        {
            if (label is "www" or "m" or "mobile")
            {
                continue;
            }

            foreach (var c in Expand(label))
            {
                if (seen.Add(c))
                {
                    yield return c;
                }
            }
        }
    }

    private static bool IsScrambledVariant(string candidate, string brand)
    {
        if (candidate.Length != brand.Length || candidate.Length < 4 || string.Equals(candidate, brand, StringComparison.Ordinal))
        {
            return false;
        }

        if (candidate[0] != brand[0])
        {
            return false;
        }

        var a = candidate.ToCharArray();
        var b = brand.ToCharArray();
        Array.Sort(a);
        Array.Sort(b);
        return a.AsSpan().SequenceEqual(b);
    }

    /// <summary>
    /// Optimal String Alignment (kısıtlı Damerau-Levenshtein) mesafesi: komşu harf yer değiştirmesini 1 sayar.
    /// </summary>
    internal static int ComputeOsaDistance(string source, string target)
    {
        var n = source.Length;
        var m = target.Length;
        if (n == 0) return m;
        if (m == 0) return n;

        var d = new int[n + 1, m + 1];
        for (var i = 0; i <= n; i++) d[i, 0] = i;
        for (var j = 0; j <= m; j++) d[0, j] = j;

        for (var i = 1; i <= n; i++)
        {
            for (var j = 1; j <= m; j++)
            {
                var cost = source[i - 1] == target[j - 1] ? 0 : 1;
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                if (i > 1 && j > 1 && source[i - 1] == target[j - 2] && source[i - 2] == target[j - 1])
                {
                    d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
                }
            }
        }

        return d[n, m];
    }

    private static string NormalizeLeetSpeak(string label)
    {
        Span<char> buffer = stackalloc char[label.Length];
        var idx = 0;

        foreach (var ch in label.ToLowerInvariant())
        {
            if (ch == '-')
            {
                continue;
            }

            buffer[idx++] = ch switch
            {
                '0' => 'o',
                '1' => 'l',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                _ => ch
            };
        }

        return new string(buffer[..idx]);
    }

    private static int ComputeLevenshteinDistance(string source, string target)
    {
        if (source.Length == 0)
        {
            return target.Length;
        }

        if (target.Length == 0)
        {
            return source.Length;
        }

        var prev = new int[target.Length + 1];
        var curr = new int[target.Length + 1];

        for (var j = 0; j <= target.Length; j++)
        {
            prev[j] = j;
        }

        for (var i = 1; i <= source.Length; i++)
        {
            curr[0] = i;
            for (var j = 1; j <= target.Length; j++)
            {
                var cost = source[i - 1] == target[j - 1] ? 0 : 1;
                curr[j] = Math.Min(
                    Math.Min(curr[j - 1] + 1, prev[j] + 1),
                    prev[j - 1] + cost);
            }

            (prev, curr) = (curr, prev);
        }

        return prev[target.Length];
    }
}
