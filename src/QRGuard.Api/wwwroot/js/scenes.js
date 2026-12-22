// QR saldırılarının görüldüğü yerler: resimli sahneler, zararsız örnek kodlar ve haber kaynakları.
// Adresler .example uzantısını ve 192.0.2.x bloğunu kullanır; ikisi de belgeler için ayrılmıştır ve hiçbir siteye açılmaz.
const NESTED_INNER = "https://www.google.com";
const FAKE_MICROSOFT = "https://microsoft-sifre-yenile.example/login";
const SIGNAL_LINK = "sgnl://linkdevice?uuid=ORNEK-GECERSIZ&pub_key=ORNEK-GECERSIZ";

export const SCENES = [
    {
        id: "otopark", place: "Arabanızın camında", title: "Sahte park borcu etiketi", color: "#ffc46b",
        payload: "https://ispark-borc-odeme.example/giris", verdict: "caution",
        see: "“Park borcunuzu 24 saat içinde ödeyin” yazan, belediye logolu bir etiket.",
        happens: "Kod, belediyenin sitesine benzeyen sahte bir ödeme sayfası açar ve kart bilgilerinizi ister.",
        tips: ["Borcunuzu etiketteki koddan değil, kurumun kendi uygulamasından sorgulayın.", "“24 saat” gibi süre baskısı görünce durun."],
        caught: "Adresteki “giriş” kelimesini hassas sayar, siteye ulaşamadığını söyler ve dikkatli olmanızı ister.",
        real: "Ekim 2023’te İstanbul’da araçlara İBB ve İSPARK logolu sahte etiketler yapıştırıldı. İSPARK, QR kodla borç ödeme uygulaması olmadığını açıkladı.",
        source: ["CNN Türk", "https://www.cnnturk.com/turkiye/ispark-tuzagi-ile-dolandiricilik-2054387"]
    },
    {
        id: "sarj", place: "Şarj istasyonunda", title: "Gerçek kodun üstüne çıkartma", color: "#8fe3c0",
        payload: "http://192.0.2.10/sarj/odeme", verdict: "danger",
        see: "İstasyonun üstünde ödeme kodu. Aslında gerçek kodun üstüne yapıştırılmış bir çıkartma.",
        happens: "Şarj firmasının sayfasına benzeyen sahte bir ödeme ekranı açılır; kartınız çalınır.",
        tips: ["Kodun kenarına dokunun: altında başka bir kod varsa okutmayın.", "Ödemeyi firmanın uygulamasından veya temassız kartla yapın."],
        caught: "Adresin bir site adı değil çıplak IP olduğunu ve bağlantının şifresiz olduğunu yakalar.",
        real: "ESET, İngiltere, Fransa ve Almanya’da şarj istasyonlarındaki kodların üstüne sahtelerinin yapıştırıldığını yazdı (Ekim 2024).",
        source: ["ESET", "https://www.eset.com/blog/en/home-topics/cybersecurity-protection/quishing-attacks-targeting-electric-car-owners-slam-on-brakes/"]
    },
    {
        id: "kafe", place: "Kafe masasında", title: "Menü yerine giriş ekranı", color: "#ffab9e",
        payload: "https://instagram-menu-kampanya.example/giris", verdict: "danger",
        see: "“Menü için okutun, Instagram ile girene tatlı bizden” yazan bir masa kartı.",
        happens: "Menü yerine sahte bir Instagram girişi açılır; yazdığınız şifre saldırgana gider.",
        tips: ["Menü görmek için şifre gerekmez. Giriş isteyen menüyü kapatın.", "Şüphelenirseniz garsondan basılı menü isteyin."],
        caught: "Adreste “instagram” geçtiğini ama sitenin Instagram’a ait olmadığını yakalar.",
        real: "Bu sahne bir canlandırmadır. Gerçek kodun üstüne sahtesini yapıştırma yöntemi otopark sayaçlarında bildirildi (Eylül 2026).",
        source: ["Dünya", "https://www.dunya.com/ekonomi/qr-kodla-odeme-yaparken-dikkat-sahte-qr-kod-nasil-anlasilir-haberi-839784"]
    },
    {
        id: "paket", place: "Kapınıza gelen pakette", title: "Sipariş etmediğiniz kargo", color: "#e9b98a",
        payload: "https://ptt-kargo-dogrula.example/odeme", verdict: "danger",
        see: "Göndereni yazmayan bir paket ve “Kimden geldiğini öğrenmek için okutun” notu.",
        happens: "Kod kişisel ve finansal bilgilerinizi ister veya telefonunuza zararlı yazılım indirtir.",
        tips: ["Sipariş etmediğiniz paketteki kodu okutmayın.", "Kargoyu, firmanın kendi sitesine takip numarasını yazarak sorgulayın."],
        caught: "Adreste “ptt” geçtiğini ama sitenin PTT’ye ait olmadığını yakalar.",
        real: "FBI, 31 Temmuz 2025’te istenmeden gönderilen paketlerdeki QR kodlara karşı uyarı yayımladı.",
        source: ["FBI", "https://www.ic3.gov/PSA/2025/PSA250731"]
    },
    {
        id: "ceza", place: "Telefonunuza gelen mesajda", title: "Sahte trafik cezası", color: "#9fc6ff",
        payload: "https://turkiye.gov.tr.ceza-odeme.example/giris", verdict: "danger",
        see: "Resmî görünen bir ceza bildirimi ve “Küçük bir ödeme için okutun” yazan bir QR görseli.",
        happens: "Sahte devlet sayfası adınızı, adresinizi ve kart bilgilerinizi toplar.",
        tips: ["Cezayı kodla değil, e-Devlet’e kendiniz girerek sorgulayın.", "Adresin sonuna bakın: “turkiye.gov.tr” başta yazıyorsa tuzaktır."],
        caught: "“turkiye.gov.tr” yazısının adresin başına süs olarak konduğunu, asıl sitenin başka olduğunu yakalar.",
        real: "Nisan 2026’da ABD’de sahte trafik cezası bildirimlerinde bağlantı yerine QR kod kullanıldığı görüldü.",
        source: ["Malwarebytes", "https://www.malwarebytes.com/blog/scams/2026/04/traffic-violation-scams-swap-links-for-qr-codes-to-steal-your-card-details"]
    },
    {
        id: "afis", place: "Duvardaki afişte", title: "“Gruba katıl” tuzağı", color: "#b9a8ff",
        payload: SIGNAL_LINK, verdict: "danger",
        see: "“Signal grubumuza katılın” yazan bir davet.",
        happens: "Gruba katılmazsınız; hesabınız saldırganın cihazına bağlanır ve yeni mesajlarınız ona da gider.",
        tips: ["Signal’de Ayarlar > Bağlı cihazlar listesine düzenli bakın.", "Kod “cihaz bağla” ekranı açarsa hemen kapatın."],
        caught: "Kodun bir site açmadığını, hesabınızı başka cihaza bağladığını söyler ve açmayı engeller.",
        real: "Google, Şubat 2025’te Rusya bağlantılı grupların bu yöntemi sahte Signal grup davetleriyle kullandığını açıkladı.",
        source: ["Google", "https://cloud.google.com/blog/topics/threat-intelligence/russia-targeting-signal-messenger"]
    },
    {
        id: "icice", place: "İş e-postanızda", title: "İç içe iki kod", color: "#ff9fc0",
        payload: FAKE_MICROSOFT, inner: NESTED_INNER, verdict: "danger",
        see: "Tek bir QR gibi duran görsel. Ortasında ikinci, küçük bir kod var.",
        happens: "Küçük kod Google’a gider ve güvenlik filtresini şaşırtır; büyük kod sahte siteyi açar.",
        tips: ["QR içinde ikinci bir QR görürseniz okutmayın.", "Şifre yenilemeyi e-postadan değil, sitenin kendisinden yapın."],
        caught: "Görüntüdeki iki kodu da okur ve farklı yerlere gittiklerini gösterir.",
        real: "Barracuda, Tycoon 2FA adlı oltalama kitinin iç içe kod kullandığını Ağustos 2025’te yazdı.",
        source: ["Barracuda", "https://blog.barracuda.com/2025/08/20/threat-spotlight-split-nested-qr-codes-quishing-attacks"],
        scan: { layout: "Nested", otherPayloads: [NESTED_INNER], reassembledFromParts: false }
    },
    {
        id: "bolunmus", place: "Şifre yenileme e-postasında", title: "İkiye bölünmüş kod", color: "#8fdcf2",
        payload: FAKE_MICROSOFT, split: true, verdict: "danger",
        see: "Ekranda tek kod gibi durur ama e-postada yan yana konmuş iki ayrı görseldir.",
        happens: "Güvenlik filtresi iki zararsız resim görür; siz okutunca sahte Microsoft girişi açılır.",
        tips: ["Beklemediğiniz “şifrenizi yenileyin” e-postasındaki kodu okutmayın.", "Kodun ortasında ince bir ek çizgisi varsa şüphelenin."],
        caught: "Parçaları birleştirip okur ve kodun neden bölündüğü konusunda uyarır.",
        real: "Barracuda, Gabagool adlı kitin sahte Microsoft e-postalarında kodu ikiye böldüğünü yazdı (Ağustos 2025).",
        source: ["Barracuda", "https://blog.barracuda.com/2025/08/20/threat-spotlight-split-nested-qr-codes-quishing-attacks"],
        scan: { layout: "Single", otherPayloads: [], reassembledFromParts: true }
    }
];

// Karşılaştırma için ek kodlar: her QR zararlı değildir.
export const EXTRA_CODES = [
    { id: "harf", title: "Harf hatalı Microsoft", payload: "https://miscoroft.example/giris", verdict: "danger", see: "“microsoft” gibi okunan ama harfleri yer değiştirmiş bir adres." },
    { id: "sifresiz", title: "Şifresiz site", payload: "http://neverssl.com", verdict: "caution", see: "Bilgileri şifrelemeden gönderen, zararsız bir deneme sitesi." },
    { id: "wifi", title: "Misafir Wi-Fi", payload: "WIFI:T:WPA;S:Misafir_Agi;P:12345678;;", verdict: "caution", see: "Bir site açmaz, telefonu Wi-Fi ağına bağlar." },
    { id: "guvenli", title: "Güvenli bağlantı", payload: "https://www.google.com/search?q=qr+guvenligi", verdict: "safe", see: "Google’da bir arama. Belirgin bir tehlike yok." }
];

function encode(text, level) {
    window.qrcode.stringToBytes = window.qrcode.stringToBytesFuncs?.["UTF-8"] || window.qrcode.stringToBytes;
    const qr = window.qrcode(0, level);
    qr.addData(text, "Byte");
    qr.make();
    return qr;
}

// Kodu x, y konumuna, verilen boyda beyaz kenarlıkla çizer; metin yalnızca modüllere dönüşür, SVG'ye yazılmaz.
function qrTile(text, x, y, size, level = "M", quiet = 2) {
    const qr = encode(text, level);
    const n = qr.getModuleCount();
    let path = "";
    for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
            if (qr.isDark(r, c)) path += `M${c} ${r}h1v1h-1z`;
        }
    }
    const unit = size / (n + quiet * 2);
    return `<rect x="${x}" y="${y}" width="${size}" height="${size}" fill="#fff"/><path transform="translate(${x + quiet * unit} ${y + quiet * unit}) scale(${unit})" d="${path}" fill="#17132b" shape-rendering="crispEdges"/>`;
}

function codeTile(scene, x, y, size, quiet) {
    if (!scene.inner) return qrTile(scene.payload, x, y, size, "M", quiet);
    // Dıştaki kod, yüksek hata düzeltme payı sayesinde ortası kapalıyken de okunur.
    const small = size * 0.27;
    return qrTile(scene.payload, x, y, size, "H", quiet) + qrTile(scene.inner, x + (size - small) / 2, y + (size - small) / 2, small, "L", 2);
}

// Büyük, okutulabilir kod. Bölünmüş kodda iki yarı ayrı durur; "joined" sınıfı onları birleştirir.
export function bigCode(scene) {
    if (!scene.split) return `<svg viewBox="0 0 100 100" role="img" aria-label="Örnek QR kod">${codeTile(scene, 0, 0, 100, 3)}</svg>`;
    const tile = codeTile(scene, 0, 0, 100, 3);
    return `<div class="halves" role="img" aria-label="İkiye bölünmüş örnek QR kod"><svg viewBox="0 0 50 100">${tile}</svg><svg viewBox="50 0 50 100">${tile}</svg></div>`;
}

const INK = "#17132b";
const label = (x, y, text, size = 11, fill = INK, extra = "") => `<text x="${x}" y="${y}" font-size="${size}" font-weight="600" fill="${fill}" text-anchor="middle" ${extra}>${text}</text>`;

const mail = (body) => `
    <path d="M40 270h320l22 18H18z" fill="${INK}"/><rect x="62" y="42" width="276" height="228" rx="14" fill="${INK}"/><rect x="72" y="52" width="256" height="208" rx="6" fill="#fff"/>
    <path d="M72 58a6 6 0 0 1 6-6h244a6 6 0 0 1 6 6v20H72z" fill="#ece8f8"/><circle cx="86" cy="65" r="4" fill="#ff6b7d"/><circle cx="99" cy="65" r="4" fill="#ffc046"/><circle cx="112" cy="65" r="4" fill="#3cc98b"/>
    <circle cx="96" cy="98" r="10" fill="#4a2fd6"/><rect x="114" y="90" width="92" height="7" rx="3.5" fill="${INK}"/><rect x="114" y="102" width="60" height="5" rx="2.5" fill="#bdb7d2"/>${body}`;

const ART = {
    otopark: (s) => `
        <path d="M0 214h400v86H0z" fill="#e39a3c"/><path d="M34 196 92 74q8-16 26-16h164q18 0 26 16l58 122z" fill="#3d55c9"/><path d="M62 188 108 88q5-10 16-10h152q11 0 16 10l46 100z" fill="#cfe9fb"/>
        <path d="M232 78h44q11 0 16 10l46 100h-52z" fill="#e6f5ff"/><path d="M14 218q0-24 26-26h320q26 2 26 26v82H14z" fill="#4c67e4"/><path d="M14 236h372v64H14z" fill="#3d55c9"/>
        <rect x="36" y="222" width="66" height="26" rx="13" fill="#fff4c9"/><rect x="298" y="222" width="66" height="26" rx="13" fill="#fff4c9"/><rect x="142" y="238" width="116" height="24" rx="5" fill="#fff"/>${label(200, 255, "34 HQR 34", 14)}
        <g class="sticker"><path d="M140 78h112v124H140z" fill="#000" opacity=".16" transform="translate(5 6)"/><rect x="140" y="78" width="112" height="124" rx="4" fill="#fff"/><path d="M140 82a4 4 0 0 1 4-4h104a4 4 0 0 1 4 4v18H140z" fill="#c9182f"/>${label(196, 93, "PARK BORCU", 11, "#fff")}${codeTile(s, 154, 104, 84, 1)}${label(196, 198, "24 saat içinde ödeyin", 8.5)}</g>
        <path d="M86 194 262 150" stroke="${INK}" stroke-width="6" stroke-linecap="round"/><circle cx="86" cy="194" r="8" fill="${INK}"/>`,
    sarj: (s) => `
        <circle cx="336" cy="62" r="30" fill="#fff" opacity=".55"/><path d="M0 252h400v48H0z" fill="#4fb98d"/><path d="M0 252q90-34 190-8t210-12v20H0z" fill="#6bcfa4"/>
        <rect x="112" y="26" width="150" height="240" rx="24" fill="#0c5b47"/><rect x="112" y="26" width="130" height="240" rx="24" fill="#12755b"/><rect x="128" y="44" width="98" height="50" rx="9" fill="${INK}"/>
        <path d="M181 51 163 73h12l-4 15 19-23h-12z" fill="#8ff5c4"/><path d="M262 128h20q22 0 22 24v68q0 24-24 24t-24-20" fill="none" stroke="${INK}" stroke-width="9" stroke-linecap="round"/>
        <rect x="240" y="112" width="34" height="32" rx="8" fill="${INK}"/><rect x="100" y="260" width="174" height="14" rx="7" fill="#0c5b47"/>
        <g>${qrTile("https://www.example.com/sarj", 135, 116, 86, "M", 2)}</g>${label(178, 224, "Ödeme için okutun", 10, "#fff")}
        <g class="sticker"><path d="M132 112h92v92h-92z" fill="#000" opacity=".2" transform="translate(4 5)"/><rect x="132" y="112" width="92" height="92" rx="4" fill="#fff"/>${codeTile(s, 136, 116, 84, 1)}</g>`,
    kafe: (s) => `
        <ellipse cx="200" cy="288" rx="232" ry="92" fill="#8f3b34"/><ellipse cx="200" cy="278" rx="232" ry="92" fill="#c65f50"/>
        <ellipse cx="318" cy="244" rx="52" ry="18" fill="#fff"/><path d="M282 192h72v24q0 28-36 28t-36-28z" fill="#fff"/><path d="M354 198h10q12 0 10 14t-22 14" fill="none" stroke="#fff" stroke-width="7"/><ellipse cx="318" cy="193" rx="36" ry="9" fill="#5a2a1e"/>
        <path class="steam" d="M306 176q-8-12 0-22t0-22M328 176q-8-12 0-22t0-22" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" opacity=".8"/>
        <path d="M96 246 110 56h136l14 190z" fill="#e8dcd4"/><path d="M88 250 104 56h134l14 194z" fill="#fffaf4"/>${label(171, 84, "Menü için okutun", 14)}${label(171, 100, "Tatlı bizden!", 11, "#c9182f")}
        <g class="sticker"><path d="M121 112h100v100H121z" fill="#000" opacity=".14" transform="translate(4 5)"/>${codeTile(s, 121, 112, 100, 1)}</g>${label(170, 234, "Instagram ile giriş yapın", 9.5)}`,
    paket: (s) => `
        <path d="M0 236h400v64H0z" fill="#c98d56"/><rect x="24" y="0" width="118" height="236" fill="#f7dcc0"/><rect x="36" y="14" width="94" height="222" fill="#7a4a2b"/><circle cx="118" cy="132" r="6" fill="#f3c36a"/>
        <path d="M118 124 228 98l138 26v132l-126 32-122-34z" fill="#b87842"/><path d="M118 124 240 156v132l-122-34z" fill="#d69a5f"/><path d="M118 124 228 98l138 26-126 32z" fill="#ecbb85"/><path d="m170 110 124 30v36l-14 4v-36L156 114z" fill="#f8dfb8"/>
        <g class="sticker" transform="translate(252 160) skewY(-13.5)"><rect width="98" height="104" rx="3" fill="#fff"/>${codeTile(s, 13, 5, 72, 1)}${label(49, 88, "Gönderen kim?", 10)}${label(49, 99, "Okutun, öğrenin", 8.5)}</g>`,
    ceza: (s) => `
        <circle cx="70" cy="244" r="96" fill="#7aaaf5"/><circle cx="350" cy="50" r="70" fill="#c3dcff"/>
        <rect x="118" y="14" width="164" height="300" rx="26" fill="${INK}"/><rect x="127" y="23" width="146" height="290" rx="18" fill="#eef3ff"/><rect x="176" y="30" width="48" height="12" rx="6" fill="${INK}"/>
        ${label(200, 62, "Bilinmeyen numara", 9.5, "#6b6782")}<g class="sticker"><rect x="138" y="72" width="124" height="176" rx="14" fill="#fff"/><path d="M138 86a14 14 0 0 1 14-14h96a14 14 0 0 1 14 14v16H138z" fill="#c9182f"/>${label(200, 92, "TRAFİK CEZASI", 11, "#fff")}
        <rect x="150" y="110" width="100" height="5" rx="2.5" fill="#cfcbdc"/><rect x="150" y="120" width="74" height="5" rx="2.5" fill="#cfcbdc"/>${codeTile(s, 152, 130, 96, 1)}${label(200, 240, "Ödemek için okutun", 9.5)}</g>
        <rect x="138" y="258" width="88" height="24" rx="12" fill="#d5defa"/>${label(182, 274, "Hemen ödeyin!", 10)}`,
    afis: (s) => `
        <path d="M0 0h400v300H0z" fill="#a08bfa"/><path d="M0 50h400M0 100h400M0 150h400M0 200h400M0 250h400M70 0v50M210 0v50M340 0v50M20 50v50M150 50v50M290 50v50M80 100v50M320 100v50M30 150v50M350 150v50M80 200v50M330 200v50M40 250v50M180 250v50M310 250v50" stroke="#8d76ee" stroke-width="4"/>
        <g class="sticker"><path d="m124 24 156 10-10 246-158-8z" fill="#4c36b8" opacity=".45" transform="translate(7 8)"/><path d="m124 24 156 10-10 246-158-8z" fill="#fff"/><path d="m124 24 156 10-3 62-155-9z" fill="#2f6bff"/>
        <g transform="rotate(3 200 150)">${label(201, 57, "Signal grubumuza", 15, "#fff")}${label(201, 77, "katılın!", 18, "#fff")}${codeTile(s, 134, 104, 132, 1)}${label(199, 254, "Yer sınırlı, hemen okutun", 10.5)}</g></g>
        <path d="m108 34 40-20 8 16-40 20zM262 22l36 26-10 14-36-26z" fill="#ffe08a" opacity=".92"/>`,
    icice: (s) => mail(`<g class="sticker">${codeTile(s, 134, 114, 132, 1)}</g>${label(200, 254, "Belgeyi görmek için okutun", 9.5)}`),
    bolunmus: (s) => mail(`
        <svg class="half left" x="134" y="114" width="64" height="128" viewBox="0 0 50 100">${codeTile(s, 0, 0, 100, 1)}</svg><svg class="half right" x="202" y="114" width="64" height="128" viewBox="50 0 50 100">${codeTile(s, 0, 0, 100, 1)}</svg>${label(200, 254, "Şifrenizi yenilemek için okutun", 9.5)}`)
};

export function sceneArt(scene) {
    return `<svg class="scene-art" viewBox="0 0 400 300" preserveAspectRatio="xMidYMid slice" aria-hidden="true"><path d="M0 0h400v300H0z" fill="${scene.color}"/>${ART[scene.id](scene)}</svg>`;
}

// Kartlar hem ana sayfada hem örnekler sayfasında aynı biçimde çizilir.
export function sceneCards(base = "") {
    return SCENES.map((s) => `
        <a class="scene-card" href="${base}#${s.id}" data-scene="${s.id}">
          ${sceneArt(s)}
          <span class="scene-text"><span class="scene-place">${s.place}</span><strong>${s.title}</strong></span>
        </a>`).join("");
}
