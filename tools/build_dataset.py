"""
QRGuard genişletilmiş eğitim veri seti üreticisi.

Başlangıç veri seti (starter_dataset.csv) yalnızca 120 örnek içeriyordu ve iki ciddi yanlılığı vardı:
  1) Zararsız örneklerin neredeyse tamamı "https://www.<ünlü-marka>.com/..." biçimindeydi.
  2) Zararlı örneklerin neredeyse tamamı tire, rakam veya şüpheli TLD içeriyordu.
Bu yüzden model "kısa, tiresiz, .com, https = güvenli" kuralını öğreniyor ve miscoroft.com,
edevelt.org, google.coms gibi harf hatalı taklitleri güvenli sayıyordu.

Bu betik:
  * starter_dataset.csv'yi korur,
  * gerçek ve çeşitli zararsız URL'ler ekler (www'siz, uzun parametreli, resmi giriş sayfaları),
  * markaların harf hatalı / harfleri karıştırılmış / rakam ikameli / TLD hatalı taklitlerini
    tiresiz ve .com/.org/.net gibi "temiz görünen" uzantılarla üretir.
Çıktı: data/dataset_v2.csv (url,label). Tohum sabit (42) olduğu için tekrarlanabilir.

Kullanım:  python3 tools/build_dataset.py
"""
import csv
import os
import random

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STARTER = os.path.join(ROOT, "data", "starter_dataset.csv")
OUT = os.path.join(ROOT, "data", "dataset_v2.csv")

rng = random.Random(42)

EXTRA_BENIGN = """
https://google.com
https://microsoft.com
https://www.microsoft.com/tr-tr
https://accounts.google.com/signin/v2/identifier?service=mail&continue=https%3A%2F%2Fmail.google.com
https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&response_type=code&scope=openid
https://mail.google.com/mail/u/0/#inbox
https://drive.google.com/drive/my-drive
https://docs.google.com/document/d/1aBcDeFgHiJkLmNoPqRsTuVwXyZ/edit
https://www.youtube.com/watch?v=dQw4w9WgXcQ
https://youtube.com/@NASA
https://outlook.live.com/mail/0/
https://www.office.com/
https://github.com/login
https://github.com/dotnet/machinelearning/issues
https://www.paypal.com/myaccount/summary
https://www.amazon.com.tr/s?k=kulaklik&ref=nb_sb_noss
https://www.apple.com/tr/shop/buy-iphone
https://support.apple.com/tr-tr/HT201355
https://www.icloud.com/
https://www.linkedin.com/in/
https://x.com/home
https://twitter.com/explore
https://www.facebook.com/login/
https://web.whatsapp.com/
https://www.instagram.com/accounts/login/
https://giris.turkiye.gov.tr/Giris/
https://www.turkiye.gov.tr/e-devlet-kapisi-giris
https://www.sgk.gov.tr/
https://mhrs.gov.tr/vatandas/
https://www.ptt.gov.tr/
https://gonderitakip.ptt.gov.tr/
https://www.halkbank.com.tr/tr/bireysel.html
https://www.vakifbank.com.tr/
https://www.denizbank.com/
https://www.enpara.com/
https://www.qnbfinansbank.com/
https://www.papara.com/
https://sube.garantibbva.com.tr/isube/login/login/passwordentrypersonal-tr
https://internetsubesi.isbank.com.tr/
https://www.ziraatbank.com.tr/tr/bireysel/kartlar
https://www.vodafone.com.tr/
https://www.turktelekom.com.tr/
https://www.trendyol.com/sepet
https://www.hepsiburada.com/ara?q=laptop&sayfa=2&siralama=artanfiyat
https://www.sahibinden.com/kategori/emlak
https://www.yemeksepeti.com/
https://getir.com/
https://www.araskargo.com.tr/
https://www.yurticikargo.com/tr/online-servisler/gonderi-sorgula
https://www.mngkargo.com.tr/
https://www.turkishairlines.com/tr-tr/
https://www.binance.com/tr
https://store.steampowered.com/
https://steamcommunity.com/market/
https://www.dropbox.com/home
https://open.spotify.com/
https://t.me/durov
https://telegram.org/
https://chatgpt.com/
https://www.aa.com.tr/tr/gundem
https://www.trthaber.com/
https://www.hurriyet.com.tr/gundem/
https://www.milliyet.com.tr/
https://www.sozcu.com.tr/
https://www.ntv.com.tr/teknoloji
https://www.haberturk.com/
https://www.cnnturk.com/
https://www.donanimhaber.com/
https://www.webtekno.com/
https://shiftdelete.net/
https://eksisozluk.com/
https://www.boun.edu.tr/
https://www.hacettepe.edu.tr/
https://www.ankara.edu.tr/
https://www.istanbul.edu.tr/tr/_
https://www.ege.edu.tr/
https://www.deu.edu.tr/
https://www.yildiz.edu.tr/
https://www.gtu.edu.tr/
https://www.sabanciuniv.edu/
https://www.ku.edu.tr/
https://www.bilkent.edu.tr/
https://obs.itu.edu.tr/login/auth/login
https://ubs.ankara.edu.tr/
https://www.meb.gov.tr/
https://www.yok.gov.tr/
https://www.osym.gov.tr/
https://ais.osym.gov.tr/
https://www.gib.gov.tr/
https://ivd.gib.gov.tr/tvd_side/main.jsp
https://www.e-devlet.gov.tr/
https://www.btk.gov.tr/
https://www.usom.gov.tr/
https://www.tcmb.gov.tr/
https://www.resmigazete.gov.tr/
https://www.mgm.gov.tr/
https://www.saglik.gov.tr/
https://www.istanbul.gov.tr/
https://www.ibb.istanbul/
https://www.ankara.bel.tr/
https://www.izmir.bel.tr/
https://www.iett.istanbul/
https://www.metro.istanbul/
https://www.tcdd.gov.tr/
https://ebilet.tcddtasimacilik.gov.tr/
https://www.pegasus.com.tr/
https://www.obilet.com/
https://www.biletix.com/
https://www.n11.com/
https://www.ciceksepeti.com/
https://www.mediamarkt.com.tr/
https://www.teknosa.com/
https://www.vatanbilgisayar.com/
https://www.decathlon.com.tr/
https://www.ikea.com.tr/
https://www.koton.com/
https://www.lcwaikiki.com/tr-TR/TR
https://www.a101.com.tr/
https://www.bim.com.tr/
https://www.sokmarket.com.tr/
https://www.carrefoursa.com/
https://www.reddit.com/r/netsec/
https://news.ycombinator.com/
https://medium.com/tag/security
https://dev.to/
https://www.gitlab.com/
https://bitbucket.org/
https://www.jetbrains.com/rider/
https://code.visualstudio.com/
https://www.nuget.org/packages/Microsoft.ML
https://pypi.org/project/shap/
https://www.npmjs.com/package/jsqr
https://www.virustotal.com/gui/home/url
https://urlhaus.abuse.ch/
https://www.phishtank.com/
https://www.kaspersky.com.tr/
https://www.eset.com/tr/
https://www.zoom.us/
https://meet.google.com/
https://teams.microsoft.com/
https://www.notion.so/
https://trello.com/
https://slack.com/
https://discord.com/
https://www.twitch.tv/
https://www.imdb.com/
https://www.wikipedia.org/
https://tr.wikipedia.org/wiki/Kare_kod
https://www.bloomberght.com/
https://www.investing.com/
https://www.sahibinden.com/ilan/vasita-otomobil?a=1&b=2&c=3&d=4&e=5
https://www.google.com/maps/place/Istanbul?entry=ttu&g_ep=EgoyMDI1&hl=tr&gl=tr
https://www.booking.com/searchresults.html?ss=Antalya&checkin=2026-07-01&checkout=2026-07-05&group_adults=2
https://www.instagram.com/p/Cx1aBcD2eFg/?utm_source=ig_web_copy_link&igsh=MzRlODBiNWFlZA
https://www.menu-qr.com/restoran/kebapci-ali
https://qr.restoranmenu.com.tr/menu/12
https://www.kafe-menusu.com/
https://www.ornek-belediye.bel.tr/duyurular
https://www.my-portfolio-site.dev/projects
https://blog.cloudflare.com/
https://status.github.com/
https://about.gitlab.com/
https://www.openstreetmap.org/
https://www.ted.com/talks
""".split()

BRANDS = {
    "microsoft": ["com", "net", "org", "online"],
    "google": ["com", "net", "org"],
    "youtube": ["com", "net"],
    "paypal": ["com", "net", "org"],
    "amazon": ["com", "net", "org"],
    "netflix": ["com", "net"],
    "instagram": ["com", "net"],
    "facebook": ["com", "net", "org"],
    "whatsapp": ["com", "net"],
    "linkedin": ["com", "net"],
    "twitter": ["com", "net"],
    "github": ["com", "io"],
    "dropbox": ["com"],
    "binance": ["com", "org"],
    "icloud": ["com"],
    "office365": ["com"],
    "edevlet": ["org", "com", "net", "gov"],
    "turkcell": ["com", "net"],
    "vodafone": ["com", "net"],
    "garanti": ["com", "net"],
    "ziraatbank": ["com", "net"],
    "isbank": ["com", "net"],
    "akbank": ["net", "org"],
    "yapikredi": ["com", "net"],
    "halkbank": ["com", "net"],
    "vakifbank": ["com", "net"],
    "denizbank": ["net", "org"],
    "trendyol": ["net", "org"],
    "hepsiburada": ["net", "org"],
    "sahibinden": ["net", "org"],
    "yemeksepeti": ["net", "org"],
    "papara": ["net", "org"],
    "araskargo": ["com", "net"],
    "yurticikargo": ["net", "org"],
}

PATHS = ["", "", "/", "/login", "/giris", "/account", "/verify", "/odeme", "/hesap", "/signin", "/tr/", "/home", "/sorgula"]
TLD_TYPOS = ["coms", "con", "cmo", "comm", "ocm", "orgs", "ogr", "nett", "nte", "cpm", "xom", "vom"]
LEET = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5"}


def swap_adjacent(w):
    i = rng.randrange(1, len(w) - 2)
    return w[:i] + w[i + 1] + w[i] + w[i + 2:]


def scramble_middle(w):
    mid = list(w[2:-1])
    for _ in range(10):
        rng.shuffle(mid)
        cand = w[:2] + "".join(mid) + w[-1]
        if cand != w:
            return cand
    return swap_adjacent(w)


def omit(w):
    i = rng.randrange(1, len(w) - 1)
    return w[:i] + w[i + 1:]


def double(w):
    i = rng.randrange(1, len(w) - 1)
    return w[:i] + w[i] + w[i:]


def replace_near(w):
    keyboard = "qwertyuiopasdfghjklzxcvbnm"
    i = rng.randrange(1, len(w) - 1)
    c = w[i]
    k = keyboard.find(c)
    n = keyboard[(k + rng.choice([-1, 1])) % len(keyboard)] if k >= 0 else "x"
    return w[:i] + n + w[i + 1:]


def leet(w):
    idx = [i for i, c in enumerate(w) if c in LEET]
    if not idx:
        return double(w)
    i = rng.choice(idx)
    return w[:i] + LEET[w[i]] + w[i + 1:]


MUTATORS = [swap_adjacent, scramble_middle, omit, double, replace_near, leet]


def malicious_variants():
    out = set()
    for brand, tlds in BRANDS.items():
        for mut in MUTATORS:
            label = mut(brand)
            if label == brand:
                continue
            tld = rng.choice(tlds)
            path = rng.choice(PATHS)
            scheme = "https" if rng.random() < 0.85 else "http"
            out.add(f"{scheme}://{label}.{tld}{path}")
        # TLD typo with the real brand label (ör. google.coms)
        for _ in range(2):
            out.add(f"https://{brand}.{rng.choice(TLD_TYPOS)}{rng.choice(PATHS)}")
        # Combosquat on a clean-looking .com (ör. paypalsupport.com, microsoft-account.com)
        suffix = rng.choice(["support", "destek", "account", "hesap", "login", "secure", "online", "service", "iade", "kampanya"])
        sep = rng.choice(["", "-"])
        out.add(f"https://{brand}{sep}{suffix}.{rng.choice(['com', 'net', 'org'])}{rng.choice(PATHS)}")
    return sorted(out)


def main():
    rows = []
    with open(STARTER, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows.append((r["url"], int(r["label"])))
    seen = {u for u, _ in rows}
    for u in EXTRA_BENIGN:
        if u not in seen:
            rows.append((u, 0))
            seen.add(u)
    for u in malicious_variants():
        if u not in seen:
            rows.append((u, 1))
            seen.add(u)
    rng.shuffle(rows)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "label"])
        w.writerows(rows)
    pos = sum(l for _, l in rows)
    print(f"{OUT}: {len(rows)} satır ({pos} zararlı, {len(rows) - pos} zararsız)")


if __name__ == "__main__":
    main()
