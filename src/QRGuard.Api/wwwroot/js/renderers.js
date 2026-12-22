import { QrMatrix } from "./qr-matrix.js?v=20261222e";

export function escapeHtml(value) {
    return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
}

const ICONS = {
    warn: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17v.5"/></svg>`,
    stop: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 3h8l5 5v8l-5 5H8l-5-5V8z"/><path d="M9 9l6 6M15 9l-6 6"/></svg>`,
    ok: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/></svg>`,
    info: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/></svg>`,
    lock: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>`,
    check: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12l4 4 10-10"/></svg>`,
    question: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 9a3 3 0 1 1 4 2.8c-.7.3-1 .9-1 1.6V14M12 17.5v.5"/></svg>`,
    box: `<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><path d="M14 14h3v3M21 14v7h-7"/></svg>`,
    link: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 15l6-6M11 6l1-1a5 5 0 0 1 7 7l-1 1M13 18l-1 1a5 5 0 0 1-7-7l1-1"/></svg>`,
    globe: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></svg>`,
    search: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M16 16l5 5"/></svg>`,
    arrow: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>`
};

const RISK_META = {
    Critical: { cls: "high", label: "Kritik Risk" },
    High: { cls: "high", label: "Yüksek Risk" },
    Medium: { cls: "medium", label: "Orta Risk" },
    Low: { cls: "low", label: "Düşük Risk" }
};

function riskPill(level) {
    const m = RISK_META[level] || RISK_META.Low;
    return `<span class="risk-pill ${m.cls}">${escapeHtml(m.label)}</span>`;
}

function formatScore(score) {
    if (typeof score !== "number" || Number.isNaN(score)) return "—";
    return Number.isInteger(score) ? `${score}` : score.toFixed(1);
}

// Puan 10×10'luk bir modül ızgarasıdır: 100 üzerinden kaç puansa o kadar modül dolar.
function scoreMatrix(score, level) {
    const value = typeof score === "number" ? Math.max(0, Math.min(100, score)) : 0;
    const filled = Math.round(value);
    const cls = (RISK_META[level] || RISK_META.Low).cls;
    const cells = Array.from({ length: 100 }, (_, i) => {
        const x = (i % 10) * 10 + 0.8;
        const y = 90 - Math.floor(i / 10) * 10 + 0.8;
        return `<rect x="${x}" y="${y}" width="8.4" height="8.4" rx="2.4"${i < filled ? ` class="on" style="animation-delay:${i * 7}ms"` : ""}/>`;
    }).join("");
    return `
      <div class="score ${cls}">
        <svg class="score-grid" viewBox="0 0 100 100" aria-hidden="true">${cells}</svg>
        <div class="score-num"><strong>${escapeHtml(formatScore(score))}</strong><small>/ 100 risk</small></div>
      </div>`;
}

function targetUrlOf(response) {
    const candidate = response.redirectTrace?.finalUrl || response.payload.normalizedUrl;
    try {
        const u = new URL(candidate);
        return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
    } catch {
        return null;
    }
}

/* ------------------------------------------------------------------ */
/* Sade dil kartı + Güvenli çıkış kapısı                               */
/* ------------------------------------------------------------------ */

const VERDICT = {
    danger: { cls: "v-danger" },
    caution: { cls: "v-caution" },
    safe: { cls: "v-safe" },
    info: { cls: "v-info" }
};

// Ülke uzantılarının altındaki genel ikinci düzeyler (isbank.com.tr -> alan adı "isbank.com.tr").
const SECOND_LEVELS = new Set(["com", "org", "net", "gov", "edu", "bel", "pol", "mil", "k12", "av", "dr", "gen", "web", "biz", "info", "name", "tel", "co", "ac", "or", "ne", "go"]);

// Adresin sahibini belirleyen son parçayı ayırır; öne yazılan alt alan adları kullanıcıyı yanıltabilir.
function splitHost(host) {
    if (/^[\d.]+(:\d+)?$/.test(host) || host.startsWith("[")) return ["", host];
    const parts = host.split(".");
    const country = parts.at(-1).replace(/:\d+$/, "").length === 2;
    const keep = parts.length > 2 && country && SECOND_LEVELS.has(parts.at(-2)) ? 3 : 2;
    const sub = parts.slice(0, -keep).join(".");
    return [sub ? `${sub}.` : "", parts.slice(-keep).join(".")];
}

function hostOf(url) {
    try { return new URL(url).host; } catch { return ""; }
}

// Ön ziyaret içerik yerine yönlendirme aldıysa görünen adres son durak sayılmaz.
function redirectsAway(inspection) {
    return Boolean(inspection?.completed && inspection.statusCode >= 300 && inspection.statusCode < 400);
}

function pageTitleHtml(inspection) {
    if (inspection?.completed && inspection.pageTitle) {
        return `<div class="dest-title"><span>${inspection.titleFromVideoService ? "Açılacak videonun başlığı" : "Sayfanın başlığı"}</span><strong>${escapeHtml(inspection.pageTitle)}</strong></div>`;
    }
    let why = "Sayfa kendine bir başlık yazmamış.";
    if (!inspection) {
        why = "Sayfaya ön ziyaret yapılmadığı için başlığı bilinmiyor.";
    } else if (!inspection.completed) {
        why = `Sayfanın başlığı okunamadı: ${inspection.failureReason || "bilinmeyen neden"}`;
    } else if (redirectsAway(inspection)) {
        why = "Bu sayfa içerik göstermeden sizi başka bir adrese yönlendiriyor; oranın başlığı okunmadı.";
    }
    return `<p class="dest-none">${escapeHtml(why)}</p>`;
}

const STOP_STATUS = {
    official: () => "Bilinen, resmi bir adres",
    clean: () => "Kara listelerde yok",
    listed: (s) => `Riskli listede${s.listName ? `: ${s.listName}` : ""}`,
    unchecked: () => "Kara listeye bakılamadı"
};

// Son durak ve aradaki adresler ayrı satırlarda: hangisinin riskli olduğu karışmasın.
function routeHtml(stops, firstHost, host) {
    const rows = stops.length > 1
        ? [...stops].reverse()
        : [{ host, isFinal: true, status: "unchecked" }, { host: firstHost, isFinal: false, status: "unchecked" }];
    return `<ul class="dest-route">${rows.map((s) => `
        <li class="${s.status === "listed" ? "listed" : ""}">
          <span class="route-role">${s.isFinal ? "Son durak" : "Aradaki adres"}</span>
          <span class="route-host mono">${escapeHtml(s.host)}</span>
          <span class="route-state">${s.status === "listed" ? ICONS.warn : ""}${escapeHtml((STOP_STATUS[s.status] || STOP_STATUS.unchecked)(s))}</span>
        </li>`).join("")}</ul>`;
}

function webDestination(response, target) {
    const trace = response.redirectTrace;
    const host = hostOf(target);
    const [sub, main] = splitHost(host);
    const firstHost = hostOf(response.payload.normalizedUrl);
    const moved = Boolean(trace?.finalUrl && firstHost && firstHost !== host);
    const stops = response.routeStops || [];
    const official = stops.some((s) => s.isFinal && s.status === "official");
    // YouTube gibi resmi siteler sunucuya sayfayı göstermeyip yönlendirebilir; izlenen son durak yine de doğrudur.
    const verified = Boolean(trace?.finalUrl) && (official || !redirectsAway(response.pageInspection));
    let label = "Kodda yazan adres (son durak doğrulanmadı)";
    if (verified) {
        label = "Bu kod sizi buraya götürüyor";
    } else if (moved) {
        label = "Kod buraya yönlendiriyor (son durak doğrulanmadı)";
    }
    const hops = moved ? routeHtml(stops, firstHost, host) : "";
    return {
        label,
        name: `${sub ? `<span class="sub">${escapeHtml(sub)}</span>` : ""}<span class="main">${escapeHtml(main)}</span>`,
        length: host.length,
        extra: pageTitleHtml(response.pageInspection) + hops
    };
}

const APP_NAMES = { sgnl: "Signal", tg: "Telegram", whatsapp: "WhatsApp", viber: "Viber", line: "LINE", fb: "Facebook", instagram: "Instagram" };

function appNameOf(payload) {
    const scheme = payload.scheme || payload.rawText.split(":")[0].toLowerCase();
    return APP_NAMES[scheme] || `${scheme}:`;
}

// Web bağlantısı olmayan kodlarda "gidilecek yer" ağ, numara, kişi veya uygulamadır.
function otherDestination(payload) {
    const m = payload.metadata || {};
    const note = (text) => (text ? `<p class="dest-none">${escapeHtml(text)}</p>` : "");
    const kinds = {
        Wifi: ["Bu kod sizi bir Wi-Fi ağına bağlar", m.ssid, m.security ? `Şifreleme: ${m.security}` : ""],
        Sms: ["Bu kod bu numaraya mesaj hazırlar", m.recipient, m.body ? `Mesaj: ${m.body}` : ""],
        Tel: ["Bu kod bu numarayı arar", m.phoneNumber, ""],
        Mailto: ["Bu kod bu adrese e-posta hazırlar", m.recipient, m.subject ? `Konu: ${m.subject}` : ""],
        VCard: ["Bu kod rehberinize bir kişi ekler", m.fullName, m.organization],
        AppLink: ["Bu kod telefonunuzdaki bir uygulamayı açar", appNameOf(payload), "Bir web sitesi açılmaz."]
    };
    const [label, name, extra] = kinds[payload.payloadType] || ["Kodun içinde yazan", "", ""];
    const text = name || payload.rawText;
    const short = text.length > 90 ? `${text.slice(0, 90)}…` : text;
    return { label, name: `<span class="main">${escapeHtml(short)}</span>`, length: short.length, extra: note(extra) };
}

let verdictMatrix = null;

export function renderCitizenReport(container, response, onAction) {
    verdictMatrix?.destroy();
    verdictMatrix = null;
    const r = response.citizenReport;
    if (!r) {
        container.innerHTML = "";
        return;
    }

    const v = VERDICT[r.verdict] || VERDICT.info;
    const title = String(r.verdictTitle || "").replace(/^[^\p{L}]+/u, "");
    const target = response.payload.payloadType === "Url" ? targetUrlOf(response) : null;
    const dest = target ? webDestination(response, target) : otherDestination(response.payload);
    const size = dest.length > 34 ? "long" : dest.length > 20 ? "mid" : "";

    const reasonsHtml = r.reasons.length > 0
        ? `<div class="cz-block"><h4>Neden?</h4>${r.reasons.map((x) => `
            <div class="cz-reason ${x.severity === "critical" ? "critical" : ""}">
              <div class="cz-reason-text">${x.severity === "critical" ? ICONS.stop : ICONS.warn}<span>${escapeHtml(x.text)}</span></div>
              ${x.consequence ? `<div class="cz-consequence"><strong>Size ne olabilir?</strong><span>${escapeHtml(x.consequence)}</span></div>` : ""}
            </div>`).join("")}</div>`
        : "";

    const adviceHtml = r.advice.length > 0
        ? `<div class="cz-block"><h4>Ne yapmalısınız?</h4><ul class="cz-list">${r.advice.map((a) => `<li>${escapeHtml(a)}</li>`).join("")}</ul></div>`
        : "";

    const passedHtml = r.passedChecks.length > 0
        ? `<div class="cz-block"><h4>Kontrol ettiklerimiz</h4><ul class="cz-list icon-list ok">${r.passedChecks.map((p) => `<li>${ICONS.check}<span>${escapeHtml(p)}</span></li>`).join("")}</ul></div>`
        : "";

    const notCheckedHtml = r.notChecked.length > 0
        ? `<div class="cz-block"><h4>Kontrol edemediklerimiz</h4><ul class="cz-list icon-list q">${r.notChecked.map((n) => `<li>${ICONS.question}<span>${escapeHtml(n)}</span></li>`).join("")}</ul></div>`
        : "";

    container.innerHTML = `
      <section class="card citizen-card ${v.cls} fade-in">
        <div class="cz-hero">
          <div class="dest">
            <p class="dest-label">${escapeHtml(dest.label)}</p>
            <h2 class="dest-name ${size}">${dest.name}</h2>
            ${dest.extra}
          </div>
          <div class="verdict">
            <canvas class="verdict-glyph" aria-hidden="true"></canvas>
            <div>
              <h3 class="cz-title">${escapeHtml(title)}</h3>
              <p class="cz-sub">${escapeHtml(r.verdictSubtitle)}</p>
            </div>
          </div>
        </div>
        <div class="cz-grid">
          <div>${reasonsHtml}${adviceHtml}</div>
          <div>${passedHtml}${notCheckedHtml}</div>
        </div>
        <div class="gate" id="safe-action-gate"></div>
        <p class="cz-foot">Bu açıklamadaki her cümle bağlantıda veya sitede gerçekten tespit edilen bir işarete dayanır; tahmin veya uydurma gerekçe yazılmaz.</p>
      </section>
    `;

    verdictMatrix = new QrMatrix(container.querySelector(".verdict-glyph"));
    verdictMatrix.showText(response.payload.rawText);
    verdictMatrix.showVerdict(r.verdict);
    renderSafeActionGate(container.querySelector("#safe-action-gate"), response, onAction);
}

export function renderSafeActionGate(container, response, onAction) {
    if (!container) return;
    const payload = response.payload;
    const methodC = response.methodC;
    const effectiveRisk = methodC?.riskLevel || response.methodA?.riskLevel || response.methodB?.riskLevel || "Low";
    const hasUnverified = (response.findings || []).some((f) => f.status === "Unverified");
    const requiresConfirmation = Boolean(methodC?.requiresExplicitConfirmation) || effectiveRisk !== "Low" || hasUnverified;

    const report = response.citizenReport;
    if (report?.openBlocked) {
        container.innerHTML = `
          <div class="gate-line blocked">${ICONS.lock}<strong>Güvenli çıkış kapısı</strong>
            <span>${escapeHtml(report.blockReason || "Bu QR kodun açılması engellendi.")}</span>
            ${riskPill("High")}
            <span class="gate-actions"><button type="button" class="ghost-btn" data-act="cancel">Temizle</button></span>
          </div>`;
        container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("cancelled", null));
        return;
    }

    if (payload.payloadType !== "Url" || !payload.normalizedUrl) {
        container.innerHTML = `
          <div class="gate-line">${ICONS.lock}<strong>Güvenli çıkış kapısı</strong>
            <span class="muted">Bu QR kod bir web bağlantısı değil (${escapeHtml(payload.payloadType)}); otomatik işlem başlatılmadı.</span>
            <span class="gate-actions"><button type="button" class="ghost-btn" data-act="cancel">Temizle</button></span>
          </div>`;
        container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("cancelled", null));
        return;
    }

    const target = targetUrlOf(response);
    if (!target) {
        container.innerHTML = `
          <div class="gate-line blocked">${ICONS.lock}<strong>Güvenli çıkış kapısı</strong>
            <span>Güvensiz şema veya geçersiz adres nedeniyle açma engellendi.</span>
            ${riskPill("High")}
            <span class="gate-actions"><button type="button" class="ghost-btn" data-act="cancel">Temizle</button></span>
          </div>`;
        container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("blocked_unsafe_scheme", null));
        return;
    }

    container.innerHTML = `
      <div class="gate-line">
        ${ICONS.lock}<strong>Güvenli çıkış kapısı</strong>
        <span class="muted">Hedef Adres: <span class="mono">${escapeHtml(target)}</span></span>
        ${riskPill(effectiveRisk)}
        <span class="gate-actions">
          <button type="button" class="ghost-btn" data-act="cancel">Vazgeç</button>
          <button type="button" class="ghost-btn" data-act="copy">Adresi Kopyala</button>
          <button type="button" class="${requiresConfirmation ? "danger-btn" : "primary-btn small"}" data-act="open" ${requiresConfirmation ? "disabled" : ""}>
            ${requiresConfirmation ? "Riski Bilerek Aç" : "Bağlantıya Git"}</button>
        </span>
      </div>
      ${requiresConfirmation ? `
      <label class="gate-confirm">
        <input type="checkbox" data-act="confirm" />
        <span>Uyarıları okudum ve anladım. Bu sitede şifre, kart veya kimlik bilgisi girmeyeceğim; riski bilerek açmak istiyorum.</span>
      </label>` : ""}
      <p class="gate-feedback muted" data-role="feedback"></p>
    `;

    const openBtn = container.querySelector('[data-act="open"]');
    const feedback = container.querySelector('[data-role="feedback"]');
    container.querySelector('[data-act="confirm"]')?.addEventListener("change", (e) => {
        openBtn.disabled = !e.target.checked;
    });
    container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("cancelled", target));
    container.querySelector('[data-act="copy"]').addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(target);
            feedback.textContent = "Adres panoya kopyalandı.";
            onAction("copied", target);
        } catch {
            feedback.textContent = "Kopyalama başarısız oldu; adresi elle seçebilirsiniz.";
        }
    });
    openBtn.addEventListener("click", () => {
        if (openBtn.disabled) return;
        window.open(target, "_blank", "noopener,noreferrer");
        onAction(requiresConfirmation ? "opened_after_confirmation" : "opened_low_risk", target);
    });
}

/* ------------------------------------------------------------------ */
/* Yöntem kartları                                                     */
/* ------------------------------------------------------------------ */

const FEATURE_LABELS = {
    UrlLength: "Bağlantı uzunluğu", HostLength: "Alan adı uzunluğu", PathLength: "Yol uzunluğu",
    QueryLength: "Sorgu uzunluğu", SubdomainCount: "Alt alan adı sayısı", DotCount: "Nokta sayısı",
    HyphenCount: "Tire sayısı", DigitRatio: "Rakam oranı", SpecialCharCount: "Özel karakter sayısı",
    QueryParamCount: "Sorgu parametresi", ShannonEntropy: "Entropi",
    UsesIpHost: "IP adresi", HasAtSymbol: "'@' hilesi", HasPunycode: "Punycode/IDN",
    HasSuspiciousTld: "Şüpheli uzantı", HasSuspiciousKeyword: "Hassas kelime", HasBrandImpersonation: "Marka adı kullanımı",
    IsShortener: "Link kısaltıcı", HasSuspiciousPort: "Standart dışı port", RedirectHopCount: "Yönlendirme sayısı",
    CrossDomainRedirect: "Alanlar arası yönlendirme", BrandLookalikeScore: "Markaya benzerlik",
    IsTyposquat: "Harf hatalı taklit", HasTldTypo: "Hatalı uzantı", RegistrableLabelLength: "Ana alan adı uzunluğu",
    PathDepth: "Yol derinliği", HasScriptExtension: "Betik uzantısı (.php vb.)", SuspiciousKeywordCount: "Hassas kelime sayısı",
    BrandInPath: "Yolda marka adı", HasEmbeddedTld: "Gömülü alan adı uzantısı", IsFreeHosting: "Ücretsiz barındırma",
    HostDigitCount: "Alan adındaki rakamlar", LongestHostToken: "En uzun alan adı parçası", LongestPathToken: "En uzun yol parçası",
    HasRandomToken: "Rastgele görünen parça", IsHomepage: "Ana sayfa", QueryContainsUrl: "Sorguda başka adres",
    HostTokenCount: "Alan adı parça sayısı", HasWww: "www öneki", IsCountryTld: "Ülke uzantısı",
    TldRisk: "Uzantının geçmiş risk oranı", MaxConsonantRun: "Art arda ünsüz", RegistrableLabelEntropy: "Ana alan adı rastgeleliği",
    UrlPatterns: "Adresteki karakter kalıpları"
};

function methodACard(a) {
    if (!a) return "";
    const rules = a.appliedRules.length > 0
        ? `<ul class="rule-list">${a.appliedRules.map((r) => `
            <li><span class="w">+${escapeHtml(r.weight)}</span><span class="mono">${escapeHtml(r.findingCode)}</span>
              <small class="muted mono">${escapeHtml(r.observedValue)}</small></li>`).join("")}</ul>`
        : `<p class="muted">Tetiklenen doğrulanmış risk kuralı yok.</p>`;
    return `
      <article class="card method-card" data-method="MethodA">
        <h3 class="method-title">Yöntem A — Kural Tabanlı</h3>
        <div class="method-score">${scoreMatrix(a.score, a.riskLevel)}<div>${riskPill(a.riskLevel)}<div class="muted small">${escapeHtml(a.elapsedMs)} ms</div></div></div>
        <h4 class="mini-head">Tetiklenen kurallar</h4>
        ${rules}
      </article>`;
}

function methodBCard(b) {
    if (!b) return "";
    if (!b.modelAvailable) {
        return `
          <article class="card method-card featured" data-method="MethodB">
            <h3 class="method-title">Yöntem B — ML.NET Olasılık</h3>
            <p class="muted">${escapeHtml(b.unavailableReason || "Eğitilmiş ML modeli yüklenemedi.")}</p>
          </article>`;
    }
    const contribs = b.topFeatureContributions || [];
    const maxAbs = Math.max(0.001, ...contribs.map((c) => Math.abs(c.contribution)));
    const bars = contribs.length > 0
        ? `<ul class="shap-list">${contribs.map((c) => {
            const w = Math.min(100, Math.round((Math.abs(c.contribution) / maxAbs) * 100));
            const pos = c.contribution >= 0;
            return `<li>
              <span class="shap-name" title="${escapeHtml(c.featureName)}">${escapeHtml(FEATURE_LABELS[c.featureName] || c.featureName)} <small>${c.detail ? escapeHtml(c.detail) : `(${escapeHtml(Number(c.featureValue).toFixed(2))})`}</small></span>
              <span class="shap-bar"><span class="${pos ? "pos" : "neg"}" style="width:${w}%"></span></span>
              <strong class="${pos ? "pos" : "neg"}">${pos ? "+" : ""}${escapeHtml(Number(c.contribution).toFixed(3))}</strong>
            </li>`;
        }).join("")}</ul>`
        : `<p class="muted">Öne çıkan özellik katkısı yok.</p>`;
    const prob = typeof b.maliciousProbability === "number" ? `%${(b.maliciousProbability * 100).toFixed(1)}` : "—";
    const summary = b.xaiExplanations && b.xaiExplanations.length > 1 ? b.xaiExplanations[1] : "";
    return `
      <article class="card method-card featured" data-method="MethodB">
        <h3 class="method-title">Yöntem B — ML.NET Olasılık</h3>
        <div class="method-score">${scoreMatrix(b.score, b.riskLevel)}<div>${riskPill(b.riskLevel)}<div class="muted small">Olasılık: ${escapeHtml(prob)} · ${escapeHtml(b.elapsedMs)} ms</div></div></div>
        <div class="shap-box">
          <h4 class="mini-head">Yapay zekâ neye baktı? (SHAP)</h4>
          ${summary ? `<p class="small muted">${escapeHtml(summary)}</p>` : ""}
          ${bars}
        </div>
      </article>`;
}

function methodCCard(c) {
    if (!c) return "";
    const weights = c.usedMlComponent
        ? `%${Math.round(c.ruleWeight * 100)} Kural + %${Math.round(c.mlWeight * 100)} ML`
        : "%100 Kural";
    return `
      <article class="card method-card" data-method="MethodC">
        <h3 class="method-title">Yöntem C — Hibrit + Kanıt</h3>
        <div class="method-score">${scoreMatrix(c.score, c.riskLevel)}<div>${riskPill(c.riskLevel)}<div class="muted small">${escapeHtml(c.elapsedMs)} ms</div></div></div>
        <dl class="kv">
          <div><dt>Hibrit Ağırlık:</dt><dd>${escapeHtml(weights)}</dd></div>
          <div><dt>Doğrulanmış Kanıt:</dt><dd>${escapeHtml(c.verifiedExplanations.length)}</dd>
               <dt class="sep">Doğrulanamayan Kontrol:</dt><dd>${escapeHtml(c.unverifiedChecks.length)}</dd></div>
          <div><dt>Açık Onay Kapısı:</dt><dd>${c.requiresExplicitConfirmation ? "Zorunlu" : "Opsiyonel"}</dd></div>
          ${c.scoreFloorReason ? `<div class="floor"><dd>${ICONS.lock} ${escapeHtml(c.scoreFloorReason)}</dd></div>` : ""}
        </dl>
      </article>`;
}

export function renderComparisonOrSingleView(container, response, mode) {
    const html = [methodACard(response.methodA), methodBCard(response.methodB), methodCCard(response.methodC)].join("");
    container.innerHTML = `<div class="compare-grid fade-in">${html}</div>`;
    applyModeVisibility(container, mode || response.requestedMode);
}

export function applyModeVisibility(container, mode) {
    const grid = container.querySelector(".compare-grid");
    if (!grid) return;
    const cards = [...grid.querySelectorAll(".method-card")];
    cards.forEach((card) => {
        card.hidden = !(mode === "Compare" || card.dataset.method === mode);
    });
    grid.classList.toggle("single", cards.filter((c) => !c.hidden).length === 1);
}

/* ------------------------------------------------------------------ */
/* Detaylı analiz kartları                                             */
/* ------------------------------------------------------------------ */

function detailCard(icon, title, body) {
    return `<section class="card detail-card fade-in"><h3 class="detail-title"><span>${icon}</span>${escapeHtml(title)}</h3><div class="detail-body">${body}</div></section>`;
}

function row(label, value) {
    return `<div class="row"><span class="lbl">${escapeHtml(label)}:</span> <span class="val">${value}</span></div>`;
}

// Aynı görüntüde birden fazla kod okunduysa her birini kendi sonucuyla listeler.
export function renderScannedCodes(container, codes) {
    if (!codes || codes.length < 2) {
        container.innerHTML = "";
        return;
    }
    container.innerHTML = detailCard(ICONS.search, `Görüntüde Bulunan ${codes.length} QR Kod`, codes.map((c) => `
        <div class="scan-code">
          <span class="mono">${escapeHtml(c.rawText)}</span>
          ${riskPill(c.riskLevel)}
          ${c.isPrimary ? `<small class="muted">Yukarıdaki rapor bu koda ait</small>` : ""}
        </div>`).join(""));
}

export function renderPayloadSummary(container, response) {
    const p = response.payload;
    const meta = Object.entries(p.metadata || {});
    const timings = Object.entries(response.stageTimingsMs || {});
    const timingLabels = { redirect: "yönlendirme", pageInspection: "ön ziyaret", reputation: "kara liste" };
    container.innerHTML = detailCard(ICONS.box, "Ayrıştırılmış QR İçeriği", `
        <div class="muted small">Tür: ${escapeHtml(p.payloadType)} · Toplam Süre: ${escapeHtml(response.totalElapsedMs)} ms</div>
        ${row("Ham İçerik", `<span class="mono">${escapeHtml(p.rawText)}</span>`)}
        ${p.normalizedUrl ? row("Normalize URL", `<span class="mono">${escapeHtml(p.normalizedUrl)}</span>`) : ""}
        ${p.host ? row("Host", `<span class="mono">${escapeHtml(p.host)}</span>`) : ""}
        ${p.port ? row("Port", escapeHtml(p.port)) : ""}
        ${meta.length ? row("Ek Bileşenler", meta.map(([k, v]) => `<span class="tag">${escapeHtml(k)}: ${escapeHtml(v)}</span>`).join(" ")) : ""}
        ${timings.length ? row("Aşama Süreleri", timings.map(([k, v]) => `<span class="tag">${escapeHtml(timingLabels[k] || k)}: ${escapeHtml(v)} ms</span>`).join(" ")) : ""}
    `);
}

export function renderRedirectTrace(container, trace) {
    if (!trace || !trace.hops || trace.hops.length === 0) {
        container.innerHTML = detailCard(ICONS.link, "Yönlendirme Zinciri", `<p class="muted">Yönlendirme izlenmedi.</p>`);
        return;
    }
    const list = trace.hops.map((h) => `
        <div class="hop ${h.status === "Unverified" ? "bad" : ""}">
          <span class="muted">Adım ${escapeHtml(h.stepIndex)}:</span>
          <span class="mono">${escapeHtml(h.url)}</span>
          → <strong>${h.statusCode ? `HTTP ${escapeHtml(h.statusCode)}` : escapeHtml(h.status)}</strong>
          <span class="muted">[${escapeHtml(h.elapsedMs)} ms]</span>
          ${h.note ? `<div class="muted small">${escapeHtml(h.note)}</div>` : ""}
        </div>`).join("");
    container.innerHTML = detailCard(ICONS.link, "Yönlendirme Zinciri", `
        <div class="hops">${list}</div>
        ${trace.terminationReason ? `<div class="muted small">Sonlanma: ${escapeHtml(trace.terminationReason)}</div>` : ""}
    `);
}

export function renderPageInspection(container, inspection) {
    if (!inspection) {
        container.innerHTML = detailCard(ICONS.globe, "Güvenli Ön Ziyaret", `<p class="muted">Sayfa ön ziyaretle incelenmedi.</p>`);
        return;
    }
    const rows = [row("Ziyaret edilen adres", `<span class="mono">${escapeHtml(inspection.url)}</span>`)];
    if (!inspection.completed) {
        rows.push(row("Durum", `Sayfa incelenemedi: ${escapeHtml(inspection.failureReason || "bilinmeyen neden")}`));
    } else {
        rows.push(row("HTTP yanıtı", `${escapeHtml(inspection.statusCode ?? "—")}${inspection.contentType ? ` · ${escapeHtml(inspection.contentType)}` : ""}`));
        if (inspection.pageTitle) rows.push(row("Sayfa başlığı", escapeHtml(inspection.pageTitle)));
        const fields = [
            inspection.hasPasswordField ? "şifre" : null,
            inspection.hasCardField ? "kredi kartı" : null,
            inspection.hasIdentityField ? "T.C. kimlik no" : null
        ].filter(Boolean);
        rows.push(row("Formlar", `${escapeHtml(inspection.formCount)}${fields.length ? ` · istenen bilgi: ${escapeHtml(fields.join(", "))}` : ""}`));
        rows.push(row("Bağlantı", inspection.usesHttps ? "HTTPS (şifreli)" : "HTTP (şifresiz)"));
        rows.push(row("Okunan veri", `${Math.round((inspection.bytesRead || 0) / 1024)} KB · ${escapeHtml(inspection.elapsedMs)} ms`));
    }
    if (inspection.certificateIssuer || inspection.certificateProblem) {
        const to = inspection.certificateValidTo ? new Date(inspection.certificateValidTo).toLocaleDateString("tr-TR") : "?";
        rows.push(row("Sertifika", `${escapeHtml(inspection.certificateIssuer || "—")} · ${escapeHtml(to)}'e kadar${inspection.certificateProblem ? ` · ${escapeHtml(inspection.certificateProblem)}` : ""}`));
    }
    container.innerHTML = detailCard(ICONS.globe, "Güvenli Ön Ziyaret", `
        ${rows.join("")}
        <div class="muted small">JavaScript çalıştırılmadı, form gönderilmedi.</div>`);
}

export function renderEvidenceAndUnverified(container, response) {
    const c = response.methodC;
    const verified = c
        ? c.verifiedExplanations.map((e) => ({ title: e.title, observed: e.observedValue, tip: e.awarenessTip }))
        : (response.findings || []).filter((f) => f.status === "Verified").map((f) => ({ title: f.code, observed: f.observedValue, tip: "" }));
    const unverified = (response.findings || []).filter((f) => f.status === "Unverified");

    const verifiedHtml = verified.length > 0
        ? verified.map((e) => `
            <div class="ev">
              <strong>${escapeHtml(e.title)}</strong>
              ${row("Gözlenen", `<span class="mono">${escapeHtml(e.observed)}</span>`)}
              ${e.tip ? row("İpucu", escapeHtml(e.tip)) : ""}
            </div>`).join("")
        : `<p class="muted">Doğrulanmış risk bulgusu yok.</p>`;

    const unverifiedHtml = unverified.length > 0
        ? `<h4 class="mini-head">Doğrulanamayan Kontroller <small class="muted">(skora dahil edilmez)</small></h4>` +
          unverified.map((u) => `<div class="ev unv"><span class="mono small">${escapeHtml(u.code)}</span><div class="small muted">${escapeHtml(u.failureReason || "")}</div></div>`).join("")
        : "";

    container.innerHTML = detailCard(ICONS.search, "Doğrulanmış Kanıtlar", verifiedHtml + unverifiedHtml);
}

/* ------------------------------------------------------------------ */
/* Ayarlar paneli                                                      */
/* ------------------------------------------------------------------ */

export function renderSettings(container, health) {
    if (!health) {
        container.innerHTML = `<p class="muted">API'ye ulaşılamadı.</p>`;
        return;
    }
    const lists = (health.blocklists || []).filter((b) => b.id !== "local" || b.entryCount > 0);
    container.innerHTML = `
      <div class="settings-grid">
        <div>
          <h4 class="mini-head">Kara Listeler</h4>
          <table class="bl-table">
            <thead><tr><th>Liste</th><th>Kayıt</th><th>Kaynak</th><th>Güncelleme</th></tr></thead>
            <tbody>${lists.map((b) => `
              <tr>
                <td>${escapeHtml(b.displayName)}</td>
                <td>${b.entryCount > 0 ? escapeHtml(b.entryCount.toLocaleString("tr-TR")) : "—"}</td>
                <td>${escapeHtml(b.source || "—")}${b.error ? `<div class="small err">${escapeHtml(b.error)}</div>` : ""}</td>
                <td>${b.loadedAtUtc ? escapeHtml(new Date(b.loadedAtUtc).toLocaleString("tr-TR")) : "yükleniyor…"}</td>
              </tr>`).join("")}</tbody>
          </table>
        </div>
        <div>
          <h4 class="mini-head">Sistem</h4>
          ${row("ML modeli", health.mlModelAvailable ? "Aktif" : escapeHtml(health.mlUnavailableReason || "Devre dışı"))}
          ${row("Yönlendirme zaman aşımı", `${escapeHtml(health.redirectTimeoutMs)} ms`)}
          ${row("En fazla yönlendirme", escapeHtml(health.maxRedirectHops))}
          <p class="small muted">Listeler uygulama açılırken arka planda indirilir, <span class="mono">data/blocklists</span> klasörüne kaydedilir ve 6 saatte bir yenilenir.</p>
        </div>
      </div>`;
}
