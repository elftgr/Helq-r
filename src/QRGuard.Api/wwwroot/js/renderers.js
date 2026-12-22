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
    box: "📦", link: "🔗", globe: "🌐", search: "🔍"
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

function gauge(score, level) {
    const value = typeof score === "number" ? Math.max(0, Math.min(100, score)) : 0;
    const r = 30;
    const c = 2 * Math.PI * r;
    const cls = (RISK_META[level] || RISK_META.Low).cls;
    return `
      <div class="gauge ${cls}">
        <svg viewBox="0 0 72 72" aria-hidden="true">
          <circle class="track" cx="36" cy="36" r="${r}" />
          <circle class="bar" cx="36" cy="36" r="${r}" stroke-dasharray="${(value / 100) * c} ${c}" transform="rotate(-90 36 36)" />
        </svg>
        <div class="gauge-text"><strong>${escapeHtml(formatScore(score))}</strong><small>/ 100</small></div>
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
/* Sade dil kartı + Güvenli Çıkış Kapısı                               */
/* ------------------------------------------------------------------ */

const VERDICT = {
    danger: { cls: "v-danger", icon: ICONS.stop },
    caution: { cls: "v-caution", icon: ICONS.warn },
    safe: { cls: "v-safe", icon: ICONS.ok },
    info: { cls: "v-info", icon: ICONS.info }
};

export function renderCitizenReport(container, response, onAction) {
    const r = response.citizenReport;
    if (!r) {
        container.innerHTML = "";
        return;
    }

    const v = VERDICT[r.verdict] || VERDICT.info;
    const title = String(r.verdictTitle || "").replace(/^[^\p{L}]+/u, "");
    const target = targetUrlOf(response);
    let hostText = "";
    try { hostText = target ? new URL(target).host : ""; } catch { hostText = ""; }

    const reasonsHtml = r.reasons.length > 0
        ? `<div class="cz-block"><h4>Neden?</h4>${r.reasons.map((x) => `
            <div class="cz-reason ${x.severity === "critical" ? "critical" : ""}">
              <div class="cz-reason-text">${x.severity === "critical" ? ICONS.stop : ICONS.warn}<span>${escapeHtml(x.text)}</span></div>
              ${x.consequence ? `<div class="cz-consequence"><strong>Size Ne Olabilir?</strong><span>${escapeHtml(x.consequence)}</span></div>` : ""}
            </div>`).join("")}</div>`
        : "";

    const adviceHtml = r.advice.length > 0
        ? `<div class="cz-block"><h4>Ne Yapmalısınız?</h4><ul class="cz-list">${r.advice.map((a) => `<li>${escapeHtml(a)}</li>`).join("")}</ul></div>`
        : "";

    const passedHtml = r.passedChecks.length > 0
        ? `<div class="cz-block"><h4>Kontrol Ettiklerimiz</h4><ul class="cz-list icon-list ok">${r.passedChecks.map((p) => `<li>${ICONS.check}<span>${escapeHtml(p)}</span></li>`).join("")}</ul></div>`
        : "";

    const notCheckedHtml = r.notChecked.length > 0
        ? `<div class="cz-block"><h4>Kontrol Edemediklerimiz</h4><ul class="cz-list icon-list q">${r.notChecked.map((n) => `<li>${ICONS.question}<span>${escapeHtml(n)}</span></li>`).join("")}</ul></div>`
        : "";

    container.innerHTML = `
      <section class="card citizen-card ${v.cls} fade-in">
        <div class="cz-head">
          <div>
            <h3 class="cz-title">${v.icon}<span>${escapeHtml(title)}</span></h3>
            <p class="cz-sub">${escapeHtml(r.verdictSubtitle)}</p>
          </div>
          ${hostText ? `<span class="cz-host">Gideceği site: <strong>${escapeHtml(hostText)}</strong></span>` : ""}
        </div>
        <div class="cz-grid">
          <div>${reasonsHtml}${adviceHtml}</div>
          <div>${passedHtml}${notCheckedHtml}</div>
        </div>
        <div class="gate" id="safe-action-gate"></div>
        <p class="cz-foot">Bu açıklamadaki her cümle bağlantıda veya sitede gerçekten tespit edilen bir işarete dayanır; tahmin veya uydurma gerekçe yazılmaz.</p>
      </section>
    `;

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
          <div class="gate-line blocked">${ICONS.lock}<strong>Güvenli Çıkış Kapısı</strong>
            <span>— ${escapeHtml(report.blockReason || "Bu QR kodun açılması engellendi.")}</span>
            ${riskPill("High")}
            <span class="gate-actions"><button type="button" class="ghost-btn" data-act="cancel">Temizle</button></span>
          </div>`;
        container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("cancelled", null));
        return;
    }

    if (payload.payloadType !== "Url" || !payload.normalizedUrl) {
        container.innerHTML = `
          <div class="gate-line">${ICONS.lock}<strong>Güvenli Çıkış Kapısı</strong>
            <span class="muted">— Bu QR kod bir web bağlantısı değil (${escapeHtml(payload.payloadType)}); otomatik işlem başlatılmadı.</span>
            <span class="gate-actions"><button type="button" class="ghost-btn" data-act="cancel">Temizle</button></span>
          </div>`;
        container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("cancelled", null));
        return;
    }

    const target = targetUrlOf(response);
    if (!target) {
        container.innerHTML = `
          <div class="gate-line blocked">${ICONS.lock}<strong>Güvenli Çıkış Kapısı</strong>
            <span>— Güvensiz şema veya geçersiz adres nedeniyle açma engellendi.</span>
            ${riskPill("High")}
            <span class="gate-actions"><button type="button" class="ghost-btn" data-act="cancel">Temizle</button></span>
          </div>`;
        container.querySelector('[data-act="cancel"]').addEventListener("click", () => onAction("blocked_unsafe_scheme", null));
        return;
    }

    container.innerHTML = `
      <div class="gate-line">
        ${ICONS.lock}<strong>Güvenli Çıkış Kapısı</strong>
        <span class="muted">— Hedef Adres: <span class="mono">${escapeHtml(target)}</span></span>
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
        <div class="method-score">${gauge(a.score, a.riskLevel)}<div>${riskPill(a.riskLevel)}<div class="muted small">${escapeHtml(a.elapsedMs)} ms</div></div></div>
        <h4 class="mini-head">Tetiklenen Kural Ağırlıkları</h4>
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
        <svg class="radar" viewBox="0 0 120 120" aria-hidden="true">
          <circle cx="60" cy="60" r="56"/><circle cx="60" cy="60" r="40"/><circle cx="60" cy="60" r="24"/><circle cx="60" cy="60" r="8"/>
          <path class="sweep" d="M60 60 L104 26 A56 56 0 0 1 116 56 Z"/><path class="needle" d="M60 60 L104 26"/>
        </svg>
        <h3 class="method-title">Yöntem B — ML.NET Olasılık</h3>
        <div class="method-score">${gauge(b.score, b.riskLevel)}<div>${riskPill(b.riskLevel)}<div class="muted small">Olasılık: ${escapeHtml(prob)} · ${escapeHtml(b.elapsedMs)} ms</div></div></div>
        <div class="shap-box">
          <h4 class="mini-head">✨ Yapay Zekâ Karar Gerekçesi (SHAP)</h4>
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
        <div class="method-score">${gauge(c.score, c.riskLevel)}<div>${riskPill(c.riskLevel)}<div class="muted small">${escapeHtml(c.elapsedMs)} ms</div></div></div>
        <dl class="kv">
          <div><dt>Hibrit Ağırlık:</dt><dd>${escapeHtml(weights)}</dd></div>
          <div><dt>Doğrulanmış Kanıt:</dt><dd>${escapeHtml(c.verifiedExplanations.length)}</dd>
               <dt class="sep">Doğrulanamayan Kontrol:</dt><dd>${escapeHtml(c.unverifiedChecks.length)}</dd></div>
          <div><dt>Açık Onay Kapısı:</dt><dd>${c.requiresExplicitConfirmation ? "Zorunlu" : "Opsiyonel"}</dd></div>
          ${c.scoreFloorReason ? `<div class="floor"><dd>🔒 ${escapeHtml(c.scoreFloorReason)}</dd></div>` : ""}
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
    const n = trace.hops.length;
    const points = trace.hops.map((_, i) => {
        const x = n === 1 ? 150 : 12 + (i * 276) / (n - 1);
        const y = i % 2 === 0 ? 14 : 30;
        return [x, y];
    });
    const path = points.length > 1
        ? "M" + points.map(([x, y]) => `${x} ${y}`).join(" L")
        : "";
    const svg = `
      <svg class="hop-line" viewBox="0 0 300 44" preserveAspectRatio="none" aria-hidden="true">
        ${path ? `<path d="${path}" />` : `<path d="M12 22 L288 22" />`}
        ${points.map(([x, y], i) => `<circle cx="${x}" cy="${y}" r="5" class="${trace.hops[i].status === "Unverified" ? "bad" : ""}"/>`).join("")}
      </svg>`;
    const list = trace.hops.map((h) => `
        <div class="hop">
          <span class="muted">Adım ${escapeHtml(h.stepIndex)}:</span>
          <span class="mono">${escapeHtml(h.url)}</span>
          → <strong>${h.statusCode ? `HTTP ${escapeHtml(h.statusCode)}` : escapeHtml(h.status)}</strong>
          <span class="muted">[${escapeHtml(h.elapsedMs)} ms]</span>
          ${h.note ? `<div class="muted small">${escapeHtml(h.note)}</div>` : ""}
        </div>`).join("");
    container.innerHTML = detailCard(ICONS.link, "Yönlendirme Zinciri", `
        ${list}
        ${svg}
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
