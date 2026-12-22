import { analyzePayload, fetchHealth, logExperimentDecision } from "./api-client.js?v=20261222e";
import { knownDestinationsFor, rememberDestinations } from "./destination-memory.js?v=20261222e";
import { QrMatrix } from "./qr-matrix.js?v=20261222e";
import { EXTRA_CODES, SCENES, sceneCards } from "./scenes.js?v=20261222e";
import { CameraQrScanner, decodeImageFiles } from "./qr-scanner.js?v=20261222e";
import {
    applyModeVisibility,
    renderCitizenReport,
    renderComparisonOrSingleView,
    renderPageInspection,
    renderEvidenceAndUnverified,
    renderPayloadSummary,
    renderRedirectTrace,
    renderScannedCodes,
    renderSettings
} from "./renderers.js?v=20261222e";

const state = {
    mode: "Compare",
    sessionId: crypto.randomUUID ? crypto.randomUUID() : `sess-${Date.now()}`,
    decisionStartMs: 0,
    lastResponse: null,
    health: null
};

const MODE_LABELS = { Compare: "Karşılaştırma", MethodA: "Kural", MethodB: "ML.NET", MethodC: "Hibrit" };

const IDLE_TEXT = "Yazdığınız içerik burada QR olur";

const cameraScanner = new CameraQrScanner();

const $ = (id) => document.getElementById(id);
const healthStatusEl = $("health-status");
const manualInput = $("manual-payload-input");
const toggleRedirects = $("toggle-redirects");
const toggleInspect = $("toggle-inspect");
const toggleReputation = $("toggle-reputation");
const analyzeBtn = $("analyze-btn");
const errorBanner = $("error-banner");
const runMeta = $("run-meta");
const resultsSection = $("results-section");
const settingsPanel = $("settings-panel");
const settingsBody = $("settings-body");

const citizenReportContainer = $("citizen-report-container");
const scannedCodesContainer = $("scanned-codes-container");
const comparisonContainer = $("comparison-container");
const payloadSummaryContainer = $("payload-summary-container");
const redirectTraceContainer = $("redirect-trace-container");
const pageInspectionContainer = $("page-inspection-container");
const evidenceContainer = $("evidence-container");

const dropZone = $("drop-zone");
const imageInput = $("qr-image-input");
const imageStatus = $("image-decode-status");

const cameraVideo = $("camera-video");
const stage = $("stage");
const matrix = new QrMatrix($("stage-canvas"));
const cameraStartBtn = $("camera-start-btn");
const cameraStopBtn = $("camera-stop-btn");
const cameraStatus = $("camera-status");

// Boş alanda sitenin kendi adresi kodlanır; böylece ekrandaki desen her zaman gerçek bir QR'dır.
function drawInputAsQr() {
    matrix.showText(manualInput.value.trim() || location.origin);
}

function markNav(target) {
    document.querySelectorAll(".nav-link").forEach((l) => l.classList.toggle("active", l.getAttribute("href") === target));
}

function setVerdict(verdict) {
    if (verdict) {
        document.documentElement.dataset.verdict = verdict;
    } else {
        delete document.documentElement.dataset.verdict;
    }
    document.body.classList.toggle("has-result", Boolean(verdict));
    markNav(verdict ? "#rapor" : "#canli");
}

function showCameraInStage(on) {
    if (on === stage.classList.contains("live")) {
        return;
    }
    cameraVideo.hidden = !on;
    stage.classList.toggle("live", on);
    runMeta.textContent = on ? "QR kodu çerçevenin içine getirin" : IDLE_TEXT;
}

function showError(message) {
    errorBanner.textContent = message;
    errorBanner.hidden = false;
}

function clearError() {
    errorBanner.textContent = "";
    errorBanner.hidden = true;
}

function setBusy(busy) {
    analyzeBtn.disabled = busy;
    analyzeBtn.classList.toggle("busy", busy);
    stage.classList.toggle("scanning", busy);
    resultsSection.classList.toggle("stale", busy);
    matrix.setScanning(busy);
    analyzeBtn.querySelector("span").textContent = busy ? "Analiz ediliyor…" : "Açmadan analiz et";
}

function setActiveTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
        const active = btn.dataset.tab === tabName;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
    });

    document.querySelectorAll(".tab-panel").forEach((panel) => {
        const active = panel.id === `tab-${tabName}`;
        panel.hidden = !active;
        panel.classList.toggle("active", active);
    });

    if (tabName !== "camera") {
        stopCamera();
    }
}

function metaText(response) {
    const live = [toggleRedirects.checked, toggleInspect.checked, toggleReputation.checked].some(Boolean);
    return `${(response.totalElapsedMs / 1000).toLocaleString("tr-TR", { maximumFractionDigits: 1 })} saniyede incelendi · ${MODE_LABELS[state.mode]} · ${live ? "güvenli tarama" : "çevrimdışı analiz"}`;
}

// scan: kamera/görselden gelen yerleşim bilgisi; elle girişte null.
async function runAnalysis(scan = null) {
    clearError();
    const rawPayload = manualInput.value;
    if (!rawPayload || !rawPayload.trim()) {
        showError("Lütfen analiz edilecek bir QR içeriği girin veya görsel/kamera ile okutun.");
        return;
    }

    setBusy(true);
    drawInputAsQr();
    runMeta.textContent = "Bağlantı açılmadan inceleniyor…";

    try {
        // Üç yöntem her zaman birlikte hesaplanır; görünüm modu yalnızca ekranda hangi kartın görüneceğini seçer.
        const payloads = [rawPayload.trim(), ...(scan?.otherPayloads || [])];
        const response = await analyzePayload({
            rawPayload: rawPayload.trim(),
            scan,
            knownDestinations: knownDestinationsFor(payloads),
            mode: "Compare",
            traceRedirects: toggleRedirects.checked,
            inspectPage: toggleInspect.checked,
            checkReputation: toggleReputation.checked
        });

        state.lastResponse = response;
        rememberDestinations(response);
        if (response.scannedCodes?.length > 1) {
            manualInput.value = response.payload.rawText;
        }
        state.decisionStartMs = performance.now();

        const onAction = (action) => {
            logExperimentDecision({
                sessionId: state.sessionId,
                mode: state.mode,
                payloadType: response.payload.payloadType,
                riskLevel: response.methodC?.riskLevel || response.methodA?.riskLevel || response.methodB?.riskLevel || null,
                hybridScore: response.methodC?.score ?? null,
                userAction: action,
                decisionTimeMs: Math.round(performance.now() - state.decisionStartMs)
            });

            if (action === "opened_after_confirmation") {
                // Kullanıcı yeni hedefi bilerek kabul etti; bundan sonra karşılaştırma bu adresle yapılır.
                rememberDestinations(response, true);
            }

            if (action === "cancelled") {
                resultsSection.hidden = true;
                manualInput.value = "";
                setVerdict(null);
                drawInputAsQr();
                runMeta.textContent = IDLE_TEXT;
                stage.scrollIntoView({ behavior: "smooth", block: "center" });
            }
        };

        const verdict = response.citizenReport?.verdict || "info";
        // Düşük riskli küçük uyarılar da yeşil ekranda gösterilir; ünlem işareti ve uyarı metni kalır.
        setVerdict(response.citizenReport?.minorNotice ? "notice" : verdict);
        matrix.showVerdict(verdict);

        renderCitizenReport(citizenReportContainer, response, onAction);
        renderScannedCodes(scannedCodesContainer, response.scannedCodes);
        renderComparisonOrSingleView(comparisonContainer, response, state.mode);
        renderPayloadSummary(payloadSummaryContainer, response);
        renderRedirectTrace(redirectTraceContainer, response.redirectTrace);
        renderPageInspection(pageInspectionContainer, response.pageInspection);
        renderEvidenceAndUnverified(evidenceContainer, response);

        runMeta.textContent = metaText(response);
        resultsSection.hidden = false;
        citizenReportContainer.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
        setVerdict(null);
        resultsSection.hidden = true;
        runMeta.textContent = "Analiz tamamlanamadı";
        showError(err.message || "Analiz sırasında beklenmeyen bir hata oluştu.");
    } finally {
        setBusy(false);
    }
}

async function handleImageFiles(files) {
    if (!files || files.length === 0) {
        return;
    }

    clearError();
    imageStatus.textContent = "Görseldeki QR kod yerelde çözülüyor...";

    try {
        const { payload, scan } = await decodeImageFiles(files);
        manualInput.value = payload;
        imageStatus.textContent = `${scan.otherPayloads.length + 1} QR çözüldü. Bağlantı açılmadan analiz ediliyor...`;
        setActiveTab("manual");
        await runAnalysis(scan);
    } catch (err) {
        imageStatus.textContent = err.message;
        showError(err.message);
    }
}

function stopCamera() {
    cameraScanner.stop(cameraVideo);
    showCameraInStage(false);
    cameraStartBtn.hidden = false;
    cameraStopBtn.hidden = true;
}

async function loadHealth() {
    const txt = healthStatusEl.querySelector(".txt");
    try {
        const health = await fetchHealth();
        state.health = health;
        if (health.mlModelAvailable) {
            txt.textContent = "API Hazır • ML.NET Modeli Aktif";
            healthStatusEl.className = "health-pill health-ok";
        } else {
            txt.textContent = "API Hazır • ML Modeli Devre Dışı";
            healthStatusEl.className = "health-pill health-warn";
        }
        if (!settingsPanel.hidden) {
            renderSettings(settingsBody, health);
        }
    } catch {
        txt.textContent = "API bağlantısı kurulamadı";
        healthStatusEl.className = "health-pill health-err";
    }
}

/* ---------------- Olaylar ---------------- */

document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
});

document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
        state.mode = btn.dataset.mode;
        document.querySelectorAll(".mode-btn").forEach((other) => other.classList.toggle("active", other === btn));
        applyModeVisibility(comparisonContainer, state.mode);
        if (state.lastResponse && !resultsSection.hidden) {
            runMeta.textContent = metaText(state.lastResponse);
        }
    });
});

document.querySelectorAll(".sample-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
        // Hesap bağlama örneği sayfada yazılı durmaz; yoksa HELQ-R kendi adresini de bu saldırı sanır.
        manualInput.value = SCENES.find((s) => s.id === chip.dataset.scene)?.payload || chip.dataset.sample || "";
        runAnalysis();
    });
});

document.querySelectorAll(".nav-link").forEach((link) => {
    link.addEventListener("click", () => {
        if (link.hash) markNav(link.hash);
    });
});

$("settings-link").addEventListener("click", (e) => {
    e.preventDefault();
    settingsPanel.hidden = !settingsPanel.hidden;
    if (!settingsPanel.hidden) {
        renderSettings(settingsBody, state.health);
        loadHealth();
        settingsPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    }
});

$("settings-close").addEventListener("click", () => {
    settingsPanel.hidden = true;
});

analyzeBtn.addEventListener("click", () => runAnalysis());
manualInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        runAnalysis();
    }
});

imageInput.addEventListener("change", (e) => {
    handleImageFiles([...(e.target.files || [])]);
    imageInput.value = "";
});

dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
});

dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag-over");
});

dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    handleImageFiles([...(e.dataTransfer?.files || [])]);
});

cameraStartBtn.addEventListener("click", async () => {
    clearError();
    cameraStatus.textContent = "Kamera başlatılıyor...";
    cameraStartBtn.hidden = true;
    cameraStopBtn.hidden = false;
    showCameraInStage(true);

    try {
        await cameraScanner.start(
            cameraVideo,
            async ({ payload, scan }) => {
                stopCamera();
                manualInput.value = payload;
                cameraStatus.textContent = "QR okundu; bağlantı açılmadan analiz ediliyor.";
                setActiveTab("manual");
                await runAnalysis(scan);
            },
            (err) => {
                stopCamera();
                cameraStatus.textContent = err.message || "Kamera taraması sırasında hata oluştu.";
                showError(cameraStatus.textContent);
            }
        );
        cameraStatus.textContent = "QR kodu kameraya gösterin (otomatik yakalanır, bağlantı açılmaz).";
    } catch (err) {
        stopCamera();
        cameraStatus.textContent = err.message || "Kamera izni alınamadı.";
        showError(cameraStatus.textContent);
    }
});

cameraStopBtn.addEventListener("click", () => {
    stopCamera();
    cameraStatus.textContent = "Kamera durduruldu.";
});

let drawTimer = 0;
manualInput.addEventListener("input", () => {
    clearTimeout(drawTimer);
    drawTimer = setTimeout(drawInputAsQr, 90);
    const box = manualInput.getBoundingClientRect();
    matrix.lookAt({ x: box.left + Math.min(box.width, manualInput.value.length * 9), y: box.top + box.height / 2 });
});

window.addEventListener("pointermove", (e) => matrix.lookAt({ x: e.clientX, y: e.clientY }), { passive: true });

$("places-row").innerHTML = sceneCards("zararli-qr-kodlar.html");

drawInputAsQr();
loadHealth();

// "Zararlı QR kodlar" sayfasından gelen örnek (?ornek=kafe) doğrudan analiz edilir.
const example = [...SCENES, ...EXTRA_CODES].find((s) => s.id === new URLSearchParams(location.search).get("ornek"));
if (example) {
    history.replaceState(null, "", location.pathname);
    manualInput.value = example.payload;
    runAnalysis(example.scan || null);
}
// Kara listeler arka planda yüklenirken sağlık durumu birkaç kez tazelenir.
setTimeout(loadHealth, 15000);
setTimeout(loadHealth, 60000);

// ---------- Telefon kullanımı ----------
const isPhone = window.matchMedia("(pointer: coarse) and (max-width: 820px)").matches;
const scanFab = $("scan-fab");

function openCameraAndScan() {
    setActiveTab("camera");
    stage.scrollIntoView({ behavior: "smooth", block: "center" });
    cameraStartBtn.click();
}

if (isPhone) {
    // Telefonda en sık kullanım kamera ile okutmak: kamera sekmesi açık başlar.
    if (!example) setActiveTab("camera");
}

if (scanFab) {
    scanFab.addEventListener("click", openCameraAndScan);
    // Giriş kartı ekrandayken kamera düğmesi zaten görünür; yüzen düğme yalnızca aşağı inince çıkar.
    new IntersectionObserver(([entry]) => scanFab.classList.toggle("away", entry.isIntersecting))
        .observe(document.querySelector(".input-card"));
}

if ("serviceWorker" in navigator && window.isSecureContext) {
    window.addEventListener("load", () => {
        navigator.serviceWorker.register("sw.js").catch(() => { /* uygulama kabuğu isteğe bağlıdır */ });
    });
}
