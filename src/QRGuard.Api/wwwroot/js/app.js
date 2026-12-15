import { analyzePayload, fetchHealth, logExperimentDecision } from "./api-client.js?v=20261215c";
import { CameraQrScanner, decodeImageFile } from "./qr-scanner.js?v=20261215c";
import {
    applyModeVisibility,
    renderCitizenReport,
    renderComparisonOrSingleView,
    renderPageInspection,
    renderEvidenceAndUnverified,
    renderPayloadSummary,
    renderRedirectTrace,
    renderSettings
} from "./renderers.js?v=20261215c";

const state = {
    mode: "Compare",
    sessionId: crypto.randomUUID ? crypto.randomUUID() : `sess-${Date.now()}`,
    decisionStartMs: 0,
    lastResponse: null,
    health: null
};

const MODE_LABELS = { Compare: "Karşılaştırma", MethodA: "Kural", MethodB: "ML.NET", MethodC: "Hibrit" };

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
const comparisonContainer = $("comparison-container");
const payloadSummaryContainer = $("payload-summary-container");
const redirectTraceContainer = $("redirect-trace-container");
const pageInspectionContainer = $("page-inspection-container");
const evidenceContainer = $("evidence-container");

const dropZone = $("drop-zone");
const imageInput = $("qr-image-input");
const imageStatus = $("image-decode-status");

const cameraVideo = $("camera-video");
const cameraStartBtn = $("camera-start-btn");
const cameraStopBtn = $("camera-stop-btn");
const cameraStatus = $("camera-status");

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
    analyzeBtn.querySelector("span").textContent = busy ? "Analiz ediliyor…" : "ANALİZ ET (Bağlantıyı Açmadan)";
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
    return `Toplam Süre: ${response.totalElapsedMs} ms  •  Analiz Modu: ${MODE_LABELS[state.mode]}  •  Durum: ${live ? "Güvenli Tarama" : "Çevrimdışı Analiz"}`;
}

async function runAnalysis() {
    clearError();
    const rawPayload = manualInput.value;
    if (!rawPayload || !rawPayload.trim()) {
        showError("Lütfen analiz edilecek bir QR içeriği girin veya görsel/kamera ile okutun.");
        return;
    }

    setBusy(true);
    runMeta.textContent = "Analiz ediliyor…";

    try {
        // Üç yöntem her zaman birlikte hesaplanır; görünüm modu yalnızca ekranda hangi kartın görüneceğini seçer.
        const response = await analyzePayload({
            rawPayload: rawPayload.trim(),
            mode: "Compare",
            traceRedirects: toggleRedirects.checked,
            inspectPage: toggleInspect.checked,
            checkReputation: toggleReputation.checked
        });

        state.lastResponse = response;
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

            if (action === "cancelled") {
                resultsSection.hidden = true;
                manualInput.value = "";
                runMeta.textContent = "Analiz için bir QR içeriği girin";
            }
        };

        renderCitizenReport(citizenReportContainer, response, onAction);
        renderComparisonOrSingleView(comparisonContainer, response, state.mode);
        renderPayloadSummary(payloadSummaryContainer, response);
        renderRedirectTrace(redirectTraceContainer, response.redirectTrace);
        renderPageInspection(pageInspectionContainer, response.pageInspection);
        renderEvidenceAndUnverified(evidenceContainer, response);

        runMeta.textContent = metaText(response);
        resultsSection.hidden = false;
        citizenReportContainer.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
        runMeta.textContent = "Analiz tamamlanamadı";
        showError(err.message || "Analiz sırasında beklenmeyen bir hata oluştu.");
    } finally {
        setBusy(false);
    }
}

async function handleImageFile(file) {
    if (!file) {
        return;
    }

    clearError();
    imageStatus.textContent = "Görseldeki QR kod yerelde çözülüyor...";

    try {
        const decoded = await decodeImageFile(file);
        manualInput.value = decoded;
        imageStatus.textContent = `QR çözüldü (${decoded.length} karakter). Bağlantı açılmadan analiz ediliyor...`;
        setActiveTab("manual");
        await runAnalysis();
    } catch (err) {
        imageStatus.textContent = err.message;
        showError(err.message);
    }
}

function stopCamera() {
    cameraScanner.stop(cameraVideo);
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
        manualInput.value = chip.dataset.sample || "";
        runAnalysis();
    });
});

document.querySelectorAll(".nav-link").forEach((link) => {
    link.addEventListener("click", () => {
        document.querySelectorAll(".nav-link").forEach((l) => l.classList.toggle("active", l === link));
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

analyzeBtn.addEventListener("click", runAnalysis);
manualInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        runAnalysis();
    }
});

imageInput.addEventListener("change", (e) => {
    const file = e.target.files?.[0];
    handleImageFile(file);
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
    handleImageFile(e.dataTransfer?.files?.[0]);
});

cameraStartBtn.addEventListener("click", async () => {
    clearError();
    cameraStatus.textContent = "Kamera başlatılıyor...";
    cameraStartBtn.hidden = true;
    cameraStopBtn.hidden = false;

    try {
        await cameraScanner.start(
            cameraVideo,
            async (decoded) => {
                stopCamera();
                manualInput.value = decoded;
                cameraStatus.textContent = "QR okundu; bağlantı açılmadan analiz ediliyor.";
                setActiveTab("manual");
                await runAnalysis();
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

loadHealth();
// Kara listeler arka planda yüklenirken sağlık durumu birkaç kez tazelenir.
setTimeout(loadHealth, 15000);
setTimeout(loadHealth, 60000);

// ---------- Telefon kullanımı ----------
const isPhone = window.matchMedia("(pointer: coarse) and (max-width: 820px)").matches;
const scanFab = $("scan-fab");

function openCameraAndScan() {
    setActiveTab("camera");
    document.getElementById("tab-camera").scrollIntoView({ behavior: "smooth", block: "center" });
    cameraStartBtn.click();
}

if (isPhone) {
    // Telefonda en sık kullanım kamera ile okutmak: kamera sekmesi açık başlar.
    setActiveTab("camera");
}

if (scanFab) {
    scanFab.addEventListener("click", openCameraAndScan);
}

if ("serviceWorker" in navigator && window.isSecureContext) {
    window.addEventListener("load", () => {
        navigator.serviceWorker.register("sw.js").catch(() => { /* uygulama kabuğu isteğe bağlıdır */ });
    });
}
