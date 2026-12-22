// Okutulan her QR'ın ilk gittiği adresi yalnızca bu cihazda (localStorage) saklar.
// Aynı kod sonradan başka bir siteye gitmeye başlarsa sunucu bu kayda bakarak uyarı üretir.
const STORAGE_KEY = "helqr-first-destinations";
const MAX_ENTRIES = 200;

function load() {
  try {
    const entries = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    return new Map(Array.isArray(entries) ? entries : []);
  } catch {
    return new Map();
  }
}

function save(map) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify([...map].slice(-MAX_ENTRIES)));
  } catch {
    // Gizli sekmede veya dolu depolamada kayıt tutulamaz; analiz yine de çalışır.
  }
}

export function knownDestinationsFor(payloads) {
  const map = load();
  return Object.fromEntries(payloads.filter((p) => map.has(p)).map((p) => [p, map.get(p)]));
}

// İlk hedef korunur; replace yalnızca kullanıcı yeni hedefi bilerek kabul ettiğinde true verilir.
export function rememberDestinations(response, replace = false) {
  const trace = response.redirectTrace;
  const seen = (response.scannedCodes || []).map((c) => [c.rawText.trim(), c.finalUrl]);
  if (trace?.completed) {
    seen.push([response.payload.rawText.trim(), trace.finalUrl]);
  }

  const map = load();
  for (const [payload, url] of seen) {
    if (url && (replace || !map.has(payload))) {
      map.set(payload, { url, firstSeenUtc: new Date().toISOString() });
    }
  }
  save(map);
}
