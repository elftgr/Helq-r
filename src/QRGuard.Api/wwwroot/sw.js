// HELQ-R uygulama kabuğu: arayüz dosyaları önbellekten hızlı açılır, analiz istekleri her zaman sunucuya gider.
const SHELL = "helqr-shell-20261222e";
const SHELL_FILES = ["./", "index.html", "manifest.webmanifest", "vendor/jsQR.js", "icons/icon-192.png", "fonts/rubik-latin-wght-normal.woff2", "fonts/rubik-latin-ext-wght-normal.woff2"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(SHELL).then((c) => c.addAll(SHELL_FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== SHELL).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")) {
    return; // analiz ve sağlık istekleri önbelleğe alınmaz
  }
  // Önce ağ (her zaman güncel tasarım), ağ yoksa kayıtlı kopya.
  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(SHELL).then((c) => c.put(event.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(event.request).then((hit) => hit || caches.match("index.html")))
  );
});
