// QR görüntü incelemesi: bir görüntüdeki tüm kodları bulur, iç içe kodu ayırt eder ve bölünmüş kodu birleştirir.
// Her şey tarayıcıda çalışır; görüntü cihazdan çıkmaz.

const MAX_CODES = 5;
const MAX_SCAN_SIDE = 1600;

function newCanvas(width, height) {
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(width));
  canvas.height = Math.max(1, Math.round(height));
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  return { canvas, ctx };
}

// Kaynağın bir bölümünü beyaz kenar boşluğuyla ve istenen ölçekte kopyalar.
function crop(source, x, y, w, h, scale = 1, margin = 0) {
  const out = newCanvas(w * scale + 2 * margin, h * scale + 2 * margin);
  out.ctx.imageSmoothingEnabled = scale < 1;
  out.ctx.drawImage(source, x, y, w, h, margin, margin, w * scale, h * scale);
  return out.canvas;
}

function readJsQr(canvas) {
  if (typeof window.jsQR !== "function") return null;
  const { width, height } = canvas;
  const image = canvas.getContext("2d", { willReadFrequently: true }).getImageData(0, 0, width, height);
  const hit = window.jsQR(image.data, width, height);
  if (!hit || !hit.data) return null;
  const l = hit.location;
  return { data: hit.data, quad: [l.topLeftCorner, l.topRightCorner, l.bottomRightCorner, l.bottomLeftCorner] };
}

async function readNative(canvas) {
  if (!("BarcodeDetector" in window)) return [];
  try {
    const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
    const hits = await detector.detect(canvas);
    return hits.filter((h) => h.rawValue).map((h) => ({ data: h.rawValue, quad: h.cornerPoints }));
  } catch {
    return []; // Desteklenmiyor veya yakalanamadı; jsQR devam eder.
  }
}

function box(quad) {
  const xs = quad.map((p) => p.x);
  const ys = quad.map((p) => p.y);
  const x = Math.min(...xs);
  const y = Math.min(...ys);
  return { x, y, w: Math.max(...xs) - x, h: Math.max(...ys) - y };
}

function isInside(inner, outer) {
  const a = box(inner.quad);
  const b = box(outer.quad);
  const cx = a.x + a.w / 2;
  const cy = a.y + a.h / 2;
  return a.w * a.h < b.w * b.h * 0.5 && cx > b.x && cx < b.x + b.w && cy > b.y && cy < b.y + b.h;
}

// Bir kodun ortasına yerleştirilmiş ikinci kodu arar.
function readInner(canvas, outer) {
  const b = box(outer.quad);
  for (const part of [0.6, 0.45, 0.33]) {
    const w = b.w * part;
    const h = b.h * part;
    const x = b.x + (b.w - w) / 2;
    const y = b.y + (b.h - h) / 2;
    const scale = Math.max(1, Math.min(4, 480 / Math.max(w, h)));
    const margin = 24;
    const hit = readJsQr(crop(canvas, x, y, w, h, scale, margin));
    if (hit && hit.data !== outer.data) {
      return { data: hit.data, quad: hit.quad.map((p) => ({ x: x + (p.x - margin) / scale, y: y + (p.y - margin) / scale })) };
    }
  }
  return null;
}

// Görüntüdeki ayrı blokları tek tek okur; yan yana duran kodlar birlikte bakıldığında birbirini bozar.
function readBlocks(canvas) {
  const map = darkMap(canvas);
  const hits = [];
  const tried = [];
  for (const cell of cellSizes(map)) {
    for (const b of findBlocks(map, cell)) {
      // Neredeyse tüm görüntüyü kaplayan blok zaten bütün olarak tarandı; aynı blok ikinci kez okunmaz.
      if (b.w * b.h > map.width * map.height * 0.85 || tried.length >= 10 || tried.some((t) => sameArea(b, t))) continue;
      tried.push(b);
      const ratio = b.w / b.h;
      if (ratio < 0.6 || ratio > 1.6 || hits.some((h) => isInside({ quad: corners(b) }, h) || sameArea(b, box(h.quad)))) continue;
      const margin = Math.round(Math.max(b.w, b.h) * 0.12);
      const hit = readJsQr(crop(canvas, b.x, b.y, b.w, b.h, 1, margin));
      if (hit) hits.push({ data: hit.data, quad: hit.quad.map((p) => ({ x: p.x + b.x - margin, y: p.y + b.y - margin })) });
    }
  }
  return hits;
}

function cellSizes(map) {
  const side = Math.max(map.width, map.height);
  return new Set([0.003, 0.006, 0.012, 0.025].map((f) => Math.max(2, Math.round(side * f))));
}

function corners(b) {
  return [{ x: b.x, y: b.y }, { x: b.x + b.w, y: b.y }, { x: b.x + b.w, y: b.y + b.h }, { x: b.x, y: b.y + b.h }];
}

function sameArea(a, b) {
  const tolerance = Math.max(a.w, a.h) * 0.1;
  return Math.abs(a.x - b.x) < tolerance && Math.abs(a.y - b.y) < tolerance &&
    Math.abs(a.w - b.w) < tolerance && Math.abs(a.h - b.h) < tolerance;
}

// thorough=false, kamera karelerinde kod yokken işlemciyi yormamak için blok taramasını atlar.
export async function decodeAllCodes(source, thorough = true) {
  const scale = Math.min(1, MAX_SCAN_SIDE / Math.max(source.width, source.height));
  let canvas = scale < 1 ? crop(source, 0, 0, source.width, source.height, scale) : source;
  let first = await readNative(canvas);
  if (first.length === 0) {
    let hit = readJsQr(canvas);
    if (!hit && scale < 1) {
      canvas = source; // Büyük fotoğraftaki küçük kod küçültmede kaybolmuş olabilir.
      hit = readJsQr(canvas);
    }
    if (hit) first = [hit];
  }
  if (thorough || first.length > 0) {
    first = [...first, ...readBlocks(canvas)];
  }
  if (first.length === 0) {
    return { codes: [], nested: false };
  }

  const found = [];
  const add = (hit) => {
    if (hit && !found.some((f) => f.data === hit.data)) found.push(hit);
  };
  const work = crop(canvas, 0, 0, canvas.width, canvas.height);
  const workCtx = work.getContext("2d", { willReadFrequently: true });
  let queue = first;
  // Okunan her kod beyazla kapatılıp tekrar bakılır; böylece altında veya yanında kalan kod ortaya çıkar.
  for (let round = 0; round < MAX_CODES && queue.length > 0; round += 1) {
    for (const hit of queue) {
      add(hit);
      add(readInner(canvas, hit));
      workCtx.fillStyle = "#fff";
      workCtx.beginPath();
      hit.quad.forEach((p, i) => (i === 0 ? workCtx.moveTo(p.x, p.y) : workCtx.lineTo(p.x, p.y)));
      workCtx.closePath();
      workCtx.fill();
    }
    const next = readJsQr(work);
    queue = next ? [next] : [];
  }

  const codes = found.slice(0, MAX_CODES);
  const nested = codes.some((a) => codes.some((b) => a !== b && isInside(a, b)));
  return { codes: codes.map((c) => c.data), nested };
}

/* ---------------- Bölünmüş QR ---------------- */

function darkMap(canvas) {
  const { width, height } = canvas;
  const px = canvas.getContext("2d", { willReadFrequently: true }).getImageData(0, 0, width, height).data;
  const dark = new Uint8Array(width * height);
  for (let i = 0, p = 0; i < dark.length; i += 1, p += 4) {
    dark[i] = px[p] * 0.299 + px[p + 1] * 0.587 + px[p + 2] * 0.114 < 128 ? 1 : 0;
  }
  return { dark, width, height };
}

// Birbirine yakın koyu bölgeleri tek parça sayarak görüntüdeki blokların sınırlarını çıkarır.
function findBlocks(map, cell) {
  const cols = Math.ceil(map.width / cell);
  const rows = Math.ceil(map.height / cell);
  const grid = new Array(cols * rows).fill(null);
  for (let y = 0; y < map.height; y += 1) {
    for (let x = 0; x < map.width; x += 1) {
      if (!map.dark[y * map.width + x]) continue;
      const k = Math.floor(y / cell) * cols + Math.floor(x / cell);
      const b = grid[k];
      if (!b) grid[k] = { x0: x, y0: y, x1: x, y1: y };
      else {
        if (x < b.x0) b.x0 = x;
        if (x > b.x1) b.x1 = x;
        b.y1 = y;
      }
    }
  }

  const blocks = [];
  for (let k = 0; k < grid.length; k += 1) {
    if (!grid[k]) continue;
    const merged = { ...grid[k] };
    const stack = [k];
    grid[k] = null;
    while (stack.length > 0) {
      const c = stack.pop();
      const cx = c % cols;
      const cy = Math.floor(c / cols);
      for (let ny = Math.max(0, cy - 1); ny <= Math.min(rows - 1, cy + 1); ny += 1) {
        for (let nx = Math.max(0, cx - 1); nx <= Math.min(cols - 1, cx + 1); nx += 1) {
          const n = ny * cols + nx;
          const b = grid[n];
          if (!b) continue;
          merged.x0 = Math.min(merged.x0, b.x0);
          merged.y0 = Math.min(merged.y0, b.y0);
          merged.x1 = Math.max(merged.x1, b.x1);
          merged.y1 = Math.max(merged.y1, b.y1);
          grid[n] = null;
          stack.push(n);
        }
      }
    }
    const w = merged.x1 - merged.x0 + 1;
    const h = merged.y1 - merged.y0 + 1;
    if (Math.max(w, h) >= 40 && Math.min(w, h) >= 12) blocks.push({ x: merged.x0, y: merged.y0, w, h });
  }
  return blocks.sort((a, b) => b.w * b.h - a.w * a.h).slice(0, 6);
}

// İki parçayı boşluksuz yan yana (veya alt alta) koyup okumayı dener.
function readJoined(a, b, sideBySide) {
  const ratio = sideBySide ? a.h / b.h : a.w / b.w;
  const bw = b.w * ratio;
  const bh = b.h * ratio;
  const w = sideBySide ? a.w + bw : a.w;
  const h = sideBySide ? a.h : a.h + bh;
  if (w / h < 0.8 || w / h > 1.25) return null; // QR karedir; kareye benzemeyen birleşim denenmez.

  const target = Math.max(1, Math.min(3, 400 / Math.max(w, h)));
  const margin = Math.round(Math.max(w, h) * target * 0.12);
  const out = newCanvas(w * target + 2 * margin, h * target + 2 * margin);
  out.ctx.imageSmoothingEnabled = false;
  out.ctx.drawImage(a.canvas, a.x, a.y, a.w, a.h, margin, margin, a.w * target, a.h * target);
  out.ctx.drawImage(
    b.canvas, b.x, b.y, b.w, b.h,
    margin + (sideBySide ? a.w * target : 0), margin + (sideBySide ? 0 : a.h * target),
    bw * target, bh * target);
  return readJsQr(out.canvas)?.data || null;
}

function overlap(a0, aLen, b0, bLen) {
  return (Math.min(a0 + aLen, b0 + bLen) - Math.max(a0, b0)) / Math.min(aLen, bLen);
}

// Tek görselde, aralarında boşluk bulunan iki parçayı arar ve birleştirir.
export function reassembleSplitCode(source) {
  const scale = Math.min(1, MAX_SCAN_SIDE / Math.max(source.width, source.height));
  const canvas = scale < 1 ? crop(source, 0, 0, source.width, source.height, scale) : source;
  const map = darkMap(canvas);

  for (const cell of cellSizes(map)) {
    const blocks = findBlocks(map, cell);
    for (const a of blocks) {
      for (const b of blocks) {
        if (a === b) continue;
        if (b.x >= a.x + a.w && overlap(a.y, a.h, b.y, b.h) > 0.8) {
          // Aynı satırdaki parçalar ortak yüksekliğe tamamlanır; son satırı boş kalan parça kaymaz.
          const y = Math.min(a.y, b.y);
          const h = Math.max(a.y + a.h, b.y + b.h) - y;
          const hit = readJoined({ canvas, x: a.x, y, w: a.w, h }, { canvas, x: b.x, y, w: b.w, h }, true) ||
            readJoined({ canvas, ...a }, { canvas, ...b }, true);
          if (hit) return hit;
        }
        if (b.y >= a.y + a.h && overlap(a.x, a.w, b.x, b.w) > 0.8) {
          const x = Math.min(a.x, b.x);
          const w = Math.max(a.x + a.w, b.x + b.w) - x;
          const hit = readJoined({ canvas, x, y: a.y, w, h: a.h }, { canvas, x, y: b.y, w, h: b.h }, false) ||
            readJoined({ canvas, ...a }, { canvas, ...b }, false);
          if (hit) return hit;
        }
      }
    }
  }
  return null;
}

function contentBox(canvas) {
  const map = darkMap(canvas);
  let x0 = map.width, y0 = map.height, x1 = -1, y1 = -1;
  for (let y = 0; y < map.height; y += 1) {
    for (let x = 0; x < map.width; x += 1) {
      if (!map.dark[y * map.width + x]) continue;
      if (x < x0) x0 = x;
      if (x > x1) x1 = x;
      if (y < y0) y0 = y;
      if (y > y1) y1 = y;
    }
  }
  return x1 < 0 ? null : { canvas, x: x0, y: y0, w: x1 - x0 + 1, h: y1 - y0 + 1 };
}

// Ayrı dosyalar halinde verilen iki parçayı her sıra ve yönde birleştirmeyi dener.
export function reassembleSplitFiles(canvases) {
  const parts = canvases.map(contentBox).filter(Boolean);
  for (const a of parts) {
    for (const b of parts) {
      if (a === b) continue;
      const tallA = { ...a, y: 0, h: a.canvas.height };
      const tallB = { ...b, y: 0, h: b.canvas.height };
      const wideA = { ...a, x: 0, w: a.canvas.width };
      const wideB = { ...b, x: 0, w: b.canvas.width };
      const hit = readJoined(a, b, true) || readJoined(a, b, false) ||
        readJoined(tallA, tallB, true) || readJoined(wideA, wideB, false);
      if (hit) return hit;
    }
  }
  return null;
}
