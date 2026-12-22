import { decodeAllCodes, reassembleSplitCode, reassembleSplitFiles } from "./qr-forensics.js?v=20261222b";

const MAX_FILES = 6;

async function loadFileToCanvas(file) {
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  const draw = (source, width, height) => {
    canvas.width = width;
    canvas.height = height;
    // Saydam PNG'lerde boş alan siyah okunmasın diye zemin beyazdır.
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(source, 0, 0);
  };

  if ("createImageBitmap" in window) {
    const bitmap = await createImageBitmap(file);
    try {
      draw(bitmap, bitmap.width, bitmap.height);
    } finally {
      bitmap.close();
    }
    return canvas;
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Görsel dosyası yüklenemedi."));
      el.src = objectUrl;
    });
    draw(img, img.naturalWidth, img.naturalHeight);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
  return canvas;
}

// Okunan kodları sunucunun beklediği biçime çevirir: { payload, scan }.
function toScanResult(codes, layout, reassembled) {
  return {
    payload: codes[0],
    scan: {
      layout: codes.length > 1 ? layout : "Single",
      otherPayloads: codes.slice(1),
      reassembledFromParts: reassembled
    }
  };
}

// Bir veya birden fazla görseldeki tüm kodları okur; hiçbiri okunamazsa bölünmüş QR parçalarını birleştirmeyi dener.
export async function decodeImageFiles(fileList) {
  const files = [...(fileList || [])].slice(0, MAX_FILES);
  if (files.length === 0) {
    throw new Error("Lütfen bir görsel dosyası seçin.");
  }
  if (!("BarcodeDetector" in window) && typeof window.jsQR !== "function") {
    throw new Error("Tarayıcı QR çözücüsü (BarcodeDetector / jsQR) yüklenemedi.");
  }

  const canvases = [];
  for (const file of files) {
    canvases.push(await loadFileToCanvas(file));
  }

  const codes = [];
  let nested = false;
  for (const canvas of canvases) {
    const found = await decodeAllCodes(canvas);
    nested = nested || found.nested;
    codes.push(...found.codes.filter((c) => !codes.includes(c)));
  }
  if (codes.length > 0) {
    return toScanResult(codes, nested ? "Nested" : "Multiple", false);
  }

  let joined = null;
  for (const canvas of canvases) {
    joined = joined || reassembleSplitCode(canvas);
  }
  joined = joined || reassembleSplitFiles(canvases);
  if (joined) {
    return toScanResult([joined], "Single", true);
  }

  throw new Error(files.length > 1
    ? "Seçilen görsellerde geçerli bir QR kod bulunamadı; parçalar birleştirilerek de okunamadı."
    : "Seçilen görselde geçerli bir QR kod bulunamadı. QR iki parçaya bölünmüşse iki görseli birlikte seçin.");
}

export class CameraQrScanner {
  constructor() {
    this._stream = null;
    this._running = false;
    this._timerId = null;
  }

  async start(videoElement, onDecoded, onError) {
    this.stop();

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      throw new Error("Bu tarayıcı kamera erişimini desteklemiyor.");
    }

    this._stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false
    });

    videoElement.srcObject = this._stream;
    await videoElement.play();
    this._running = true;

    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });

    const seen = [];
    let nested = false;
    let framesAfterFirst = 0;
    let tickCount = 0;

    const tick = async () => {
      if (!this._running) {
        return;
      }

      try {
        if (videoElement.readyState >= 2 && videoElement.videoWidth > 0 && videoElement.videoHeight > 0) {
          tickCount += 1;
          canvas.width = videoElement.videoWidth;
          canvas.height = videoElement.videoHeight;
          ctx.drawImage(videoElement, 0, 0, canvas.width, canvas.height);

          const found = await decodeAllCodes(canvas, tickCount % 3 === 0);
          if (found.codes.length > 0) {
            for (const code of found.codes) {
              if (!seen.includes(code)) seen.push(code);
            }
            nested = nested || found.nested;
            framesAfterFirst += 1;
            // İç içe kodlarda kare kare farklı kod okunabilir; karar vermeden önce bir kare daha bakılır.
            if (nested || framesAfterFirst >= 2) {
              this.stop(videoElement);
              onDecoded(toScanResult(seen, nested ? "Nested" : "Multiple", false));
              return;
            }
          }
        }
      } catch (err) {
        this.stop(videoElement);
        onError(err);
        return;
      }

      this._timerId = window.setTimeout(tick, 220);
    };

    this._timerId = window.setTimeout(tick, 220);
  }

  stop(videoElement) {
    this._running = false;
    if (this._timerId !== null) {
      clearTimeout(this._timerId);
      this._timerId = null;
    }

    if (this._stream) {
      for (const track of this._stream.getTracks()) {
        track.stop();
      }
      this._stream = null;
    }

    if (videoElement) {
      videoElement.srcObject = null;
    }
  }
}
