// Canlı QR: gerçek bir QR kodun modüllerini tuval üzerinde canlandırır.
// Aynı ızgara önce okunan kodu, tarama sırasında tarama çizgisini, sonuçta karar simgesini gösterir.
const MAX_MODULES = 57;
const GLYPH_MODULES = 25;
const SHIELD = "M50 3 L91 17 V50 C91 75 73 91 50 98 C27 91 9 75 9 50 V17 Z";
const MARKS = {
    safe: "M30 51 L45 66 L71 37",
    danger: "M35 35 L65 65 M65 35 L35 65",
    caution: "M50 27 V56 M50 74 V74.1",
    info: "M50 47 V74 M50 29 V29.1"
};

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

// Metni gerçek QR modüllerine çevirir; ekrana sığmayacak kadar yoğunsa null döner.
function encode(text) {
    if (typeof window.qrcode !== "function") return null;
    window.qrcode.stringToBytes = window.qrcode.stringToBytesFuncs?.["UTF-8"] || window.qrcode.stringToBytes;
    for (const level of ["M", "L"]) {
        try {
            const qr = window.qrcode(0, level);
            qr.addData(text, "Byte");
            qr.make();
            const n = qr.getModuleCount();
            if (n > MAX_MODULES) continue;
            const inEye = (r, c) => (r < 7 && (c < 7 || c >= n - 7)) || (r >= n - 7 && c < 7);
            const bits = new Uint8Array(n * n);
            for (let r = 0; r < n; r++) {
                for (let c = 0; c < n; c++) bits[r * n + c] = qr.isDark(r, c) && !inEye(r, c) ? 1 : 0;
            }
            return { n, bits };
        } catch {
            // Bu düzeyde sığmadı; bir sonraki denenir.
        }
    }
    return null;
}

function rasterizeGlyph(verdict) {
    const n = GLYPH_MODULES;
    const scale = 4;
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = n * scale;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.scale((n * scale) / 100, (n * scale) / 100);
    ctx.fill(new Path2D(SHIELD));
    ctx.globalCompositeOperation = "destination-out";
    ctx.lineWidth = 12;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.stroke(new Path2D(MARKS[verdict] || MARKS.info));
    const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const bits = new Uint8Array(n * n);
    for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
            let sum = 0;
            for (let y = 0; y < scale; y++) {
                for (let x = 0; x < scale; x++) sum += data[((r * scale + y) * n * scale + c * scale + x) * 4 + 3];
            }
            bits[r * n + c] = sum > 127 * scale * scale ? 1 : 0;
        }
    }
    return { n, bits };
}

export class QrMatrix {
    constructor(canvas) {
        this.canvas = canvas;
        this.ctx = canvas.getContext("2d");
        this.n = 0;
        this.now = new Float32Array(0);
        this.goal = new Uint8Array(0);
        this.wait = new Float32Array(0);
        this.eyes = 0;
        this.eyesGoal = 0;
        this.look = { x: 0, y: 0 };
        this.pointer = null;
        this.scanning = false;
        this.scanStart = 0;
        this.visible = false;
        this.frame = 0;

        this.readColors();
        this.resizeObserver = new ResizeObserver(() => this.resize());
        this.resizeObserver.observe(canvas);
        this.visibility = new IntersectionObserver(([entry]) => {
            this.visible = entry.isIntersecting;
            this.wake();
        });
        this.visibility.observe(canvas);
    }

    destroy() {
        cancelAnimationFrame(this.frame);
        this.resizeObserver.disconnect();
        this.visibility.disconnect();
    }

    readColors() {
        const style = getComputedStyle(this.canvas);
        this.ink = style.color;
        this.accent = style.getPropertyValue("--scan").trim() || style.color;
    }

    resize() {
        const box = this.canvas.getBoundingClientRect();
        const ratio = Math.min(window.devicePixelRatio || 1, 2);
        this.size = Math.max(1, Math.round(box.width * ratio));
        this.canvas.width = this.canvas.height = this.size;
        this.wake();
    }

    showText(text) {
        const code = encode(text);
        if (code) this.morph(code, 1);
    }

    showVerdict(verdict) {
        this.scanning = false;
        this.morph(rasterizeGlyph(verdict), 0);
    }

    // Izgara boyu değişse de modüller en yakın eski komşularından başlayarak yeni şekle geçer.
    morph({ n, bits }, eyes) {
        const before = this.now;
        const old = this.n;
        const next = new Float32Array(n * n);
        const wait = new Float32Array(n * n);
        const start = performance.now();
        for (let r = 0; r < n; r++) {
            for (let c = 0; c < n; c++) {
                const i = r * n + c;
                if (old) next[i] = before[Math.floor((r * old) / n) * old + Math.floor((c * old) / n)];
                const reach = Math.hypot(r - n / 2, c - n / 2) / n;
                wait[i] = start + reach * 420 + Math.random() * 160;
            }
        }
        this.n = n;
        this.now = next;
        this.goal = bits;
        this.wait = wait;
        this.eyesGoal = eyes;
        this.wake();
    }

    setScanning(on) {
        if (on && !this.scanning) this.scanStart = performance.now();
        this.scanning = on;
        this.wake();
    }

    // Gözler imleci, yazı yazılırken de giriş alanını izler. Kayma yarım modülün altında kalır ki desen okunabilsin.
    lookAt(point) {
        this.pointer = point;
        this.wake();
    }

    wake() {
        if (!this.frame && this.visible && this.n && this.size) {
            this.frame = requestAnimationFrame((t) => this.draw(t));
        }
    }

    draw(t) {
        this.frame = 0;
        const { ctx, n, size } = this;
        const still = reducedMotion.matches;
        const unit = size / n;
        const scanY = this.scanning && !still ? (0.5 - 0.5 * Math.cos((t - this.scanStart) / 620)) * n : -99;
        const sweep = ((t / 26) % (n * 5)) - n * 0.5;
        const alive = this.eyesGoal === 1 && !still;

        let px = -99;
        let py = -99;
        let box = null;
        if (this.pointer && alive) {
            box = this.canvas.getBoundingClientRect();
            px = ((this.pointer.x - box.left) / box.width) * n;
            py = ((this.pointer.y - box.top) / box.height) * n;
        }

        let moving = false;
        const base = new Path2D();
        const hot = new Path2D();
        for (let i = 0; i < this.now.length; i++) {
            const goal = this.goal[i];
            if (still) {
                this.now[i] = goal;
            } else if (Math.abs(goal - this.now[i]) > 0.004) {
                moving = true;
                if (t > this.wait[i]) this.now[i] += (goal - this.now[i]) * 0.14;
            } else {
                this.now[i] = goal;
            }
            let s = this.now[i];
            if (s < 0.03) continue;

            const r = Math.floor(i / n);
            const c = i % n;
            const scanGap = Math.abs(r + 0.5 - scanY);
            if (alive) {
                if (this.scanning) {
                    s *= scanGap < 2.2 ? 1.1 : 0.72;
                } else {
                    const ripple = Math.abs(r + c - sweep);
                    if (ripple < 5) s *= 1 - 0.42 * Math.cos((ripple / 5) * (Math.PI / 2));
                    const near = Math.hypot(c + 0.5 - px, r + 0.5 - py);
                    if (near < 4.5) s *= 1 - 0.5 * (1 - near / 4.5);
                }
            }
            const side = unit * 0.9 * s;
            const x = (c + 0.5) * unit - side / 2;
            const y = (r + 0.5) * unit - side / 2;
            (scanGap < 2.2 ? hot : base).roundRect(x, y, side, side, side * 0.3);
        }

        ctx.clearRect(0, 0, size, size);
        ctx.fillStyle = this.ink;
        ctx.fill(base);
        ctx.fillStyle = this.accent;
        ctx.fill(hot);

        this.eyes = still ? this.eyesGoal : this.eyes + (this.eyesGoal - this.eyes) * 0.12;
        if (Math.abs(this.eyesGoal - this.eyes) > 0.004) moving = true;
        if (this.eyes > 0.02) this.drawEyes(t, unit, alive, px, py, scanY);

        if (scanY > -99) {
            const thick = Math.max(2, unit * 0.22);
            ctx.fillStyle = this.accent;
            ctx.beginPath();
            ctx.roundRect(0, scanY * unit - thick / 2, size, thick, thick / 2);
            ctx.fill();
        }

        if (moving || alive || (this.scanning && !still)) this.wake();
    }

    drawEyes(t, unit, alive, px, py, scanY) {
        const { ctx, n } = this;
        const spots = [[0, 0], [n - 7, 0], [0, n - 7]];
        const blinkPhase = t % 4600;
        const blink = alive && !this.scanning && blinkPhase < 200 ? Math.abs(blinkPhase - 100) / 100 : 1;

        ctx.strokeStyle = ctx.fillStyle = this.ink;
        for (const [ex, ey] of spots) {
            const cx = ex + 3.5;
            const cy = ey + 3.5;
            let dx = 0;
            let dy = 0;
            if (this.scanning && alive) {
                dy = Math.max(-0.6, Math.min(0.6, (scanY - cy) / 8));
            } else if (px > -99) {
                const far = Math.hypot(px - cx, py - cy) || 1;
                const pull = Math.min(0.42, far / 12);
                dx = ((px - cx) / far) * pull;
                dy = ((py - cy) / far) * pull;
            }
            const k = this.eyes;
            ctx.save();
            ctx.translate(cx * unit, cy * unit);
            ctx.scale(k, k);
            ctx.lineWidth = unit;
            ctx.beginPath();
            ctx.roundRect(-3 * unit, -3 * unit, 6 * unit, 6 * unit, 1.7 * unit);
            ctx.stroke();
            ctx.beginPath();
            const h = 3 * unit * Math.max(0.12, blink);
            ctx.roundRect((dx - 1.5) * unit, dy * unit - h / 2, 3 * unit, h, Math.min(0.85 * unit, h / 2));
            ctx.fill();
            ctx.restore();
        }
    }
}
