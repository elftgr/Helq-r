import { EXTRA_CODES, SCENES, bigCode, sceneCards } from "./scenes.js?v=20261222c";

const VERDICTS = { danger: "Tehlikeli", caution: "Dikkatli olun", safe: "Belirgin bir tehlike yok" };
const ALL = [...SCENES, ...EXTRA_CODES];
const $ = (id) => document.getElementById(id);
const viewer = $("viewer");
let current = 0;

$("scene-grid").innerHTML = sceneCards();
$("extra-codes").innerHTML = EXTRA_CODES.map((c) => `<a href="#${c.id}">${c.title}</a>`).join("");

function part(title, body) {
    return body ? `<div><dt>${title}</dt><dd>${body}</dd></div>` : "";
}

function show(index) {
    current = (index + ALL.length) % ALL.length;
    const s = ALL[current];
    viewer.style.setProperty("--scene", s.color || "#c6bcff");
    $("viewer-count").textContent = `${current + 1} / ${ALL.length}`;
    $("viewer-code").innerHTML = bigCode(s);
    $("viewer-info").innerHTML = `
        ${s.place ? `<p class="viewer-place">${s.place}</p>` : ""}
        <h2>${s.title}</h2>
        <dl>
          ${part("Ne görürsünüz?", s.see)}
          ${part("Okutursanız ne olur?", s.happens)}
          ${part("Nasıl korunursunuz?", s.tips && `<ul>${s.tips.map((t) => `<li>${t}</li>`).join("")}</ul>`)}
        </dl>
        <div class="viewer-actions">
          <a class="primary-btn" href="index.html?ornek=${s.id}"><span>HELQ-R ile analiz et</span><i class="arrow"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6" /></svg></i></a>
          <button type="button" class="ghost-btn" id="reveal">HELQ-R ne der?</button>
          ${s.split ? `<button type="button" class="ghost-btn" id="join">Parçaları birleştir</button>` : ""}
        </div>
        <div class="answer ${s.verdict}" id="answer" hidden><strong>${VERDICTS[s.verdict]}</strong>${s.caught || ""}</div>
        ${s.real ? `<p class="real"><strong>Gerçek hayatta:</strong> ${s.real} <a href="${s.source[1]}" target="_blank" rel="noopener">Kaynak: ${s.source[0]}</a></p>` : ""}`;
    $("reveal").addEventListener("click", reveal);
    $("join")?.addEventListener("click", (e) => {
        const joined = viewer.querySelector(".halves").classList.toggle("joined");
        e.currentTarget.textContent = joined ? "Yeniden ayır" : "Parçaları birleştir";
    });
    viewer.scrollTop = 0;
    if (!viewer.open) viewer.showModal();
}

function reveal() {
    $("answer").hidden = !$("answer").hidden;
}

function go(index) {
    show(index);
    history.replaceState(null, "", `#${ALL[current].id}`);
}

function openFromHash() {
    const index = ALL.findIndex((s) => `#${s.id}` === location.hash);
    if (index >= 0) show(index);
    else if (viewer.open) viewer.close();
}

$("prev").addEventListener("click", () => go(current - 1));
$("next").addEventListener("click", () => go(current + 1));
$("close").addEventListener("click", () => viewer.close());
viewer.addEventListener("close", () => history.replaceState(null, "", location.pathname + location.search));
window.addEventListener("hashchange", openFromHash);

document.addEventListener("keydown", (e) => {
    if (!viewer.open) return;
    if (e.key === "ArrowRight" || e.key === "PageDown") go(current + 1);
    else if (e.key === "ArrowLeft" || e.key === "PageUp") go(current - 1);
    else if (e.key.toLowerCase() === "b") reveal();
});

openFromHash();
