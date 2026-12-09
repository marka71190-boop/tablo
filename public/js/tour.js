/* Пошаговое обучение: затемнение, подсветка нужной кнопки и подсказка рядом.
   Tour.run(steps, {onEnd}) — шаг: {el: 'селектор' | () => элемент, title, text, before: () => {...}}.
   Шаги без элемента — карточка по центру. Невидимые элементы пропускаются. */
(function () {
  const CSS = `
#tourBg{position:fixed;inset:0;z-index:9998;background:rgba(3,7,20,.74);transition:opacity .25s}
#tourBg.hole{background:transparent}
#tourHole{position:fixed;z-index:9999;border:2px solid #75F9B7;border-radius:12px;box-shadow:0 0 0 9999px rgba(3,7,20,.74),0 0 24px rgba(117,249,183,.55);
  pointer-events:none;transition:all .35s cubic-bezier(.16,1,.3,1)}
#tourBox{position:fixed;z-index:10000;width:min(380px,calc(100vw - 24px));background:#0b1640;border:1px solid #2a3d8f;border-top:3px solid #75F9B7;border-radius:14px;
  padding:16px 18px 14px;color:#e9ecf2;font:15px/1.5 'Roboto Condensed',system-ui,sans-serif;box-shadow:0 20px 60px rgba(0,0,0,.55);transition:top .35s,left .35s}
#tourBox .tp{font-size:12px;color:#75F9B7;letter-spacing:1px;text-transform:uppercase;margin-bottom:4px}
#tourBox h4{margin:0 0 6px;font:600 20px Oswald,sans-serif;letter-spacing:.5px;text-transform:uppercase;color:#fff}
#tourBox p{margin:0 0 6px}#tourBox b{color:#fff}#tourBox .mut{color:#9aa6c8;font-size:13px}
#tourBox .tb{display:flex;gap:8px;margin-top:12px;align-items:center}
#tourBox button{border:0;border-radius:9px;padding:9px 14px;font:600 14px 'Roboto Condensed',sans-serif;cursor:pointer}
#tourBox .nx{background:#75F9B7;color:#001788;margin-left:auto}#tourBox .bk{background:#1b2a66;color:#e9ecf2}
#tourBox .sk{background:transparent;color:#9aa6c8;padding:9px 4px}
#tourBox .lg{display:block;height:34px;margin-bottom:10px}
@media (max-width:640px){#tourBox{left:12px!important;right:12px;bottom:12px;top:auto!important;width:auto}}`;
  let st = null;
  const vis = (e) => !!(e && e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden');
  const find = (s) => { try { return typeof s.el === 'function' ? s.el() : s.el ? document.querySelector(s.el) : null; } catch (_) { return null; } };
  function ui() {
    if (!document.getElementById('tourCss')) { const c = document.createElement('style'); c.id = 'tourCss'; c.textContent = CSS; document.head.appendChild(c); }
    const bg = document.createElement('div'); bg.id = 'tourBg';
    const hole = document.createElement('div'); hole.id = 'tourHole';
    const box = document.createElement('div'); box.id = 'tourBox';
    document.body.append(bg, hole, box);
    return { bg, hole, box };
  }
  function place() {
    if (!st) return;
    if (st.cur && !st.cur.isConnected) st.cur = find(st.steps[st.i]); // страница перерисовала элемент
    const { hole, box, bg } = st.ui, e = st.cur;
    if (!e) { hole.style.display = 'none'; bg.classList.remove('hole');
      box.style.left = Math.max(12, (innerWidth - box.offsetWidth) / 2) + 'px'; box.style.top = Math.max(12, (innerHeight - box.offsetHeight) / 2) + 'px'; return; }
    const r = e.getBoundingClientRect(), pad = 6;
    hole.style.display = ''; bg.classList.add('hole');
    Object.assign(hole.style, { left: r.left - pad + 'px', top: r.top - pad + 'px', width: r.width + pad * 2 + 'px', height: r.height + pad * 2 + 'px' });
    const bw = box.offsetWidth, bh = box.offsetHeight;
    let top = r.bottom + 16; if (top + bh > innerHeight - 10) top = r.top - bh - 16; if (top < 10) top = Math.min(innerHeight - bh - 10, r.bottom + 16);
    let left = r.left + r.width / 2 - bw / 2; left = Math.max(12, Math.min(innerWidth - bw - 12, left));
    box.style.left = left + 'px'; box.style.top = Math.max(10, top) + 'px';
  }
  function show(i, dir) {
    const S = st.steps;
    while (i >= 0 && i < S.length) {
      const s = S[i]; if (s.before) try { s.before(); } catch (_) {}
      const e = find(s);
      if (!s.el || vis(e)) { st.i = i; st.cur = s.el ? e : null; break; }
      i += dir || 1;
    }
    if (i < 0) i = 0;
    if (i >= S.length) return end(true);
    const s = S[st.i], last = st.i === S.length - 1, n = S.length;
    st.ui.box.innerHTML = `${s.logo ? '<img class="lg" src="/brand/bb-logo.svg" alt="">' : ''}<div class="tp">Шаг ${st.i + 1} из ${n}</div><h4>${s.title}</h4>${s.text}
      <div class="tb">${last ? '' : '<button class="sk">Пропустить</button>'}${st.i ? '<button class="bk">Назад</button>' : ''}<button class="nx">${last ? (s.done || 'Готово') : 'Далее'}</button></div>`;
    const b = st.ui.box;
    b.querySelector('.nx').onclick = () => show(st.i + 1, 1);
    const bk = b.querySelector('.bk'); if (bk) bk.onclick = () => show(st.i - 1, -1);
    const sk = b.querySelector('.sk'); if (sk) sk.onclick = () => end(false);
    if (st.cur) { st.cur.scrollIntoView({ block: 'center', behavior: 'smooth' }); setTimeout(place, 380); }
    place();
  }
  function end(finished) {
    if (!st) return; const o = st; st = null;
    clearInterval(o.t); removeEventListener('resize', place); removeEventListener('keydown', o.key, true);
    Object.values(o.ui).forEach(e => e.remove());
    if (o.opt.onEnd) o.opt.onEnd(finished);
  }
  function run(steps, opt) {
    if (st) end(false);
    steps = steps.filter(s => !s.when || s.when()); if (!steps.length) return;
    st = { steps, opt: opt || {}, i: 0, cur: null, ui: ui() };
    st.key = (e) => { if (!st) return; if (e.key === 'Escape') { e.preventDefault(); end(false); } else if (e.key === 'ArrowRight' || e.key === 'Enter') { e.preventDefault(); show(st.i + 1, 1); } else if (e.key === 'ArrowLeft') { e.preventDefault(); show(st.i - 1, -1); } };
    addEventListener('resize', place); addEventListener('keydown', st.key, true);
    st.t = setInterval(place, 300); // элементы могут сдвигаться (обновление данных, прокрутка)
    show(0, 1);
  }
  const openDetails = (sel) => { const e = document.querySelector(sel); const d = e && e.closest('details'); if (d) d.open = true; };
  window.Tour = { run, end: () => end(false), openDetails, active: () => !!st };
})();
