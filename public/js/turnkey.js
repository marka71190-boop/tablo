/* Заявка «Турнир под ключ»: трансляция + статистика + комментатор. Стоимость считает администратор.
   Вставка: <div id="turnkey"></div><script src="/js/turnkey.js"></script>; window.TK_PREFILL = {person, phone, place} — подставить данные клуба. */
(function () {
  const css = `.tk{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.tk label{display:flex;flex-direction:column;gap:5px;font-size:14px;color:#aab4cb}
.tk label.fw{grid-column:1/-1}
.tk input,.tk textarea{width:100%;background:#070b16;border:1px solid #26314f;color:#fff;border-radius:10px;padding:12px;font:inherit;font-size:16px}
.tk input:focus,.tk textarea:focus{outline:none;border-color:#75F9B7}
.tk textarea{min-height:84px;resize:vertical}
.tk .sv{grid-column:1/-1;display:flex;flex-wrap:wrap;gap:8px}
.tk .sv label{flex-direction:row;align-items:center;gap:8px;background:#070b16;border:1px solid #26314f;border-radius:10px;padding:11px 14px;cursor:pointer;color:#e9edf5;font-size:15px}
.tk .sv label:has(input:checked){border-color:#75F9B7;background:rgba(117,249,183,.08)}
.tk .sv input,.tk .ag input{width:18px;height:18px;flex:none;accent-color:#75F9B7}
.tk .ag{grid-column:1/-1;flex-direction:row;align-items:flex-start;gap:10px;font-size:13px;line-height:1.4;cursor:pointer}.tk .ag a{color:#75F9B7}
.tk .hp{position:absolute;left:-9999px;width:1px;height:1px;opacity:0}
.tk .go{grid-column:1/-1;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.tk button{border:0;border-radius:12px;padding:14px 24px;font:600 17px Oswald,sans-serif;letter-spacing:1px;text-transform:uppercase;background:#75F9B7;color:#001788;cursor:pointer}
.tk button:disabled{opacity:.6;cursor:wait}
.tk .err{color:#ff8a99;font-size:14px}
.tk-ok{border:1px solid #75F9B7;background:rgba(117,249,183,.07);border-radius:14px;padding:18px}
.tk-ok b{font:600 20px Oswald,sans-serif;text-transform:uppercase;display:block;margin-bottom:6px}
.tk-ok p{color:#aab4cb;margin-bottom:12px}
.tk-ok .m{display:flex;flex-wrap:wrap;gap:8px}.tk-ok .m a{border-radius:10px;padding:10px 16px;font-weight:600;color:#fff;text-decoration:none;font-size:15px}
@media(max-width:640px){.tk{grid-template-columns:1fr}}`;
  const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  function msgs(c) {
    const b = [], a = (u, bg, t) => `<a href="${esc(u)}" target="_blank" rel="noopener" style="background:${bg}">${t}</a>`;
    if (c.tg) b.push(a(/^https?:/.test(c.tg) ? c.tg : 'https://t.me/' + c.tg.replace(/^@/, ''), '#229ED9', 'Telegram'));
    if (c.wa) b.push(a('https://wa.me/' + c.wa.replace(/\D/g, ''), '#1DA851', 'WhatsApp'));
    if (c.max) b.push(a(/^https?:/.test(c.max) ? c.max : 'https://max.ru/' + c.max.replace(/^@/, ''), '#6B3FF2', 'MAX'));
    if (c.vk) b.push(a(/^https?:/.test(c.vk) ? c.vk : 'https://vk.me/' + c.vk.replace(/^@/, ''), '#0077FF', 'VK'));
    if (c.phone) b.push(`<a href="tel:${esc(c.phone.replace(/[^\d+]/g, ''))}" style="background:#141d33;border:1px solid #26314f">📞 ${esc(c.phone)}</a>`);
    return b.join('');
  }
  function render(root) {
    if (!document.getElementById('tkCss')) { const s = document.createElement('style'); s.id = 'tkCss'; s.textContent = css; document.head.appendChild(s); }
    const P = window.TK_PREFILL || {};
    root.innerHTML = `<form class="tk" novalidate>
  <label class="fw">Турнир<input name="title" maxlength="100" placeholder="Кубок клуба, открытый чемпионат города…"></label>
  <label>Даты: с<input name="from" type="date"></label>
  <label>по<input name="to" type="date"></label>
  <label>Сколько столов в эфире<input name="tables" type="number" min="1" max="99" placeholder="2"></label>
  <label>Город и клуб<input name="place" maxlength="120" value="${esc(P.place || '')}" placeholder="Краснодар, клуб «Пирамида»"></label>
  <div class="sv"><label><input type="checkbox" name="sv" value="stream" checked> Трансляция: оператор и продакшн</label><label><input type="checkbox" name="sv" value="stats" checked> Табло и статистика</label><label><input type="checkbox" name="sv" value="comm" checked> Комментатор</label></div>
  <label>Ваше имя<input name="person" maxlength="60" autocomplete="name" value="${esc(P.person || '')}"></label>
  <label>Телефон<input name="phone" type="tel" maxlength="40" autocomplete="tel" value="${esc(P.phone || '')}" placeholder="+7 900 000-00-00"></label>
  <label class="fw">Комментарий<textarea name="comment" maxlength="1000" placeholder="Формат турнира, число участников, где нужна трансляция (YouTube, VK)…"></textarea></label>
  <label class="ag"><input type="checkbox" name="agree"> <span>Даю согласие на обработку персональных данных в соответствии с <a href="/privacy" target="_blank">Политикой</a></span></label>
  <input class="hp" name="website" tabindex="-1" autocomplete="off" aria-hidden="true">
  <div class="go"><button type="submit">Рассчитать стоимость</button><span class="err"></span></div>
</form>`;
    const f = root.querySelector('form'), err = root.querySelector('.err');
    f.addEventListener('submit', async e => {
      e.preventDefault(); err.textContent = '';
      const fd = new FormData(f), b = Object.fromEntries(fd); b.services = fd.getAll('sv'); delete b.sv; b.agree = !!f.agree.checked;
      if (!b.services.length) return err.textContent = 'Отметьте, что нужно на турнире';
      if ((b.phone.match(/\d/g) || []).length < 7) return err.textContent = 'Укажите телефон для связи';
      if (!b.agree) return err.textContent = 'Нужно согласие на обработку персональных данных';
      const btn = f.querySelector('button'); btn.disabled = true;
      try {
        const r = await fetch('/api/leads', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) { err.textContent = j.error || 'Не получилось отправить'; btn.disabled = false; return; }
        root.innerHTML = `<div class="tk-ok"><b>Заявка отправлена</b><p>Рассчитаем стоимость турнира под ключ и свяжемся с вами по телефону. Если удобнее — напишите нам сами:</p><div class="m">${msgs(j.contacts || {})}</div></div>`;
        root.dispatchEvent(new CustomEvent('tk:sent', { bubbles: true }));
      } catch (_) { err.textContent = 'Нет связи с сервером'; btn.disabled = false; }
    });
  }
  window.Turnkey = { render };
  const go = () => document.querySelectorAll('[data-turnkey]').forEach(render);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', go); else go();
})();
