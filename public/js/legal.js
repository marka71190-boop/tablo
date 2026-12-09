/* Реквизиты оператора персональных данных — один источник для подвала и политики */
(function () {
  const OP = {
    name: 'ИП Абрамова Алина Гургеновна',
    inn: '231715939839',
    ogrnip: '325237500448706',
    addr: '350011, г. Краснодар, ул. Обрывная, 132/1',
    phone: '+7 918 075-75-76',
    email: 'shop@abramov.shop'
  };
  window.LEGAL = OP;
  const css = `.legal{max-width:1100px;margin:0 auto;padding:18px 16px 22px;color:#6c7792;font:13px/1.55 'Roboto Condensed',system-ui,sans-serif;text-align:center}
.legal a{color:#8fa0c4;text-decoration:none;border-bottom:1px solid rgba(143,160,196,.35)}.legal a:hover{color:#75F9B7;border-color:#75F9B7}
.legal .lr{display:flex;flex-wrap:wrap;justify-content:center;gap:2px 14px}.legal .ln{color:#aab4cb}`;
  function render() {
    document.querySelectorAll('footer.legal').forEach(f => {
      if (!document.getElementById('legalCss')) { const s = document.createElement('style'); s.id = 'legalCss'; s.textContent = css; document.head.appendChild(s); }
      f.innerHTML = `<div class="lr"><span class="ln">© ${new Date().getFullYear()} Billiard Base</span><a href="/privacy">Политика обработки персональных данных</a></div>
<div class="lr"><span>${OP.name}</span><span>ИНН ${OP.inn}</span><span>ОГРНИП ${OP.ogrnip}</span></div>
<div class="lr"><span>${OP.addr}</span><a href="tel:${OP.phone.replace(/[^\d+]/g, '')}">${OP.phone}</a><a href="mailto:${OP.email}">${OP.email}</a></div>`;
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', render); else render();
})();
