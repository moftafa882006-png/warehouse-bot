/* بوت المخزن — واجهة التطبيق
   ملاحظة أمان: كل البيانات اللي جاية من السيرفر بتترسم بـ textContent
   (مفيش innerHTML لأي بيانات) — عشان كده XSS مقفول من الأساس. */
(function () {
  'use strict';

  var CFG = window.WH_CONFIG || {};
  var TOKEN_KEY = 'wh_token';
  var state = { token: null, me: null, tab: null };

  /* ---------------- HTTP ---------------- */
  function rpc(name, body) {
    return fetch(CFG.url + '/rest/v1/rpc/' + name, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'apikey': CFG.key },
      body: JSON.stringify(body || {})
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (data) {
        if (!res.ok) {
          var err = new Error((data && data.message) || 'network');
          err.status = res.status;
          throw err;
        }
        return data;
      });
    });
  }

  /* ---------------- DOM ---------------- */
  function append(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) { child.forEach(function (c) { append(node, c); }); return; }
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = v;
        else if (k.slice(0, 2) === 'on') node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v === true ? '' : v);
      });
    }
    for (var i = 2; i < arguments.length; i++) append(node, arguments[i]);
    return node;
  }
  var ICONS = {
    reports: '<path d="M3 3v18h18"/><path d="m7 15 4-4 3 3 5-6"/>',
    stock: '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/>',
    overview: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M4.5 12a7.5 7.5 0 0 1 .1-1.2l-1.7-1.3 1.9-3.3 2 .8a7.5 7.5 0 0 1 2-1.2l.3-2.1h3.8l.3 2.1a7.5 7.5 0 0 1 2 1.2l2-.8 1.9 3.3-1.7 1.3a7.5 7.5 0 0 1 0 2.4l1.7 1.3-1.9 3.3-2-.8a7.5 7.5 0 0 1-2 1.2l-.3 2.1h-3.8l-.3-2.1a7.5 7.5 0 0 1-2-1.2l-2 .8-1.9-3.3 1.7-1.3A7.5 7.5 0 0 1 4.5 12z"/>',
    log: '<path d="M12 5v14"/><path d="M5 12h14"/>',
    items: '<path d="M9 6h11"/><path d="M9 12h11"/><path d="M9 18h11"/><path d="M4 6h.01"/><path d="M4 12h.01"/><path d="M4 18h.01"/>',
    mic: '<path d="M12 2a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v1a7 7 0 0 1-14 0v-1"/><path d="M12 18v4"/>',
    alert: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>'
  };
  function icon(name) {
    var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.6');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.innerHTML = ICONS[name] || '';
    return svg;
  }

  /* ---------------- format ---------------- */
  var nf = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
  function money(n) { return nf.format(Math.round(Number(n) || 0)); }
  var nf2 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 });
  function money2(n) { return nf2.format(Number(n) || 0); }
  /* الوزن بقى على حسب نوع البرميل بتاع كل صنف */
  function kgTxt(n) { return money(n) + ' كجم'; }
  function perKgTxt(p) { return money2(p) + ' ج/كجم'; }
  function typeName(it) { return (it && it.type_name) ? it.type_name : '—'; }
  function itemKg(it) { return Number(it && it.weight_kg) || 0; }
  function itemValue(it) { return Number(it && it.value) || 0; }
  function dayLabel(iso) {
    return new Date(iso).toLocaleDateString('ar-EG-u-nu-latn',
      { weekday: 'long', day: 'numeric', month: 'long' });
  }
  function shortDay(iso) {
    return new Date(iso).toLocaleDateString('ar-EG-u-nu-latn', { weekday: 'short' });
  }
  var ROLE_AR = { owner: 'صاحب الورشة', accountant: 'المحاسب', supervisor: 'مشرف المخزن' };
  var TABS = {
    owner: ['overview', 'runs', 'stock', 'items', 'reports', 'log', 'settings'],
    accountant: ['overview', 'runs', 'stock', 'items', 'reports'],
    supervisor: ['log']
  };
  var TAB_LABEL = { overview: 'نظرة عامة', runs: 'الإنتاج', stock: 'المخزون', items: 'الأصناف', reports: 'التقارير', log: 'تسجيل', settings: 'الإعدادات' };
  var TAB_ICON = { overview: 'overview', runs: 'items', stock: 'stock', items: 'items', reports: 'reports', log: 'log', settings: 'settings' };

  /* ---------------- toast ---------------- */
  var toastTimer = null;
  function toast(text, kind) {
    var box = document.getElementById('toast');
    box.textContent = text;
    box.className = 'toast ' + (kind || '');
    box.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { box.hidden = true; }, 3200);
  }

  /* ---------------- auth ---------------- */
  function showLogin() {
    document.getElementById('app').hidden = true;
    document.getElementById('login').hidden = false;
  }
  function showApp() {
    document.getElementById('login').hidden = true;
    document.getElementById('app').hidden = false;
    var who = document.getElementById('who');
    var nm = (state.me && state.me.name) || '';
    var rl = ROLE_AR[state.me && state.me.role] || '';
    var un = (state.me && state.me.username) ? '@' + state.me.username + ' · ' : '';
    who.textContent = un + (nm === rl ? nm : nm + ' · ' + rl);
  }
  function logout() {
    var t = state.token;
    state.token = null; state.me = null;
    localStorage.removeItem(TOKEN_KEY);
    if (t) { rpc('wh_logout', { p_token: t }).catch(function () {}); }
    showLogin();
  }
  function handleAuthError(err) {
    if (err && (err.status === 401 || err.status === 403)) {
      toast('الجلسة خلصت — ادخل تاني', 'err');
      logout();
      return true;
    }
    return false;
  }

  /* ---------------- components ---------------- */
  function pageHead(title, sub) {
    return h('div', { class: 'page-head' },
      h('h2', { text: title }),
      sub ? h('p', { text: sub }) : null);
  }
  function syncText(cfg) {
    var v = cfg && cfg.last_sync;
    if (!v) return 'لسه مفيش مزامنة';
    var m = String(v).match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/);
    if (!m) return 'آخر مزامنة: ' + v;
    var d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]));
    if (isNaN(d.getTime())) return 'آخر مزامنة: ' + v;
    return 'آخر مزامنة ' + d.toLocaleString('ar-EG-u-nu-latn',
      { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' });
  }
  function monthNote(m) {
    var n = Number(m.days_logged || 0);
    if (!n) return 'مفيش أي يوم مسجّل الشهر ده';
    return 'محتسب على ' + n + (n === 1 ? ' يوم مسجّل' : ' أيام مسجّلة') + ' في الشهر' +
      (m.first_day ? ' (آخر تسجيل ' + dayLabel(m.first_day) + ')' : '');
  }
  function statCard(label, value, opts) {
    opts = opts || {};
    return h('div', { class: 'stat' + (opts.hero ? ' hero' : '') },
      h('div', { class: 'k', text: label }),
      h('div', { class: 'v', text: value }),
      opts.delta !== undefined && opts.delta !== null
        ? h('div', { class: 'd ' + (opts.delta >= 0 ? 'up' : 'down'), text: (opts.delta >= 0 ? '▲ +' : '▼ ') + opts.delta + '% عن الشهر اللي فات' })
        : null);
  }
  function barRow(name, value, max, low, suffix) {
    var pct = max > 0 ? Math.max(3, Math.min(100, (value / max) * 100)) : 3;
    return h('div', { class: 'row' },
      h('div', { class: 'name', text: name }),
      h('div', { class: 'track' }, h('div', { class: 'fill' + (low ? ' low' : ''), style: 'width:' + pct.toFixed(1) + '%' })),
      h('div', { class: 'num', text: money(value) + (suffix || '') }));
  }
  function loading() {
    return h('div', { class: 'card' }, h('div', { class: 'skeleton' }), h('div', { class: 'skeleton', style: 'margin-top:10px' }));
  }

  /* ---------------- screens ---------------- */
  function screenReports(d) {
    var m = d.month || {}, w = d.week || {}, series = d.series || [];
    var max = 1;
    series.forEach(function (p) { max = Math.max(max, Number(p.revenue) || 0, Number(p.net) || 0); });
    var chart = h('div', { class: 'chart' }, series.map(function (p) {
      var rev = Number(p.revenue) || 0, net = Number(p.net) || 0;
      return h('div', { class: 'col' },
        h('div', { class: 'bars' },
          h('div', { class: 'bar rev', style: 'height:' + Math.max(3, (rev / max) * 100) + '%' }),
          h('div', { class: 'bar net', style: 'height:' + Math.max(3, (Math.max(net, 0) / max) * 100) + '%' })),
        h('div', { class: 'lbl', text: shortDay(p.day) }));
    }));
    var best = series.slice().sort(function (a, b) { return (Number(b.net) || 0) - (Number(a.net) || 0); })[0];
    var avg = series.length ? series.reduce(function (s, p) { return s + (Number(p.net) || 0); }, 0) / series.length : 0;

    return h('div', null,
      pageHead('لوحة التقارير', dayLabel(new Date().toISOString()) + ' · الأسبوع الحالي'),
      h('div', { class: 'stats' },
        statCard('صافي الشهر (حتى النهاردة)', money(m.net), { hero: true, delta: m.delta_pct }),
        h('div', { class: 'muted', style: 'margin:-6px 4px 10px', text: monthNote(m) }),
        statCard('الإيراد', money(m.revenue)),
        statCard('التكلفة', money(m.cost))),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' },
          h('h3', { text: 'آخر ٧ أيام' }),
          h('div', { class: 'legend' },
            h('span', { class: 'a' }, h('i'), 'إيراد'),
            h('span', { class: 'b' }, h('i'), 'صافي'))),
        chart,
        h('div', { class: 'card-head', style: 'margin:12px 0 0' },
          h('span', { class: 'muted', text: 'متوسط اليوم ' + money(avg) + ' ج.م' }),
          h('span', { class: 'muted', text: best ? 'أحسن يوم: ' + shortDay(best.day) + ' — ' + money(best.net) : '' }))),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' },
          h('h3', { text: 'الأسبوع ده' }),
          h('span', { class: 'muted', text: w.start ? 'من ' + dayLabel(w.start) : '' })),
        h('div', { class: 'mini-grid' },
          h('div', { class: 'mini' }, h('div', { class: 'k', text: 'الإيراد' }), h('div', { class: 'v', text: money(w.revenue) })),
          h('div', { class: 'mini' }, h('div', { class: 'k', text: 'الخامات' }), h('div', { class: 'v', text: money(w.materials) })),
          h('div', { class: 'mini' }, h('div', { class: 'k', text: 'التشغيل' }), h('div', { class: 'v', text: money(w.operating) })),
          h('div', { class: 'mini' }, h('div', { class: 'k', text: 'العمالة' }), h('div', { class: 'v', text: money(w.labor) })),
          h('div', { class: 'mini', style: 'grid-column:span 2' }, h('div', { class: 'k', text: 'صافي الأسبوع' }),
            h('div', { class: 'v', style: 'color:var(--gold-2)', text: money(w.net) + ' ج.م' })))),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'مخزون قرب يخلص' })),
        (d.low_stock && d.low_stock.length)
          ? h('div', { class: 'rows' }, d.low_stock.slice(0, 5).map(function (s) {
              return barRow(s.item, s.kg || 0, Math.max((s.kg || 0) * 2, 1), true, ' كجم');
            }))
          : h('div', { class: 'empty', text: 'كل الأصناف تمام' })));
  }

  function screenStock(d) {
    var items = d.items || [];
    var max = 1;
    items.forEach(function (i) { max = Math.max(max, Number(i.opening) || 0); });
    return h('div', null,
      pageHead('المخزون', 'الرصيد بالكيلو وقيمته'),
      h('div', { class: 'stats' },
        statCard('وزن المخزون', kgTxt(d.total_kg), { hero: true }),
        Number(d.priced_items || 0) > 0
          ? statCard('قيمة المخزون', money(d.total_value) + ' ج')
          : statCard('قيمة المخزون', 'السعر مش متسجل')),
      Number(d.unpriced_items || 0) > 0
        ? h('div', { class: 'card', style: 'border-color:#3a2f18' },
            h('div', { class: 'row' },
              h('span', { style: 'color:var(--gold)' }, icon('alert')),
              h('span', { class: 'muted', style: 'margin-inline-start:8px',
                text: (Number(d.priced_items || 0) === 0
                  ? 'مفيش أي صنف ليه سعر كيلو مسجّل، فمش بنحسب قيمة المخزون. سجّل سعر الكيلو لكل صنف من الإعدادات ← الأسعار.'
                  : 'فيه ' + d.unpriced_items + ' صنف من غير سعر كيلو — القيمة فوق محسوبة على ' + d.priced_items + ' صنف بس.') })))
        : null,
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'الأصناف' }), h('span', { class: 'muted', text: items.length + ' صنف' })),
        h('div', { class: 'rows' }, items.map(function (i) {
          var low = Number(i.remaining) <= 1;
          var sub = money2(i.type_weight) + ' كجم للبرميل' +
            (Number(i.price) > 0 ? ' · ' + perKgTxt(i.price) + ' = ' + money(itemValue(i)) + ' ج' : '');
          return h('div', null,
            h('div', { class: 'row' },
              h('div', { class: 'name', text: i.item }),
              h('div', { class: 'track' },
                h('div', { class: 'fill' + (low ? ' low' : ''), style: 'width:' + Math.max(3, Math.min(100, (Number(i.remaining) / max) * 100)).toFixed(1) + '%' })),
              h('div', { class: 'num', text: kgTxt(itemKg(i)) })),
            h('div', { class: 'muted', style: 'font-size:11px;margin:2px 0 6px', text: sub }));
        })),
        h('p', { class: 'muted', style: 'font-size:11px;margin-top:8px', text: 'الوزن = عدد البراميل × وزن البرميل اللي بتكتبه لكل صنف.' })),
      items.some(function (i) { return Number(i.remaining) <= 1; })
        ? h('div', { class: 'card', style: 'border-color:#4a2321' },
            h('div', { class: 'row' },
              h('span', { style: 'color:var(--red)' }, icon('alert')),
              h('span', { class: 'muted', style: 'margin-inline-start:8px', text: 'فيه أصناف خلصت أو قربت — زوّد رصيد من شاشة الأصناف.' })))
        : null);
  }


  /* ---------------- نوع الجردل ---------------- */
  var bucketEdit = null;

  function safe(fn) { return fn().catch(function () { return null; }); }

  function mixTxt(kg) {
    var g = Number(kg) * 1000;
    if (g < 1000) return money2(Math.round(g * 10) / 10) + ' جم';
    return money2(kg) + ' كجم';
  }

  function mixEditor(items, initial) {
    var val = {};
    (initial || []).forEach(function (m) { val[m.item] = Number(m.kg); });
    var box = h('div', null);
    var sel = h('select', { 'aria-label': 'صنف' });
    (items || []).forEach(function (n) { sel.appendChild(h('option', { value: n, text: n })); });
    var kgIn = h('input', { type: 'number', inputmode: 'decimal', min: '0', step: '1', dir: 'ltr', placeholder: 'الكمية' });
    kgIn.style.margin = '0'; kgIn.style.width = '96px';
    var unitSel = h('select', { 'aria-label': 'الوحدة' },
      h('option', { value: 'g', text: 'جم' }),
      h('option', { value: 'kg', text: 'كجم' }));
    unitSel.style.margin = '0'; unitSel.style.width = '84px';
    var addB = h('button', { class: 'btn ghost small', type: 'button', text: 'أضف' });
    function render() {
      box.textContent = '';
      var keys = Object.keys(val);
      if (!keys.length) { box.appendChild(h('div', { class: 'muted', style: 'font-size:11px', text: 'مفيش أصناف في التشكيلة' })); return; }
      keys.forEach(function (k) {
        box.appendChild(h('div', { style: 'display:flex;align-items:center;gap:8px;justify-content:space-between;padding:5px 0;border-bottom:1px solid var(--line)' },
          h('div', { style: 'min-width:0;line-height:1.35;white-space:normal;overflow-wrap:anywhere', text: k }),
          h('div', { style: 'display:flex;align-items:center;gap:6px' },
            h('span', { style: 'color:var(--gold-2);font-weight:600;white-space:nowrap', text: mixTxt(val[k]) }),
            h('button', { class: 'btn ghost small', type: 'button', text: 'مسح', onclick: function () { delete val[k]; render(); } }))));
      });
    }
    addB.addEventListener('click', function () {
      var n = sel.value, v = Number(kgIn.value);
      if (!n) return;
      if (!v || v <= 0) { toast('اكتب الكمية', 'err'); return; }
      var kg = unitSel.value === 'g' ? Math.round(v) / 1000 : v;
      val[n] = Math.round(kg * 1000) / 1000; kgIn.value = ''; render();
    });
    render();
    return { el: h('div', null, box,
        h('div', { style: 'display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:8px' }, sel, kgIn, unitSel, addB)),
      value: function () { return val; } };
  }

  function bucketRow(b, items) {
    if (bucketEdit === b.id) {
      var nm = h('input', { type: 'text', value: b.name, maxlength: '40', 'aria-label': 'اسم النوع' });
      var wt = h('input', { type: 'number', value: String(b.weight_kg), min: '0.5', step: '0.5', dir: 'ltr', 'aria-label': 'الوزن بالكيلو' });
      var pr = h('input', { type: 'number', value: String(b.price_per_kg), min: '0', step: '1', dir: 'ltr', 'aria-label': 'سعر الكيلو' });
      [nm, wt, pr].forEach(function (e) { e.style.margin = '6px 0'; });
      var ed = mixEditor(items, b.mix || []);
      function save() {
        if (!nm.value.trim()) { toast('اكتب اسم النوع', 'err'); return; }
        if (!Number(wt.value) || Number(wt.value) <= 0) { toast('الوزن لازم يكون أكبر من صفر', 'err'); return; }
        rpc('wh_bucket_save', { p_token: state.token, p_id: b.id, p_name: nm.value.trim(),
          p_weight: Number(wt.value), p_price: Number(pr.value || 0), p_mix_note: b.mix_note || '',
          p_items: ed.value() }).then(function (res) {
          if (res && res.error === 'exists') { toast('فيه نوع تاني بنفس الاسم', 'err'); return; }
          if (res && res.error) { toast('مش قادر أحفظ — ' + (res.item || res.error), 'err'); return; }
          bucketEdit = null; toast('اتعدّل نوع الجردل', 'ok'); go('overview');
        }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر أحفظ', 'err'); });
      }
      return h('div', { style: 'padding:8px 0;border-bottom:1px solid var(--line)' }, nm, wt, pr,
        h('div', { class: 'muted', style: 'font-size:11px;margin-top:8px', text: 'التشكيلة — كيلو من كل صنف لكل جردل' }),
        ed.el,
        h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-top:8px' },
          h('button', { class: 'btn gold small', text: 'احفظ', onclick: save }),
          h('button', { class: 'btn ghost small', text: 'إلغاء', onclick: function () { bucketEdit = null; go('overview'); } })));
    }
    var mix = b.mix || [];
    return h('div', { style: 'padding:10px 0;border-bottom:1px solid var(--line)' },
      h('div', { style: 'font-weight:600;line-height:1.4;white-space:normal;overflow-wrap:anywhere', text: b.name }),
      h('div', { style: 'color:var(--gold-2);font-weight:700;margin:3px 0 2px',
        text: money2(b.weight_kg) + ' كجم · ' + money2(b.price_per_kg) + ' ج/كجم' }),
      mix.length
        ? h('div', { class: 'muted', style: 'font-size:11px;margin:0 0 8px;line-height:1.7;white-space:normal;overflow-wrap:anywhere',
            text: 'التشكيلة: ' + mix.map(function (m) { return m.item + ' ' + mixTxt(m.kg); }).join(' · ') })
        : h('div', { class: 'muted', style: 'font-size:11px;margin:0 0 8px', text: 'مفيش تشكيلة متسجلة' }),
      h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap' },
        h('button', { class: 'btn ghost small', text: 'تعديل', onclick: function () { bucketEdit = b.id; go('overview'); } }),
        h('button', { class: 'btn ghost small', text: 'مسح', onclick: function () {
          rpc('wh_bucket_delete', { p_token: state.token, p_id: b.id }).then(function (res) {
            if (res && res.error) { toast('مش قادر أمسح', 'err'); return; }
            toast('اتمسح النوع', 'ok'); go('overview');
          }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر أمسح', 'err'); });
        } })));
  }

  function bucketCard(d) {
    var list = d.buckets || [];
    var items = d.stockItems || [];
    var nameIn = h('input', { type: 'text', placeholder: 'مثال: جردل 25 كجم', maxlength: '40' });
    var wIn = h('input', { type: 'number', inputmode: 'decimal', min: '0.5', step: '0.5', dir: 'ltr', placeholder: 'الوزن بالكيلو' });
    var pIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'سعر الكيلو' });
    var ed = mixEditor(items, []);
    var addBtn = h('button', { class: 'btn gold', text: 'أضف نوع الجردل' });
    addBtn.addEventListener('click', function () {
      var nmv = nameIn.value.trim();
      if (!nmv) { toast('اكتب اسم النوع', 'err'); return; }
      if (!Number(wIn.value) || Number(wIn.value) <= 0) { toast('الوزن لازم يكون أكبر من صفر', 'err'); return; }
      addBtn.disabled = true;
      rpc('wh_bucket_save', { p_token: state.token, p_id: null, p_name: nmv,
        p_weight: Number(wIn.value), p_price: Number(pIn.value || 0), p_mix_note: '',
        p_items: ed.value() }).then(function (res) {
        addBtn.disabled = false;
        if (res && res.error === 'exists') {
          var ex = null;
          for (var i = 0; i < list.length; i++) { if (list[i].name === nmv) { ex = list[i]; break; } }
          if (!ex) { toast('النوع ده موجود بالفعل', 'err'); return; }
          return rpc('wh_bucket_save', { p_token: state.token, p_id: ex.id, p_name: nmv,
            p_weight: Number(wIn.value), p_price: Number(pIn.value || 0), p_mix_note: ex.mix_note || '',
            p_items: ed.value() }).then(function (r2) {
            if (r2 && r2.error) { toast('مش قادر أحفظ — ' + (r2.item || r2.error), 'err'); return; }
            toast('اتحدّث نوع الجردل: ' + nmv, 'ok'); go('overview');
          });
        }
        if (res && res.error) { toast('مش قادر أضيف — ' + (res.item || res.error), 'err'); return; }
        toast('اتضاف نوع الجردل: ' + nmv, 'ok'); go('overview');
      }).catch(function (err) {
        addBtn.disabled = false;
        if (!handleAuthError(err)) toast('مش قادر أضيف', 'err');
      });
    });
    return h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'نوع الجردل' }), h('span', { class: 'muted', text: list.length + ' نوع' })),
      h('p', { class: 'muted', style: 'font-size:11px;margin:0 0 8px', text: 'عرّفه مرة واحدة: اسمه، وزنه بالكيلو، سعره للكيلو، والتشكيلة — كام كيلو من كل صنف جوه الجردل.' }),
      list.length
        ? h('div', null, list.map(function (b) { return bucketRow(b, items); }))
        : h('div', { class: 'empty', text: 'مفيش أنواع لسه — ضيف من تحت' }),
      h('label', { text: 'اسم النوع' }), nameIn,
      h('label', { text: 'الوزن بالكيلو' }), wIn,
      h('label', { text: 'سعر الكيلو' }), pIn,
      h('label', { text: 'التشكيلة — كمية من كل صنف لكل جردل (جم أو كجم)' }), ed.el,
      addBtn);
  }

  function screenOverview(d) {
    var t = d.today;
    return h('div', null,
      pageHead('نظرة عامة', 'ملخص سريع لليوم'),
      t
        ? h('div', { class: 'card glow' },
            h('div', { class: 'card-head' }, h('h3', { text: 'النهاردة' }), h('span', { class: 'badge green', text: 'مسجّل' })),
            h('div', { class: 'mini-grid' },
              h('div', { class: 'mini' }, h('div', { class: 'k', text: 'الإيراد' }), h('div', { class: 'v', text: money(t.revenue) })),
              h('div', { class: 'mini' }, h('div', { class: 'k', text: 'التشغيل' }), h('div', { class: 'v', text: money(t.operating) })),
              h('div', { class: 'mini' }, h('div', { class: 'k', text: 'الصافي' }), h('div', { class: 'v', style: 'color:var(--gold-2)', text: money(t.net) }))))
        : h('div', { class: 'card glow' },
            h('div', { class: 'card-head' }, h('h3', { text: 'النهاردة' }), h('span', { class: 'badge red', text: 'مفيش تسجيل' })),
            h('p', { class: 'muted', text: 'لسه محدش سجّل حركة النهاردة.' }),
            h('button', { class: 'btn gold', style: 'margin-top:12px', onclick: function () { go('log'); }, text: 'سجّل النهاردة' })),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'آخر التسجيلات' })),
        (d.recent && d.recent.length)
          ? h('div', { class: 'rows' }, d.recent.map(function (r) {
              return h('div', { class: 'row' },
                h('div', { class: 'name', text: dayLabel(r.day) }),
                h('div', { class: 'num', style: 'flex:1;text-align:left', text: money(r.revenue) + ' ج' }));
            }))
          : h('div', { class: 'empty', text: 'مفيش تسجيلات' })),
      bucketCard(d),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'تنبيهات المخزون' })),
        (d.low_stock && d.low_stock.length)
          ? h('div', { class: 'rows' }, d.low_stock.map(function (s) {
              return h('div', { class: 'row' },
                h('div', { class: 'name', text: s.item }),
                h('div', { class: 'num', style: 'flex:1;text-align:left;color:var(--red)', text: money(s.kg || 0) + ' كجم بس' }));
            }))
          : h('div', { class: 'empty', text: 'مفيش تنبيهات' })));
  }

  /* ---------- الإدخال بالكلام العادي + الريك الصوتي ---------- */
  var AI_URL = (CFG.url || '') + '/functions/v1/wh-ai';

  function aiParse(payload) {
    return fetch(AI_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (data) {
        if (!res.ok) {
          var e = new Error((data && data.error) || 'ai');
          e.status = res.status; e.data = data;
          throw e;
        }
        return data;
      });
    });
  }

  var AI_MSG = {
    no_key: 'الذكاء الاصطناعي لسه مش متظبط — استخدم الفورم تحت',
    unauthorized: 'الجلسة خلصت — ادخل تاني',
    forbidden: 'الصلاحية دي مش بتسجّل حركة',
    ai_failed: 'الذكاء الاصطناعي مش راضي يرد دلوقتي — جرب تاني',
    ai_unreachable: 'مش قادر أوصل للذكاء الاصطناعي',
    ai_bad_output: 'مش فاهم الكلام — جرب تكتبه تاني',
    empty_input: 'اكتب حاجة الأول',
    too_long: 'الكلام طويل — اختصره',
    audio_too_large: 'الريك طويل — سجّل أقل من دقيقة'
  };

  // تسجيل صوت WAV من المتصفح (16 كيلو mono) — أوسع صيغة مدعومة
  function recordAudio() {
    return navigator.mediaDevices.getUserMedia({ audio: true }).then(function (stream) {
      var Ctx = window.AudioContext || window.webkitAudioContext;
      var ctx = new Ctx();
      var src = ctx.createMediaStreamSource(stream);
      var proc = ctx.createScriptProcessor(4096, 1, 1);
      var chunks = [];
      proc.onaudioprocess = function (e) { chunks.push(new Float32Array(e.inputBuffer.getChannelData(0))); };
      src.connect(proc);
      proc.connect(ctx.destination);
      return {
        rate: ctx.sampleRate,
        stop: function () {
          proc.disconnect(); src.disconnect();
          stream.getTracks().forEach(function (t) { t.stop(); });
          ctx.close();
          return encodeWav(chunks, ctx.sampleRate);
        }
      };
    });
  }

  function encodeWav(chunks, rate) {
    var len = 0;
    chunks.forEach(function (c) { len += c.length; });
    var all = new Float32Array(len), off = 0;
    chunks.forEach(function (c) { all.set(c, off); off += c.length; });
    var target = 16000;
    var ratio = rate / target;
    var outLen = Math.floor(len / ratio);
    var pcm = new Int16Array(outLen);
    for (var i = 0; i < outLen; i++) {
      var s = all[Math.floor(i * ratio)] || 0;
      s = Math.max(-1, Math.min(1, s));
      pcm[i] = s < 0 ? s * 0x8000 : s * 0x7fff;
    }
    var buf = new ArrayBuffer(44 + pcm.length * 2);
    var v = new DataView(buf);
    function str(o, s) { for (var j = 0; j < s.length; j++) v.setUint8(o + j, s.charCodeAt(j)); }
    str(0, 'RIFF'); v.setUint32(4, 36 + pcm.length * 2, true); str(8, 'WAVE');
    str(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true);
    v.setUint32(24, target, true); v.setUint32(28, target * 2, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true);
    str(36, 'data'); v.setUint32(40, pcm.length * 2, true);
    for (var k = 0; k < pcm.length; k++) v.setInt16(44 + k * 2, pcm[k], true);
    var bytes = new Uint8Array(buf), bin = '';
    for (var b = 0; b < bytes.length; b += 8192) {
      bin += String.fromCharCode.apply(null, bytes.subarray(b, b + 8192));
    }
    return { b64: btoa(bin), mime: 'audio/wav' };
  }

  function normAr(v) {
    return String(v || '').replace(/[\u064B-\u0652\u0670\u0640]/g, '')
      .replace(/[\u0623\u0625\u0622\u0671]/g, '\u0627')
      .replace(/\u0649/g, '\u064A').replace(/\u0629/g, '\u0647')
      .toLowerCase().trim();
  }

  /* يشوف الكلام فيه اسم نوع جردل + عدد جردلات */
  function findRunIntent(text, buckets) {
    var t = normAr(text);
    if (!t) return null;
    var hit = null, i, nm;
    for (i = 0; i < (buckets || []).length; i++) {
      nm = normAr(buckets[i].name);
      if (nm && t.indexOf(nm) >= 0) { hit = buckets[i]; break; }
    }
    if (!hit) return null;
    var idx = t.indexOf(normAr(hit.name));
    var tail = t.slice(idx + normAr(hit.name).length);
    var m = tail.match(/(\d{1,5})/);
    var num = m ? Number(m[1]) : null;
    if (num === null) {
      var head = t.slice(0, idx).replace(/[\s.]+$/, '');
      var m2 = head.match(/(\d{1,5})$/);
      if (m2) num = Number(m2[1]);
    }
    return { type: hit, count: num };
  }

  function screenLog(d) {
    var items = d.items || [];
    var buckets = d.buckets || [];
    var stock = d.stock || [];
    var today = d.date || new Date().toISOString().slice(0, 10);
    var dateInput = h('input', { type: 'date', value: today, max: today, id: 'log-date' });
    var revInput = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', placeholder: '0', id: 'log-rev' });
    var opInput = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', placeholder: '0', id: 'log-op' });
    var qty = {};
    var fields = items.map(function (it) {
      var inp = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', value: '', placeholder: '0', 'data-item': it.name });
      qty[it.name] = inp;
      return h('div', { class: 'item-field' },
        h('label', null, h('b', { text: it.name }), h('span', { text: money(it.remaining) + ' برميل متبقي' })),
        inp);
    });
    var msg = h('p', { class: 'msg' });
    var btn = h('button', { class: 'btn gold', type: 'submit', text: 'تسجيل الحركة' });

    /* ---- صندوق الكلام العادي + الريك ---- */
    var aiMsg = h('p', { class: 'msg' });
    var aiText = h('textarea', {
      rows: '2', maxlength: '2000', id: 'ai-text',
      placeholder: 'مثال: استخدمت ٣ براميل من صنف ١، إيراد ٢٠ ألف، تشغيل ١٥٠٠',
      style: 'resize:vertical;min-height:64px;margin-bottom:10px'
    });
    var confirmBox = h('div', null);
    var rec = null;
    var micBtn = h('button', {
      class: 'icon-btn', type: 'button', title: 'ريك صوتي', 'aria-label': 'ريك صوتي',
      style: 'width:48px;height:48px;flex:none'
    }, icon('mic'));

    function aiError(err) {
      if (err && err.status === 401) { handleAuthError(err); return; }
      aiMsg.textContent = (err && AI_MSG[err.message]) || 'حصل خطأ — جرب تاني';
    }

    function draftCard(draft) {
      var body = h('div', null);
      function line(k, v, strong) {
        body.appendChild(h('div', { class: 'row', style: 'padding:4px 0' },
          h('span', { class: 'name', text: k }),
          h('span', { class: 'num', style: 'flex:1;text-align:left' + (strong ? ';color:var(--gold-2);font-weight:700' : ''), text: v })));
      }
      line('التاريخ', dayLabel(draft.day));
      line('الإيراد', draft.revenue === null ? 'مش مذكور' : money(draft.revenue) + ' ج', true);
      line('التشغيل', draft.operating === null ? 'مش مذكور' : money(draft.operating) + ' ج', true);
      var names = Object.keys(draft.items || {});
      if (names.length) {
        names.forEach(function (n) { line(n, money(draft.items[n]) + ' برميل'); });
      } else {
        line('الأصناف', 'مفيش أصناف');
      }
      if (draft.transcript) {
        body.appendChild(h('p', { class: 'muted', style: 'margin-top:8px', text: 'اللي سمعته: ' + draft.transcript }));
      }
      if (draft.notes) {
        body.appendChild(h('p', { class: 'muted', style: 'margin-top:4px', text: draft.notes }));
      }
      if (draft.dropped && draft.dropped.length) {
        body.appendChild(h('p', { class: 'muted', style: 'margin-top:4px;color:var(--red)', text: 'اتجاهل: ' + draft.dropped.join('، ') }));
      }

      var save = h('button', { class: 'btn gold', text: 'تأكيد التسجيل' });
      var cancel = h('button', { class: 'btn ghost', style: 'margin-top:8px', text: 'إلغاء' });
      save.addEventListener('click', function () {
        save.disabled = true;
        rpc('wh_log_daily', {
          p_token: state.token,
          p_day: String(draft.day),
          p_revenue: String(draft.revenue === null ? 0 : draft.revenue),
          p_operating: String(draft.operating === null ? 0 : draft.operating),
          p_items: draft.items || {}
        }).then(function (res) {
          save.disabled = false;
          if (res && res.error) { aiMsg.textContent = logError(res); return; }
          toast('اتسجل — شكرًا', 'ok');
          go('log', true);
        }).catch(function (err) {
          save.disabled = false;
          if (!handleAuthError(err)) aiMsg.textContent = 'مش قادر أسجّل دلوقتي';
        });
      });
      cancel.addEventListener('click', function () { confirmBox.textContent = ''; });

      return h('div', { class: 'card', style: 'border-color:#3a2f18;background:linear-gradient(165deg,#1c1710,#111116 70%)' },
        h('div', { class: 'card-head' },
          h('h3', { text: 'ده اللي فهمته' }),
          h('span', { class: 'badge gold', text: 'راجعه قبل الحفظ' })),
        body,
        h('div', { style: 'margin-top:12px' }, save, cancel));
    }

    /* تشغيلة إنتاج من الكلام */
    function showRunDraft(intent) {
      confirmBox.textContent = '';
      aiMsg.textContent = '';
      var b = intent.type;
      if (!b) return;
      if (!intent.count || intent.count <= 0) {
        aiMsg.textContent = 'فهمت نوع الجردل «' + b.name + '» بس مش لاقي عدد الجردلات — قول مثلًا: ' + b.name + ' ١٠٠ جردل';
        return;
      }
      var mix = b.mix || [];
      if (!mix.length) {
        aiMsg.textContent = 'نوع الجردل «' + b.name + '» ملوش تشكيلة متسجلة — سجّلها الأول من الشاشة الأولى.';
        return;
      }
      var priceOf = {}, have = {};
      stock.forEach(function (s) { priceOf[s.item] = Number(s.price) || 0; have[s.item] = Number(s.remaining) > 0; });
      var missing = [];
      var rows = mix.map(function (m) {
        var kg = Math.round(Number(m.kg) * intent.count * 1000) / 1000;
        if (!have[m.item]) missing.push(m.item);
        return { item: m.item, kg: kg };
      });
      var items = {};
      rows.forEach(function (r) { items[r.item] = r.kg; });
      var mat = 0;
      rows.forEach(function (r) { mat += r.kg * (priceOf[r.item] || 0); });

      var sellIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'سعر البيع للجردل' });
      var extraIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'تكلفة إضافية (اختياري)' });
      var sum = h('div', { class: 'muted', style: 'font-size:12px;line-height:1.9;margin-top:8px' });
      function upd() {
        var sell = Number(sellIn.value) || 0, extra = Number(extraIn.value) || 0;
        var cost = mat + extra;
        sum.textContent = 'إجمالي الكيلو: ' + money2(intent.count * Number(b.weight_kg)) + ' كجم' +
          ' · تكلفة الخامات: ' + money(mat) + ' ج · إجمالي التكلفة: ' + money(cost) + ' ج' +
          ' · تكلفة الجردل: ' + money2(cost / intent.count) + ' ج' +
          (sell > 0 ? ' · البيع: ' + money(sell * intent.count) + ' ج · الربح: ' + money(sell * intent.count - cost) + ' ج' : '');
      }
      sellIn.addEventListener('input', upd);
      extraIn.addEventListener('input', upd);
      upd();

      var save = h('button', { class: 'btn gold', text: 'تأكيد التشغيلة' });
      var cancel = h('button', { class: 'btn ghost', style: 'margin-top:8px', text: 'إلغاء' });
      save.addEventListener('click', function () {
        save.disabled = true;
        rpc('wh_run_create', { p_token: state.token, p_type_id: b.id, p_buckets: intent.count,
          p_extra: Number(extraIn.value || 0), p_wholesale: 0, p_sell: Number(sellIn.value || 0),
          p_items: items }).then(function (res) {
          save.disabled = false;
          if (res && res.error) {
            toast((res.error === 'not_enough' ? 'الكمية أكبر من المتاح' : 'مش قادر أسجّل التشغيلة') + (res.item ? ' (' + res.item + ')' : ''), 'err');
            return;
          }
          toast('اتسجلت التشغيلة — تكلفة الجردل ' + money2(res.cost_per_bucket) + ' ج', 'ok');
          go('log');
        }).catch(function (err) { save.disabled = false; if (!handleAuthError(err)) toast('مش قادر أسجّل', 'err'); });
      });
      cancel.addEventListener('click', function () { confirmBox.textContent = ''; });

      confirmBox.appendChild(h('div', { class: 'card', style: 'border-color:#3a2f18;background:linear-gradient(165deg,#1c1710,#111116 70%)' },
        h('div', { class: 'card-head' },
          h('h3', { text: 'تشغيلة إنتاج' }),
          h('span', { class: 'badge gold', text: 'راجعها قبل الحفظ' })),
        h('div', { style: 'margin:4px 0 8px' },
          h('div', { style: 'font-weight:700;color:var(--gold-2)', text: b.name + ' · ' + money2(intent.count) + ' جردل' })),
        h('div', null, rows.map(function (r) {
          return h('div', { class: 'row', style: 'padding:4px 0' },
            h('span', { class: 'name', style: 'flex:1', text: r.item }),
            h('span', { class: 'num', style: 'text-align:left', text: money2(r.kg) + ' كجم' }));
        })),
        missing.length
          ? h('p', { class: 'muted', style: 'color:var(--red);margin-top:6px', text: 'مش في المخزون: ' + missing.join('، ') })
          : null,
        h('label', { text: 'سعر البيع للجردل' }), sellIn,
        h('label', { text: 'تكلفة إضافية' }), extraIn,
        sum,
        h('div', { style: 'margin-top:12px' }, save, cancel)));
    }

    function runAi(payload) {
      aiMsg.textContent = '';
      confirmBox.textContent = '';
      aiMsg.style.color = 'var(--muted)';
      aiMsg.textContent = 'بفهم الكلام...';
      payload.token = state.token;
      aiParse(payload).then(function (res) {
        aiMsg.textContent = '';
        aiMsg.style.color = '';
        var tr = (res && res.draft && res.draft.transcript) || '';
        var intent = tr ? findRunIntent(tr, buckets) : null;
        if (intent) { showRunDraft(intent); return; }
        confirmBox.appendChild(draftCard(res.draft));
      }).catch(function (err) {
        aiMsg.style.color = '';
        aiMsg.textContent = '';
        aiError(err);
      });
    }

    var aiBtn = h('button', { class: 'btn gold', type: 'button', text: 'افهم الكلام' });
    aiBtn.addEventListener('click', function () {
      var t = aiText.value.trim();
      if (!t) { aiMsg.textContent = 'اكتب حاجة الأول'; return; }
      var intent = findRunIntent(t, buckets);
      if (intent) { showRunDraft(intent); return; }
      runAi({ text: t });
    });

    micBtn.addEventListener('click', function () {
      if (rec) {
        var audio = rec.stop();
        rec = null;
        micBtn.style.color = '';
        aiMsg.textContent = 'بفرّغ الريك...';
        runAi({ audio: audio.b64, mime: audio.mime });
        return;
      }
      aiMsg.textContent = '';
      aiMsg.style.color = '';
      recordAudio().then(function (r) {
        rec = r;
        micBtn.style.color = 'var(--red)';
        aiMsg.textContent = 'بيسمع... دوس تاني لما تخلص';
      }).catch(function () {
        aiMsg.textContent = 'مش قادر أفتح المايك — اسمح للمتصفح بالوصول';
      });
    });

    var aiBox = h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('h3', { text: 'اكتب أو اتكلم' }),
        h('span', { class: 'muted', text: 'بالكلام العادي' })),
      aiText,
      h('div', { style: 'display:flex;gap:8px;align-items:center' }, aiBtn, micBtn),
      aiMsg,
      confirmBox);

    var form = h('form', {
      class: 'log-form',
      onsubmit: function (e) {
        e.preventDefault();
        msg.textContent = '';
        var payload = {};
        Object.keys(qty).forEach(function (k) {
          var v = Number(qty[k].value || 0);
          if (v > 0) payload[k] = v;
        });
        if (Object.keys(payload).length === 0 && !confirm('مفيش أصناف متسجلة — تحفظ كده؟')) return;
        btn.disabled = true;
        rpc('wh_log_daily', {
          p_token: state.token,
          p_day: String(dateInput.value || ''),
          p_revenue: String(Number(revInput.value || 0)),
          p_operating: String(Number(opInput.value || 0)),
          p_items: payload
        }).then(function (res) {
          btn.disabled = false;
          if (res && res.error) { msg.textContent = logError(res); return; }
          toast('تم التسجيل — صافي اليوم ' + money(Number(revInput.value || 0) - Number(opInput.value || 0)) + ' ج.م', 'ok');
          go('log', true);
        }).catch(function (err) {
          btn.disabled = false;
          if (!handleAuthError(err)) msg.textContent = 'مش قادر أسجّل دلوقتي — جرب تاني';
        });
      }
    },
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'التاريخ' })),
        dateInput),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'الأرقام' })),
        h('label', { for: 'log-rev', text: 'الإيراد (ج.م)' }), revInput,
        h('label', { for: 'log-op', text: 'التشغيل (ج.م)' }), opInput),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'البراميل المستخدمة' }), h('span', { class: 'muted', text: 'سيبه فاضي لو مش مستخدم' })),
        h('div', { class: 'items' }, fields)),
      msg, btn);

    return h('div', null,
      pageHead('تسجيل حركة اليوم', 'اكتب بالكلام العادي أو سجّل صوتك — والبوت يحسب'),
      d.today ? h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'مسجّل بالفعل النهاردة' }), h('span', { class: 'badge gold', text: 'تعديل' })),
        h('p', { class: 'muted', text: 'إيراد ' + money(d.today.revenue) + ' · تشغيل ' + money(d.today.operating) + ' · صافي ' + money(d.today.net) }),
        h('p', { class: 'hint', text: 'لو سجلت تاني هيستبدل أرقام اليوم.' })) : null,
      aiBox,
      form);
  }
  function logError(res) {
    var map = {
      bad_date: 'التاريخ مش مظبوط',
      bad_revenue: 'الإيراد لازم يكون رقم موجب',
      bad_operating: 'التشغيل لازم يكون رقم موجب',
      bad_qty: 'فيه كمية غلط',
      unknown_item: 'صنف مش موجود',
      not_enough: 'الكمية أكبر من المتاح',
      bad_items: 'بيانات الأصناف غلط'
    };
    var base = map[res.error] || 'حصل خطأ';
    return res.item ? base + ' (' + res.item + ')' : base;
  }

  var SET_ERR = {
    bad_username: 'اليوزر لازم ٣ حروف على الأقل: حروف إنجليزي صغيرة وأرقام و _ بس',
    bad_name: 'الاسم مطلوب',
    bad_role: 'الصلاحية غلط',
    weak_password: 'الباسورد لازم ٦ خانات على الأقل',
    exists: 'اليوزر ده موجود بالفعل',
    not_found: 'المستخدم مش موجود',
    cannot_disable_self: 'مش تقدر توقف حسابك'
  };
  function screenSettings(d, users) {
    var typesList = d.types || [];
    var cfg = d.config || {};
    var daily = cfg.daily_report || { enabled: true, time: '09:00' };
    var weekly = cfg.weekly_report || { enabled: true, time: '09:00' };
    var monthly = cfg.monthly_report || { enabled: true, time: '09:00' };
    var alertCfg = cfg.alert_low_stock || { enabled: true };

    function toggleRow(title, sub, obj, key) {
      var input = h('input', { type: 'checkbox' });
      input.checked = !!obj.enabled;
      input.addEventListener('change', function () {
        var payload = Object.assign({}, obj, { enabled: input.checked });
        rpc('wh_config_set', { p_token: state.token, p_key: key, p_value: payload })
          .then(function () { toast('تم الحفظ', 'ok'); })
          .catch(function (err) { if (!handleAuthError(err)) toast('مش قادر أحفظ', 'err'); });
      });
      return h('div', { class: 'user-row' },
        h('div', { class: 'info' }, h('b', { text: title }), h('span', { class: 'muted', text: sub })),
        h('label', { class: 'switch' }, input, h('span')));
    }

    var addForm = (function () {
      var uname = h('input', { type: 'text', dir: 'ltr', placeholder: 'username', maxlength: '30', autocapitalize: 'none', spellcheck: 'false' });
      var name = h('input', { type: 'text', placeholder: 'الاسم', maxlength: '60' });
      var role = h('select', null,
        h('option', { value: 'accountant', text: 'محاسب — تقارير بس' }),
        h('option', { value: 'supervisor', text: 'مشرف مخزن — تسجيل بس' }),
        h('option', { value: 'owner', text: 'صاحب الورشة — صلاحية كاملة' }));
      var code = h('input', { type: 'password', dir: 'ltr', placeholder: '٦ خانات على الأقل', maxlength: '72', autocomplete: 'new-password' });
      var msg = h('p', { class: 'msg' });
      var btn = h('button', { class: 'btn gold', type: 'submit', text: 'إضافة المستخدم' });
      var form = h('form', {
        onsubmit: function (e) {
          e.preventDefault();
          msg.textContent = '';
          btn.disabled = true;
          rpc('wh_user_add', {
            p_token: state.token, p_username: uname.value.trim().toLowerCase(), p_name: name.value,
            p_role: role.value, p_code: code.value
          }).then(function (res) {
            btn.disabled = false;
            if (res && res.error) {
              msg.textContent = SET_ERR[res.error] || 'حصل خطأ';
              return;
            }
            toast('تمت الإضافة', 'ok');
            go('settings', true);
          }).catch(function (err) {
            btn.disabled = false;
            if (!handleAuthError(err)) msg.textContent = 'مش قادر أضيف';
          });
        }
      },
        h('label', { text: 'اليوزر (حروف إنجليزي صغيرة وأرقام و _)' }), uname,
        h('label', { text: 'الاسم' }), name,
        h('label', { text: 'الصلاحية' }), role,
        h('label', { text: 'الباسورد (٦ خانات على الأقل — حروف وأرقام ورموز)' }), code,
        msg, btn);
      return form;
    })();

    var priceInputs = {};
    var priceOriginal = {};
    var priceRows = [];
    var priceItems = d.items || [];
    priceItems.forEach(function (it) { priceOriginal[it.name] = String(Number(it.price || 0)); });

    function arNorm(v) {
      return String(v || '').replace(/[\u064B-\u0652\u0670\u0640]/g, '')
        .replace(/[\u0623\u0625\u0622\u0671]/g, '\u0627')
        .replace(/\u0649/g, '\u064A')
        .replace(/\u0629/g, '\u0647')
        .toLowerCase().trim();
    }

    var priceListBox = h('div', { style: 'max-height:360px;overflow-y:auto;overscroll-behavior:contain;padding-inline-end:4px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding-top:6px;padding-bottom:6px' });
    priceItems.forEach(function (it) {
      var inp = h('input', { type: 'number', min: '0', step: '1', inputmode: 'numeric',
        value: String(Number(it.price || 0)), 'aria-label': 'سعر كيلو ' + it.name,
        style: 'margin:0;padding:8px;width:104px;text-align:center' });
      priceInputs[it.name] = inp;
      var valSpan = h('span', { class: 'muted', style: 'font-size:11px;min-width:92px;text-align:center',
        text: (Number(it.weight_kg) > 0 && Number(it.price) > 0) ? money(it.value) + ' ج' : '—' });
      inp.addEventListener('input', function () {
        var v = (Number(inp.value) || 0) * (Number(it.weight_kg) || 0);
        valSpan.textContent = v > 0 ? money(v) + ' ج' : '—';
      });
      var row = h('div', { style: 'padding:10px 0;border-bottom:1px solid var(--line)' },
        h('div', { style: 'font-weight:600;line-height:1.4;white-space:normal;overflow-wrap:anywhere', text: it.name }),
        h('div', { class: 'muted', style: 'font-size:11px;margin:3px 0 8px', text: money(itemKg(it)) + ' كجم · ' + money2(it.type_weight) + ' كجم للبرميل' }),
        h('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' },
          inp,
          h('span', { class: 'muted', text: 'ج/كجم' }),
          valSpan));
      row.setAttribute('data-name', it.name);
      row.setAttribute('data-key', arNorm(it.name));
      priceRows.push(row);
      priceListBox.appendChild(row);
    });
    var priceEmpty = h('p', { class: 'muted', text: 'مفيش صنف بالاسم ده', style: 'display:none;margin:8px 0 0;text-align:center' });
    var priceCount = h('span', { class: 'muted', text: priceItems.length + ' صنف' });
    var priceSearch = h('input', { type: 'search', placeholder: 'دوّر على صنف…', 'aria-label': 'بحث في الأصناف', autocomplete: 'off', style: 'margin:0 0 10px' });
    function priceFilter() {
      var q = arNorm(priceSearch.value);
      var shown = 0;
      priceRows.forEach(function (r) {
        var hit = !q || r.getAttribute('data-key').indexOf(q) >= 0;
        r.style.display = hit ? '' : 'none';
        if (hit) shown++;
      });
      priceEmpty.style.display = shown ? 'none' : '';
      priceCount.textContent = q ? (shown + ' من ' + priceItems.length + ' صنف') : (priceItems.length + ' صنف');
    }
    priceSearch.addEventListener('input', priceFilter);

    var priceSaveBtn = h('button', { class: 'btn ghost', style: 'margin-top:12px', text: 'حفظ الأسعار' });
    priceSaveBtn.addEventListener('click', function () {
      var changed = Object.keys(priceInputs).filter(function (n) {
        return String(Number(priceInputs[n].value || 0)) !== priceOriginal[n];
      });
      if (!changed.length) { toast('مفيش تغيير في الأسعار', 'ok'); return; }
      priceSaveBtn.disabled = true;
      Promise.all(changed.map(function (n) {
        return rpc('wh_price_set', { p_token: state.token, p_name: n, p_price: String(Number(priceInputs[n].value || 0)) });
      })).then(function () {
        changed.forEach(function (n) { priceOriginal[n] = String(Number(priceInputs[n].value || 0)); });
        priceSaveBtn.disabled = false;
        toast('اتحفظ ' + changed.length + ' سعر', 'ok');
      }).catch(function (err) {
        priceSaveBtn.disabled = false;
        if (!handleAuthError(err)) toast('مش قادر أحفظ', 'err');
      });
    });

    function typeRow(t) {
      if (typeEdit === t.id) {
        var tn = h('input', { type: 'text', value: t.name, maxlength: '40', 'aria-label': 'اسم النوع' });
        tn.style.margin = '0';
        var tw = h('input', { type: 'number', value: String(t.weight_kg), min: '0.5', step: '0.5', dir: 'ltr', 'aria-label': 'الوزن بالكيلو' });
        tw.style.margin = '0'; tw.style.width = '96px';
        function saveType() {
          var nm = tn.value.trim();
          var wv = Number(tw.value);
          if (!nm) { toast('اكتب اسم النوع', 'err'); return; }
          if (!wv || wv <= 0) { toast('الوزن لازم يكون أكبر من صفر', 'err'); return; }
          rpc('wh_type_update', { p_token: state.token, p_id: t.id, p_name: nm, p_weight: wv }).then(function (res) {
            if (res && res.error === 'exists') { toast('فيه نوع تاني بنفس الاسم', 'err'); return; }
            if (res && res.error === 'bad_name') { toast('الاسم لازم من ١ لـ ٤٠ حرف', 'err'); return; }
            if (res && res.error === 'bad_weight') { toast('الوزن مش مظبوط', 'err'); return; }
            typeEdit = null; toast('اتعدّل النوع', 'ok'); go('settings');
          }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر', 'err'); });
        }
        return h('div', { class: 'row' }, tn, tw,
          h('button', { class: 'btn gold small', text: 'احفظ', onclick: saveType }),
          h('button', { class: 'btn ghost small', text: 'إلغاء', onclick: function () { typeEdit = null; go('settings'); } }));
      }
      return h('div', { class: 'row' },
        h('div', { class: 'name', style: 'flex:1' },
          h('div', { text: t.name }),
          h('div', { class: 'muted', style: 'font-size:11px', text: money2(t.weight_kg) + ' كجم · ' + (t.items_count || 0) + ' صنف' })),
        h('button', { class: 'btn ghost small', text: 'تعديل', onclick: function () { typeEdit = t.id; go('settings'); } }),
        h('button', { class: 'btn ghost small', text: 'مسح', onclick: function () {
          rpc('wh_type_delete', { p_token: state.token, p_id: t.id }).then(function (res) {
            if (res && res.error === 'in_use') { toast('النوع ده مستخدم في ' + res.items + ' صنف — غيّر نوعهم الأول', 'err'); return; }
            if (res && res.error === 'last_type') { toast('لازم يفضل نوع واحد على الأقل', 'err'); return; }
            toast('اتمسح النوع', 'ok'); go('settings');
          }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر', 'err'); });
        } }));
    }

    var typeNameIn = h('input', { type: 'text', placeholder: 'مثال: برميل ١٢٠ كجم', maxlength: '40' });
    var typeWeightIn = h('input', { type: 'number', min: '0.5', step: '0.5', placeholder: 'الوزن بالكيلو', dir: 'ltr' });
    var typeAddBtn = h('button', { class: 'btn gold', text: 'أضف النوع' });
    typeAddBtn.addEventListener('click', function () {
      var nm = typeNameIn.value.trim();
      var wv = Number(typeWeightIn.value);
      if (!nm) { toast('اكتب اسم النوع', 'err'); return; }
      if (!wv || wv <= 0) { toast('الوزن لازم يكون أكبر من صفر', 'err'); return; }
      typeAddBtn.disabled = true;
      rpc('wh_type_add', { p_token: state.token, p_name: nm, p_weight: wv }).then(function (res) {
        typeAddBtn.disabled = false;
        if (res && res.error === 'exists') { toast('النوع ده موجود بالفعل', 'err'); return; }
        if (res && res.error === 'bad_name') { toast('الاسم لازم من ١ لـ ٤٠ حرف', 'err'); return; }
        if (res && res.error === 'bad_weight') { toast('الوزن مش مظبوط', 'err'); return; }
        toast('اتضاف النوع: ' + nm, 'ok'); go('settings');
      }).catch(function (err) {
        typeAddBtn.disabled = false;
        if (!handleAuthError(err)) toast('مش قادر أضيف', 'err');
      });
    });

    var typesCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'أنواع البراميل' }), h('span', { class: 'muted', text: (typesList || []).length + ' نوع' })),
      h('p', { class: 'muted', style: 'font-size:11px;margin:0 0 8px', text: 'كل نوع ليه وزنه بالكيلو. وزن أي صنف = عدد البراميل × وزن النوع اللي مختاره.' }),
      (typesList && typesList.length)
        ? h('div', { class: 'rows' }, typesList.map(function (t) { return typeRow(t); }))
        : h('div', { class: 'empty', text: 'مفيش أنواع لسه' }),
      h('label', { text: 'اسم النوع' }), typeNameIn,
      h('label', { text: 'الوزن بالكيلو' }), typeWeightIn,
      typeAddBtn);

    var pricesCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'الأسعار' }), h('span', { class: 'muted', text: 'سعر الكيلو · كل الأصناف' })),
      h('p', { class: 'muted', style: 'font-size:11px;margin:0 0 8px', text: 'سعر الكيلو لكل صنف — القيمة = وزن المخزون × سعر الكيلو. الوزن = البراميل × وزن البرميل.' }),
      (priceItems.every(function (it) { return !Number(it.price); })
        ? h('p', { class: 'muted', style: 'margin-bottom:10px;color:var(--gold)', text: 'كل الأسعار لسه صفر — سجّل سعر الكيلو عشان نحسب قيمة المخزون وتكلفة الخامات.' })
        : null),
      h('div', { style: 'display:flex;align-items:center;justify-content:space-between;margin-bottom:6px' }, priceCount),
      priceSearch,
      priceListBox,
      priceEmpty,
      priceSaveBtn);

    return h('div', null,
      pageHead('الإعدادات', 'مين يقدر يستخدم البوت، والتقارير بتوصل إمتى'),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'المسموح لهم' }), h('span', { class: 'muted', text: (users || []).length + ' مستخدمين' })),
        h('div', null, (users || []).map(function (u) {
          var initial = (u.name || '?').trim().charAt(0);
          var row = h('div', { class: 'user-row' },
            h('div', { class: 'avatar', text: initial }),
            h('div', { class: 'info' }, h('b', { text: u.name }), h('span', { text: '@' + u.username })),
            h('span', { class: 'badge ' + (u.role === 'owner' ? 'gold' : ''), text: ROLE_AR[u.role] || u.role }),
            u.active ? null : h('span', { class: 'badge red', text: 'موقوف' }));
          var actions = h('div', { style: 'display:flex;gap:6px;margin:0 0 10px;flex-wrap:wrap' },
            h('button', { class: 'badge', type: 'button', text: 'يوزر جديد', onclick: function () {
              var v = window.prompt('اليوزر الجديد لـ ' + u.name, u.username);
              if (!v) return;
              rpc('wh_user_rename', { p_token: state.token, p_username: u.username, p_new_username: v.trim().toLowerCase() })
                .then(function (res) {
                  if (res && res.error) { toast(SET_ERR[res.error] || 'مش قادر', 'err'); return; }
                  toast('اتغير اليوزر لـ @' + res.username, 'ok'); go('settings', true);
                }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر', 'err'); });
            } }),
            h('button', { class: 'badge', type: 'button', text: 'باسورد جديد', onclick: function () {
              var v = window.prompt('باسورد جديد لـ ' + u.name + ' (٦ خانات على الأقل — حروف وأرقام ورموز)', '');
              if (!v) return;
              rpc('wh_user_code', { p_token: state.token, p_username: u.username, p_code: v.trim() })
                .then(function (res) {
                  if (res && res.error) { toast(SET_ERR[res.error] || 'مش قادر', 'err'); return; }
                  toast('اتغير الباسورد — جلسات المستخدم ده اتقفلت', 'ok');
                }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر', 'err'); });
            } }),
            h('button', { class: 'badge' + (u.active ? '' : ' green'), type: 'button', text: u.active ? 'إيقاف' : 'تشغيل', onclick: function () {
              rpc('wh_user_update', { p_token: state.token, p_username: u.username, p_active: !u.active, p_role: null, p_name: null })
                .then(function (res) {
                  if (res && res.error) { toast(SET_ERR[res.error] || 'مش قادر', 'err'); return; }
                  toast(u.active ? 'اتوقف' : 'اتشغّل', 'ok'); go('settings', true);
                }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر', 'err'); });
            } }));
          return h('div', null, row, actions);
        }))),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'إضافة مستخدم' })),
        addForm),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'التقارير' })),
        toggleRow('التقرير اليومي', 'كل يوم ما عدا الجمعة · ' + (daily.time || '09:00'), daily, 'daily_report'),
        toggleRow('تقرير الأسبوع', 'كل سبت · ' + (weekly.time || '09:00'), weekly, 'weekly_report'),
        toggleRow('ملخص الشهر', 'أول كل شهر · ' + (monthly.time || '09:00'), monthly, 'monthly_report'),
        toggleRow('تنبيه المخزون', 'لما صنف يخلص أو يفضل برميل واحد', alertCfg, 'alert_low_stock')),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'البيانات' })),
        h('div', { class: 'user-row' },
          h('div', { class: 'info' },
            h('b', { text: 'مخزن-وحساب-يومي' }),
            h('span', { class: 'muted', text: 'شيت جوجل · ' + (d.items || []).length + ' صنف · ' + syncText(cfg) })),
          h('span', { class: 'badge ' + (cfg.last_sync ? 'green' : 'gold'), text: cfg.last_sync ? 'متزامن' : 'لسه' }))),
      pricesCard,
      h('p', { class: 'footer-note', text: 'بوت المخزن · نسخة ' + (CFG.version || '1.0.0') }));
  }


  /* ---------------- تشغيلة إنتاج ---------------- */
  function screenRuns(d) {
    var buckets = (d && d.buckets) || [];
    var mixNames = {};
    buckets.forEach(function (b) { (b.mix || []).forEach(function (m) { mixNames[m.item] = 1; }); });
    var stock = ((d && d.stock) || []).filter(function (i) {
      return Number(i.remaining) > 0 || mixNames[i.item];
    });
    var runs = (d && d.runs) || [];

    var typeSel = h('select', { 'aria-label': 'نوع الجردل' });
    buckets.forEach(function (b) {
      var o = h('option', { value: String(b.id), text: b.name + ' — ' + money2(b.weight_kg) + ' كجم' });
      o.setAttribute('data-weight', String(b.weight_kg));
      typeSel.appendChild(o);
    });
    var nbIn = h('input', { type: 'number', inputmode: 'numeric', min: '1', step: '1', dir: 'ltr', placeholder: 'مثال: 100' });
    var extraIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'اختياري' });
    var wholeIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'ج.م للجردل' });
    var sellIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'ج.م للجردل' });
    var summary = h('div', { class: 'muted', style: 'font-size:12px;line-height:1.9;margin-top:10px' });
    var msg = h('p', { class: 'msg' });
    var goBtn = h('button', { class: 'btn gold', text: 'سجّل التشغيلة' });

    var mats = {};
    var matInputs = stock.map(function (it) {
      var inp = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr', placeholder: 'كجم', style: 'width:92px;margin:0' });
      mats[it.item] = inp;
      return h('div', { style: 'display:flex;align-items:center;gap:8px;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--line)' },
        h('div', { style: 'min-width:0' },
          h('div', { style: 'line-height:1.35;white-space:normal;overflow-wrap:anywhere', text: it.item }),
          h('div', { class: 'muted', style: 'font-size:10px', text: kgTxt(itemKg(it)) + ' متبقي' })),
        inp);
    });

    function typeWeight() {
      var o = typeSel.options[typeSel.selectedIndex];
      return o ? Number(o.getAttribute('data-weight')) || 0 : 0;
    }
    function calc() {
      var w = typeWeight();
      var nb = Number(nbIn.value) || 0;
      var extra = Number(extraIn.value) || 0;
      var mat = 0;
      stock.forEach(function (it) {
        var kg = Number(mats[it.item].value) || 0;
        if (kg > 0) mat += kg * (Number(it.price) || 0);
      });
      var totalKg = nb * w;
      var cost = mat + extra;
      var sell = Number(sellIn.value) || 0;
      return { w: w, nb: nb, extra: extra, mat: mat, totalKg: totalKg, cost: cost,
        perBucket: nb > 0 ? cost / nb : 0, revenue: sell * nb, profit: sell * nb - cost };
    }
    var byId = {};
    buckets.forEach(function (b) { byId[String(b.id)] = b; });
    function prefill() {
      var b = byId[String(typeSel.value)];
      var nb = Number(nbIn.value) || 0;
      if (!b || !nb) return;
      var mix = b.mix || [];
      stock.forEach(function (it) {
        var hit = null;
        for (var i = 0; i < mix.length; i++) { if (mix[i].item === it.item) { hit = mix[i]; break; } }
        mats[it.item].value = hit ? String(Math.round(Number(hit.kg) * nb * 1000) / 1000) : '';
      });
      upd();
    }
    typeSel.addEventListener('change', prefill);
    nbIn.addEventListener('input', prefill);
    if (buckets.length && !nbIn.value) nbIn.value = '1';
    prefill();
    function upd() {
      var c = calc();
      summary.textContent = 'إجمالي الكيلو: ' + money2(c.totalKg) + ' كجم · تكلفة الخامات: ' + money(c.mat) + ' ج' +
        ' · إجمالي التكلفة: ' + money(c.cost) + ' ج · تكلفة الجردل: ' + money2(c.perBucket) + ' ج' +
        (c.revenue > 0 ? ' · البيع: ' + money(c.revenue) + ' ج · الربح: ' + money(c.profit) + ' ج' : '');
    }
    [typeSel, nbIn, extraIn, wholeIn, sellIn].forEach(function (el) { el.addEventListener('input', upd); el.addEventListener('change', upd); });
    matInputs.forEach(function (row) {
      var inp = row.querySelector('input');
      if (inp) inp.addEventListener('input', upd);
    });

    goBtn.addEventListener('click', function () {
      msg.textContent = '';
      var nb = Number(nbIn.value) || 0;
      if (!typeSel.value) { toast('اختار نوع الجردل', 'err'); return; }
      if (nb <= 0) { toast('اكتب عدد الجردلات', 'err'); return; }
      var items = {};
      var any = false;
      Object.keys(mats).forEach(function (n) {
        var kg = Number(mats[n].value) || 0;
        if (kg > 0) { items[n] = kg; any = true; }
      });
      if (!any) { toast('اكتب الخامات المستخدمة بالكيلو', 'err'); return; }
      goBtn.disabled = true;
      rpc('wh_run_create', {
        p_token: state.token, p_type_id: Number(typeSel.value), p_buckets: nb,
        p_extra: Number(extraIn.value || 0), p_wholesale: Number(wholeIn.value || 0),
        p_sell: Number(sellIn.value || 0), p_items: items
      }).then(function (res) {
        goBtn.disabled = false;
        if (res && res.error) {
          var map = { bad_type: 'نوع الجردل مش مظبوط', bad_buckets: 'عدد الجردلات مش مظبوط',
            bad_extra: 'التكلفة الإضافية مش مظبوطة', bad_qty: 'كمية خام غلط',
            unknown_item: 'صنف مش موجود', no_weight: 'صنف من غير وزن برميل',
            not_enough: 'الكمية أكبر من المتاح' };
          toast((map[res.error] || 'مش قادر أسجّل') + (res.item ? ' (' + res.item + ')' : ''), 'err');
          return;
        }
        toast('اتسجلت التشغيلة — تكلفة الجردل ' + money2(res.cost_per_bucket) + ' ج', 'ok');
        go('runs');
      }).catch(function (err) {
        goBtn.disabled = false;
        if (!handleAuthError(err)) toast('مش قادر أسجّل التشغيلة', 'err');
      });
    });

    var history = runs.length
      ? h('div', null, runs.map(function (r) {
          return h('div', { style: 'padding:10px 0;border-bottom:1px solid var(--line)' },
            h('div', { style: 'font-weight:600;line-height:1.4', text: r.type_name + ' · ' + money2(r.buckets) + ' جردل' }),
            h('div', { style: 'color:var(--gold-2);font-weight:700;margin:3px 0 2px', text: money2(r.total_kg) + ' كجم' }),
            h('div', { class: 'muted', style: 'font-size:11px;line-height:1.7;white-space:normal' },
              'تكلفة الجردل ' + money2(r.cost_per_bucket) + ' ج · إجمالي التكلفة ' + money(r.total_cost) + ' ج' +
              (Number(r.sell_per_bucket) > 0 ? ' · ربح ' + money(r.profit) + ' ج' : '')),
            h('div', { class: 'muted', style: 'font-size:10px', text: dayLabel(r.day) }));
        }))
      : h('div', { class: 'empty', text: 'مفيش تشغيلات لسه' });

    return h('div', null,
      pageHead('تشغيلة إنتاج', 'اختار نوع الجردل، عدد الجردلات، والخامات اللي استخدمتها'),
      buckets.length
        ? h('div', { class: 'card' },
            h('div', { class: 'card-head' }, h('h3', { text: 'تشغيلة جديدة' })),
            h('label', { text: 'نوع الجردل' }), typeSel,
            h('label', { text: 'عدد الجردلات' }), nbIn,
            h('label', { text: 'تكلفة إضافية (اختياري)' }), extraIn,
            h('label', { text: 'سعر الجملة للجردل' }), wholeIn,
            h('label', { text: 'سعر البيع للجردل' }), sellIn,
            summary,
            msg, goBtn)
        : h('div', { class: 'card' }, h('p', { class: 'muted', text: 'عرّف نوع جردل الأول من الشاشة الأولى.' })),
      stock.length
        ? h('div', { class: 'card' },
            h('div', { class: 'card-head' }, h('h3', { text: 'الخامات المستخدمة (كجم)' })),
            h('div', null, matInputs))
        : h('div', { class: 'card' }, h('p', { class: 'muted', text: 'مفيش أصناف في المخزون.' })),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'آخر التشغيلات' }), h('span', { class: 'muted', text: runs.length + ' تشغيلة' })),
        history));
  }

  /* ---------------- تعديل وإضافة أصناف ---------------- */
  var itemsEdit = null;
  var typeEdit = null;

  /* ---------- وزن البرميل بالكيلو + تعديل المخزون بالكيلو ---------- */
  function barrelKgOf(it) { return Number(it && it.type_weight) || 0; }
  function kgOf(it) { return Number(it && it.weight_kg) || 0; }

  function typesList() {
    return rpc('wh_types_list', { p_token: state.token }).then(function (r) {
      return (r && r.types) || [];
    });
  }

  /* نوع برميل بوزن معيّن — يتعمل لو مش موجود */
  function typeForKg(kg) {
    return typesList().then(function (types) {
      var i;
      for (i = 0; i < types.length; i++) {
        if (Math.abs(Number(types[i].weight_kg) - Number(kg)) < 0.001) return types[i];
      }
      var base = 'برميل ' + money2(kg) + ' كجم';
      var tries = 0;
      function add(nm) {
        return rpc('wh_type_add', { p_token: state.token, p_name: nm, p_weight: kg }).then(function (res) {
          if (res && res.error === 'exists') {
            tries++;
            if (tries > 9) return { error: 'exists' };
            return add(base + ' (' + (tries + 1) + ')');
          }
          if (res && res.error) return res;
          return typesList().then(function (ts) {
            for (var j = 0; j < ts.length; j++) {
              if (Math.abs(Number(ts[j].weight_kg) - Number(kg)) < 0.001) return ts[j];
            }
            return { error: 'not_found' };
          });
        });
      }
      return add(base);
    });
  }

  function setBarrelKg(name, kg) {
    return typeForKg(kg).then(function (t) {
      if (!t || t.error) return t || { error: 'bad_type' };
      return rpc('wh_item_type_set', { p_token: state.token, p_name: name, p_type_id: t.id });
    });
  }

  /* زوّد أو قلل كيلو على رصيد صنف */
  function adjustKg(it, deltaKg) {
    var bw = barrelKgOf(it);
    if (!bw) return Promise.resolve({ error: 'bad_weight' });
    var d = Math.round((deltaKg / bw) * 10000) / 10000;
    var newOpening = Math.round((Number(it.opening) + d) * 10000) / 10000;
    if (newOpening < 0) return Promise.resolve({ error: 'not_enough' });
    return rpc('wh_stock_opening_set', { p_token: state.token, p_name: it.name, p_opening: newOpening });
  }

  function itemsRow(it, types) {
    if (itemsEdit === it.name) {
      var inp = h('input', { type: 'text', value: it.name, maxlength: '60', 'aria-label': 'اسم الصنف' });
      inp.style.margin = '0';
      var bwEdit = h('input', { type: 'number', inputmode: 'decimal', min: '0.5', step: '0.5', dir: 'ltr',
        value: String(barrelKgOf(it) || ''), 'aria-label': 'وزن البرميل بالكيلو' });
      bwEdit.style.margin = '0'; bwEdit.style.width = '92px';
      function save() {
        var nv = inp.value.trim();
        var bw = Number(bwEdit.value);
        if (!nv) { toast('اكتب اسم الصنف', 'err'); return; }
        if (!bw || bw <= 0) { toast('اكتب وزن البرميل بالكيلو', 'err'); return; }
        var ren = (nv !== it.name)
          ? rpc('wh_item_rename', { p_token: state.token, p_old: it.name, p_new: nv })
          : Promise.resolve({ ok: true });
        ren.then(function (res) {
          if (res && res.error === 'exists') { toast('فيه صنف تاني بنفس الاسم ده', 'err'); return null; }
          if (res && res.error === 'not_found') { toast('الصنف مش موجود — بنحدّث الصفحة', 'err'); itemsEdit = null; go('items'); return null; }
          if (res && res.error === 'bad_name') { toast('الاسم لازم من ١ لـ ٦٠ حرف', 'err'); return null; }
          if (Math.abs(bw - barrelKgOf(it)) > 0.001) return setBarrelKg(nv, bw);
          return { ok: true };
        }).then(function (r2) {
          if (r2 === null) return;
          if (r2 && r2.error) { toast('مش قادر أحفظ وزن البرميل', 'err'); return; }
          itemsEdit = null;
          toast('اتعدّل الصنف', 'ok');
          go('items');
        }).catch(function (err) { if (!handleAuthError(err)) toast('مش قادر أعدّل — جرب تاني', 'err'); });
      }
      return h('div', { class: 'row', style: 'flex-wrap:wrap;gap:6px' }, inp, bwEdit,
        h('button', { class: 'btn gold small', text: 'احفظ', onclick: save }),
        h('button', { class: 'btn ghost small', text: 'إلغاء', onclick: function () { itemsEdit = null; go('items'); } }));
    }

    var kgIn = h('input', { type: 'number', inputmode: 'numeric', min: '1', step: '1', placeholder: 'كجم',
      'aria-label': 'كيلو', style: 'width:88px;margin:0' });
    var plus = h('button', { class: 'btn gold small', type: 'button', text: '+', 'aria-label': 'زوّد كيلو' });
    var minus = h('button', { class: 'btn ghost small', type: 'button', text: '−', 'aria-label': 'قلل كيلو' });
    function apply(sign) {
      var v = Number(kgIn.value);
      if (!v || v <= 0) { toast('اكتب عدد الكيلو', 'err'); return; }
      plus.disabled = true; minus.disabled = true;
      adjustKg(it, sign * v).then(function (res) {
        plus.disabled = false; minus.disabled = false;
        if (res && res.error === 'not_enough') { toast('مفيش كفاية كيلو', 'err'); return; }
        if (res && res.error) { toast('مش قادر أعدّل المخزون', 'err'); return; }
        toast((sign > 0 ? 'اتضاف ' : 'اتشال ') + money2(v) + ' كجم', 'ok');
        go('items');
      }).catch(function (err) {
        plus.disabled = false; minus.disabled = false;
        if (!handleAuthError(err)) toast('مش قادر أعدّل — جرب تاني', 'err');
      });
    }
    plus.addEventListener('click', function () { apply(1); });
    minus.addEventListener('click', function () { apply(-1); });

    return h('div', { style: 'padding:10px 0;border-bottom:1px solid var(--line)' },
      h('div', { style: 'font-weight:600;line-height:1.4;white-space:normal;overflow-wrap:anywhere', text: it.name }),
      h('div', { style: 'color:var(--gold-2);font-weight:700;margin:3px 0 2px', text: kgTxt(kgOf(it)) }),
      h('div', { class: 'muted', style: 'font-size:11px;margin:2px 0 8px',
        text: 'باقي ' + money2(it.remaining) + ' برميل × ' + money2(barrelKgOf(it)) + ' كجم للبرميل' }),
      h('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap' },
        kgIn, plus, minus,
        h('button', { class: 'btn ghost small', style: 'margin-inline-start:auto', text: 'تعديل',
          onclick: function () { itemsEdit = it.name; go('items'); } })));
  }

  function screenItems(d) {
    var items = (d && d.items) || [];
    var types = (d && d.types) || [];
    var nameIn = h('input', { type: 'text', placeholder: 'مثال: زيتون طبيعي', maxlength: '60' });
    var bwIn = h('input', { type: 'number', inputmode: 'decimal', min: '0.5', step: '0.5', dir: 'ltr',
      placeholder: 'مثال: 120' });
    var barrelsIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr',
      placeholder: 'مثال: 10' });
    var kgIn = h('input', { type: 'number', inputmode: 'numeric', min: '0', step: '1', dir: 'ltr',
      placeholder: 'اختياري' });
    var preview = h('p', { class: 'muted', style: 'font-size:12px;margin:8px 0 0' });
    var bucketSel = h('select', { 'aria-label': 'نوع الجردل' });
    var pendingPrice = 0;
    bucketSel.appendChild(h('option', { value: '', text: '— اختار نوع الجردل (اختياري) —' }));
    ((d && d.buckets) || []).forEach(function (b) {
      var o = h('option', { value: String(b.id), text: b.name + ' — ' + money2(b.weight_kg) + ' كجم · ' + money2(b.price_per_kg) + ' ج/كجم' });
      o.setAttribute('data-weight', String(b.weight_kg));
      o.setAttribute('data-price', String(b.price_per_kg));
      bucketSel.appendChild(o);
    });
    bucketSel.addEventListener('change', function () {
      var o = bucketSel.options[bucketSel.selectedIndex];
      if (!o || !o.value) { pendingPrice = 0; return; }
      bwIn.value = String(o.getAttribute('data-weight'));
      pendingPrice = Number(o.getAttribute('data-price')) || 0;
      updPreview();
    });
    var addBtn = h('button', { class: 'btn gold', text: 'أضف الصنف' });

    /* الرصيد: براميل × وزن البرميل، أو الكيلو اللي هو كتبه لو مفيش براميل */
    function calcBalance() {
      var bw = Number(bwIn.value) || 0;
      var nb = Number(barrelsIn.value) || 0;
      var kg = Number(kgIn.value) || 0;
      if (nb > 0 && bw > 0) return { kg: nb * bw, barrels: nb };
      if (kg > 0 && bw > 0) return { kg: kg, barrels: kg / bw };
      return { kg: 0, barrels: 0 };
    }
    function updPreview() {
      var c = calcBalance();
      if (!c.kg) { preview.textContent = ''; return; }
      preview.textContent = 'الرصيد: ' + money(c.kg) + ' كجم (' + money2(c.barrels) + ' برميل)';
    }
    [barrelsIn, bwIn, kgIn].forEach(function (el) { el.addEventListener('input', updPreview); });

    addBtn.addEventListener('click', function () {
      var nm = nameIn.value.trim();
      var bw = Number(bwIn.value);
      var nb = Number(barrelsIn.value || 0);
      var kg = Number(kgIn.value || 0);
      if (!nm) { toast('اكتب اسم الصنف', 'err'); return; }
      if (!bw || bw <= 0) { toast('اكتب وزن البرميل بالكيلو', 'err'); return; }
      if (nb < 0 || nb > 1000000) { toast('عدد البراميل مش مظبوط', 'err'); return; }
      if (kg < 0 || kg > 1000000) { toast('الرصيد مش مظبوط', 'err'); return; }
      var opening = calcBalance().barrels;
      addBtn.disabled = true;
      typeForKg(bw).then(function (t) {
        if (!t || t.error) return { error: 'bad_type' };
        return rpc('wh_item_add2', { p_token: state.token, p_name: nm, p_opening: opening, p_type_id: t.id });
      }).then(function (res) {
        if (res && res.error === 'exists') { addBtn.disabled = false; toast('الاسم ده موجود بالفعل', 'err'); return null; }
        if (res && res.error === 'bad_name') { addBtn.disabled = false; toast('الاسم لازم من ١ لـ ٦٠ حرف', 'err'); return null; }
        if (res && res.error) { addBtn.disabled = false; toast('مش قادر أضيف — جرب تاني', 'err'); return null; }
        if (pendingPrice > 0) {
          return rpc('wh_price_set', { p_token: state.token, p_name: nm, p_price: String(pendingPrice) })
            .then(function () { return { ok: true }; });
        }
        return { ok: true };
      }).then(function (r) {
        addBtn.disabled = false;
        if (!r) return;
        if (r.error) { toast('اتضاف الصنف بس الرصيد مش اتحفظ — عدّله من تحت', 'err'); go('items'); return; }
        toast('اتضاف الصنف: ' + nm, 'ok');
        go('items');
      }).catch(function (err) {
        addBtn.disabled = false;
        if (!handleAuthError(err)) toast('مش قادر أضيف — جرب تاني', 'err');
      });
    });

    return h('div', null,
      pageHead('الأصناف', 'اكتب وزن البرميل بالكيلو، والرصيد بيتحسب كيلو'),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'إضافة صنف' })),
        h('label', { text: 'اسم الصنف' }),
        nameIn,
        h('label', { text: 'نوع الجردل' }),
        bucketSel,
        h('label', { text: 'وزن البرميل (كجم)' }),
        bwIn,
        h('label', { text: 'عدد البراميل' }),
        barrelsIn,
        h('label', { text: 'أو اكتب الرصيد بالكيلو مباشرة (اختياري)' }),
        kgIn,
        preview,
        addBtn),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'الأصناف' }), h('span', { class: 'muted', text: items.length + ' صنف' })),
        items.length
          ? h('div', { class: 'rows' }, items.map(function (it) { return itemsRow(it, types); }))
          : h('div', { class: 'empty', text: 'مفيش أصناف — ضيف من فوق' })),
      h('p', { class: 'footer-note', text: 'الرصيد بالكيلو = عدد البراميل × وزن البرميل اللي كتبته للصنف.' }));
  }

  /* ---------------- navigation ---------------- */
  /* يحوّل تنبيهات المخزون من براميل لكيلو */
  function withKg(d, stock) {
    d = d || {};
    var w = {};
    ((stock && stock.items) || []).forEach(function (i) { w[i.item] = Number(i.type_weight) || 0; });
    (d.low_stock || []).forEach(function (x) {
      x.kg = Math.round((Number(x.remaining) || 0) * (w[x.item] || 0) * 100) / 100;
    });
    return d;
  }
  var LOADERS = {
    reports: function () {
      return Promise.all([
        rpc('wh_report2', { p_token: state.token }),
        rpc('wh_stock_view2', { p_token: state.token })
      ]).then(function (r) { return withKg(r[0], r[1]); });
    },
    stock: function () { return rpc('wh_stock_view2', { p_token: state.token }); },
    overview: function () {
      return Promise.all([
        rpc('wh_overview', { p_token: state.token }),
        rpc('wh_stock_view2', { p_token: state.token }),
        safe(function () { return rpc('wh_bucket_list', { p_token: state.token }); })
      ]).then(function (r) {
        var d = withKg(r[0], r[1]);
        d.buckets = (r[2] && r[2].types) || [];
        d.stockItems = ((r[1] && r[1].items) || []).filter(function (i) { return Number(i.remaining) > 0; })
          .map(function (i) { return i.item; });
        return d;
      });
    },
    log: function () {
      return Promise.all([
        rpc('wh_log_screen', { p_token: state.token }),
        safe(function () { return rpc('wh_bucket_list', { p_token: state.token }); }),
        safe(function () { return rpc('wh_stock_view2', { p_token: state.token }); })
      ]).then(function (r) {
        var d = r[0] || {};
        d.buckets = (r[1] && r[1].types) || [];
        d.stock = (r[2] && r[2].items) || [];
        return d;
      });
    },
    items: function () {
      return Promise.all([
        rpc('wh_items_v2', { p_token: state.token }),
        safe(function () { return rpc('wh_bucket_list', { p_token: state.token }); })
      ]).then(function (r) {
        var d = r[0] || {};
        d.buckets = (r[1] && r[1].types) || [];
        return d;
      });
    },
    runs: function () {
      return Promise.all([
        safe(function () { return rpc('wh_runs_list', { p_token: state.token }); }),
        safe(function () { return rpc('wh_bucket_list', { p_token: state.token }); }),
        rpc('wh_stock_view2', { p_token: state.token })
      ]).then(function (r) {
        return { runs: (r[0] && r[0].runs) || [], buckets: (r[1] && r[1].types) || [], stock: (r[2] && r[2].items) || [] };
      });
    },
    settings: function () {
      return Promise.all([
        rpc('wh_settings2', { p_token: state.token }),
        rpc('wh_users_list', { p_token: state.token })
      ]).then(function (r) { return { settings: r[0], users: r[1].users || [] }; });
    }
  };

  function renderTabs() {
    var nav = document.getElementById('tabs');
    nav.textContent = '';
    var tabs = TABS[(state.me && state.me.role) || 'supervisor'] || ['log'];
    tabs.forEach(function (t) {
      var btn = h('button', {
        class: state.tab === t ? 'on' : '',
        onclick: function () { go(t); }
      }, icon(TAB_ICON[t]), h('span', { text: TAB_LABEL[t] }));
      nav.appendChild(btn);
    });
    nav.className = 'tabs' + (tabs.length > 5 ? ' compact' : '');
    nav.hidden = tabs.length <= 1;
  }

  function go(tab, force) {
    if (!state.token) return;
    state.tab = tab;
    renderTabs();
    var view = document.getElementById('view');
    view.textContent = '';
    view.appendChild(loading());
    LOADERS[tab]().then(function (data) {
      view.textContent = '';
      if (tab === 'reports') view.appendChild(screenReports(data));
      else if (tab === 'stock') view.appendChild(screenStock(data));
      else if (tab === 'overview') view.appendChild(screenOverview(data));
      else if (tab === 'log') view.appendChild(screenLog(data));
      else if (tab === 'items') view.appendChild(screenItems(data));
      else if (tab === 'runs') view.appendChild(screenRuns(data));
      else if (tab === 'settings') view.appendChild(screenSettings(data.settings, data.users));
    }).catch(function (err) {
      view.textContent = '';
      if (handleAuthError(err)) return;
      view.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted', text: 'مش قادر أجيب البيانات — جرب تاني.' })));
    });
  }

  /* ---------------- boot ---------------- */
  function startSession(token, me) {
    state.token = token; state.me = me;
    localStorage.setItem(TOKEN_KEY, token);
    showApp();
    var tabs = TABS[me.role] || ['log'];
    go(tabs[0]);
  }

  document.getElementById('login-form').addEventListener('submit', function (e) {
    e.preventDefault();
    var btn = document.getElementById('login-btn');
    var msg = document.getElementById('login-msg');
    var uname = document.getElementById('uname').value.trim().toLowerCase();
    var code = document.getElementById('code').value.trim();
    msg.textContent = '';
    if (!uname || !code) { msg.textContent = 'اكتب اليوزر والباسورد'; return; }
    btn.disabled = true;
    rpc('wh_login', { p_username: uname, p_code: code }).then(function (res) {
      btn.disabled = false;
      if (res && res.token) { startSession(res.token, res); return; }
      if (res && res.error === 'too_many_attempts') {
        msg.textContent = 'محاولات كتير — استنى ربع ساعة وجرب تاني';
      } else {
        msg.textContent = 'اليوزر أو الباسورد غلط';
      }
    }).catch(function () {
      btn.disabled = false;
      msg.textContent = 'مش قادر أوصل للسيرفر — جرب تاني';
    });
  });

  function changeMyPassword() {
    var oldPw = window.prompt('الباسورد الحالي:');
    if (!oldPw) return;
    var newPw = window.prompt('الباسورد الجديد (٦ خانات على الأقل — حروف وأرقام ورموز):');
    if (!newPw) return;
    if (newPw.length < 6) { toast('الباسورد لازم ٦ خانات على الأقل', 'err'); return; }
    rpc('wh_change_code', { p_token: state.token, p_old: oldPw, p_new: newPw })
      .then(function (res) {
        if (res && res.error === 'bad_code') { toast('الباسورد الحالي غلط', 'err'); return; }
        if (res && res.error === 'weak_password') { toast('الباسورد الجديد قصير', 'err'); return; }
        toast('اتغير الباسورد — باقي الأجهزة اتقفلت', 'ok');
      })
      .catch(function (err) { if (!handleAuthError(err)) toast('مش قادر أغيّر الباسورد', 'err'); });
  }

  document.getElementById('passwd').addEventListener('click', changeMyPassword);
  document.getElementById('logout').addEventListener('click', logout);

  var saved = localStorage.getItem(TOKEN_KEY);
  if (saved) {
    rpc('wh_me', { p_token: saved }).then(function (me) {
      if (me && me.role) startSession(saved, me);
      else { localStorage.removeItem(TOKEN_KEY); showLogin(); }
    }).catch(function () {
      localStorage.removeItem(TOKEN_KEY);
      showLogin();
    });
  } else {
    showLogin();
  }
})();
