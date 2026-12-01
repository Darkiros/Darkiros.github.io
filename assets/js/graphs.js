/* Graphs generator: bar + pie charts of findings per severity */
(function () {
    'use strict';

    const STORE_KEY = 'ph-graphs';
    const SEVERITIES = [
        { key: 'low', EN: 'Low', FR: 'Faible', color: '#22c55e' },
        { key: 'medium', EN: 'Medium', FR: 'Moyenne', color: '#eab308' },
        { key: 'high', EN: 'High', FR: 'Élevée', color: '#f97316' },
        { key: 'critical', EN: 'Critical', FR: 'Critique', color: '#ef4444' },
    ];
    const TEXT = {
        EN: { axis: 'Number of vulnerabilities' },
        FR: { axis: 'Nombre de vulnérabilités' },
    };
    const t = PH.t;

    Chart.register(ChartDataLabels);

    const saved = PH.store.get(STORE_KEY, {}) || {};
    let lang = saved.lang === 'FR' || saved.lang === 'EN' ? saved.lang : PH.lang();
    document.getElementById(lang === 'FR' ? 'lang-fr' : 'lang-en').checked = true;
    SEVERITIES.forEach(function (s) {
        const v = parseInt(saved[s.key], 10);
        document.getElementById(s.key).value = isNaN(v) ? 0 : v;
    });

    function counts() {
        return SEVERITIES.map(function (s) {
            const v = parseInt(document.getElementById(s.key).value, 10);
            return isNaN(v) ? 0 : Math.min(999, Math.max(0, v));
        });
    }

    function palette(paper) {
        const light = paper || PH.theme() === 'light';
        return light
            ? { text: '#334155', grid: 'rgba(15,23,42,0.08)', label: '#0f172a' }
            : { text: '#cbd5e1', grid: 'rgba(148,163,184,0.14)', label: '#f1f5f9' };
    }

    const whiteBackground = {
        id: 'whiteBackground',
        beforeDraw: function (chart, args, opts) {
            if (!opts || !opts.enabled) return;
            const ctx = chart.ctx;
            ctx.save();
            ctx.fillStyle = '#ffffff';
            ctx.fillRect(0, 0, chart.width, chart.height);
            ctx.restore();
        },
    };

    function config(type, data, paper) {
        const p = palette(paper);
        const labels = SEVERITIES.map(function (s) { return s[lang]; });
        const colors = SEVERITIES.map(function (s) { return s.color; });
        const font = { family: 'Inter, system-ui, sans-serif' };
        const base = {
            responsive: !paper,
            maintainAspectRatio: false,
            animation: paper ? false : { duration: 350 },
            devicePixelRatio: paper ? 2 : undefined,
            layout: { padding: paper ? 24 : 8 },
            plugins: {
                whiteBackground: { enabled: !!paper },
                tooltip: { enabled: !paper },
            },
        };
        if (type === 'bar') {
            return {
                type: 'bar',
                data: { labels: labels, datasets: [{ label: TEXT[lang].axis, data: data, backgroundColor: colors, borderRadius: 6, maxBarThickness: 72 }] },
                plugins: [whiteBackground],
                options: Object.assign(base, {
                    plugins: Object.assign(base.plugins, {
                        legend: { display: false },
                        datalabels: { anchor: 'end', align: 'end', offset: 2, color: p.label, font: Object.assign({ weight: '700', size: 14 }, font) },
                    }),
                    scales: {
                        y: { beginAtZero: true, grace: '12%', ticks: { precision: 0, color: p.text, font: font }, grid: { color: p.grid }, border: { display: false } },
                        x: { ticks: { color: p.text, font: Object.assign({ weight: '600', size: 13 }, font) }, grid: { display: false } },
                    },
                }),
            };
        }
        return {
            type: 'pie',
            data: { labels: labels, datasets: [{ data: data, backgroundColor: colors, borderColor: paper ? '#ffffff' : PH.cssVar('--surface') || '#121826', borderWidth: 2 }] },
            plugins: [whiteBackground],
            options: Object.assign(base, {
                plugins: Object.assign(base.plugins, {
                    legend: { position: 'bottom', labels: { color: p.text, usePointStyle: true, pointStyle: 'circle', padding: 16, font: Object.assign({ weight: '600', size: 13 }, font) } },
                    datalabels: {
                        color: '#ffffff', textStrokeColor: 'rgba(0,0,0,0.35)', textStrokeWidth: 3,
                        font: Object.assign({ weight: '700', size: 15 }, font),
                        display: function (ctx) { return ctx.dataset.data[ctx.dataIndex] > 0; },
                    },
                }),
            }),
        };
    }

    const charts = {
        bar: new Chart(document.getElementById('canvas_bar'), config('bar', counts())),
        pie: new Chart(document.getElementById('canvas_pie'), config('pie', counts())),
    };

    function rebuild() {
        ['bar', 'pie'].forEach(function (k) {
            const canvas = charts[k].canvas;
            charts[k].destroy();
            charts[k] = new Chart(canvas, config(k, counts()));
        });
    }

    function update() {
        const data = counts();
        charts.bar.data.datasets[0].data = data;
        charts.pie.data.datasets[0].data = data;
        charts.bar.update();
        charts.pie.update();
        const total = data.reduce(function (a, b) { return a + b; }, 0);
        document.getElementById('total').textContent = t('graphs.total', { n: total });
        const toSave = { lang: lang };
        SEVERITIES.forEach(function (s, i) { toSave[s.key] = data[i]; });
        PH.store.set(STORE_KEY, toSave);
    }

    // ---- Inputs ----
    document.getElementById('counters').addEventListener('click', function (e) {
        const btn = e.target.closest('[data-step]');
        if (!btn) return;
        const input = document.getElementById(btn.dataset.target);
        input.value = Math.min(999, Math.max(0, (parseInt(input.value, 10) || 0) + parseInt(btn.dataset.step, 10)));
        update();
    });
    document.querySelectorAll('.counter-input').forEach(function (input) {
        input.addEventListener('input', function () {
            if (input.value !== '' && +input.value < 0) input.value = 0;
            if (+input.value > 999) input.value = 999;
            update();
        });
        input.addEventListener('focus', function () { input.select(); });
    });

    document.querySelectorAll('input[name="lang"]').forEach(function (r) {
        r.addEventListener('change', function () { lang = r.value; rebuild(); update(); });
    });

    document.getElementById('reset').addEventListener('click', function () {
        SEVERITIES.forEach(function (s) { document.getElementById(s.key).value = 0; });
        update();
    });

    document.getElementById('from-project').addEventListener('click', function () {
        const list = PH.store.get('list_vuln', null);
        const scored = Array.isArray(list) ? list.filter(function (v) { return v && v.score !== '' && v.score !== undefined; }) : [];
        if (!scored.length) {
            PH.toast(t('graphs.noProject'), { type: 'warning', text: t('graphs.noProjectText') });
            return;
        }
        const c = { low: 0, medium: 0, high: 0, critical: 0, none: 0 };
        scored.forEach(function (v) { c[CvssRisk.severityOf(v.score).key]++; });
        SEVERITIES.forEach(function (s) { document.getElementById(s.key).value = c[s.key]; });
        update();
        PH.toast(t('graphs.loaded', { n: scored.length - c.none }));
    });

    window.addEventListener('ph:themechange', rebuild);
    window.addEventListener('ph:langchange', update);

    // ---- Export (always rendered on a white background, light text colours) ----
    function exportCanvas(type) {
        const w = type === 'bar' ? 900 : 700;
        const h = 560;
        const canvas = document.createElement('canvas');
        canvas.width = w; canvas.height = h;
        canvas.style.cssText = 'position:fixed;left:-10000px;top:0;width:' + w + 'px;height:' + h + 'px;';
        document.body.appendChild(canvas);
        const chart = new Chart(canvas, config(type, counts(), true));
        const out = document.createElement('canvas');
        out.width = canvas.width; out.height = canvas.height;
        out.getContext('2d').drawImage(canvas, 0, 0);
        chart.destroy();
        canvas.remove();
        return out;
    }

    document.querySelectorAll('[data-export]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            const type = btn.dataset.export;
            if (!counts().some(Boolean)) {
                PH.toast(t('graphs.enterOne'), { type: 'warning' });
                return;
            }
            const canvas = exportCanvas(type);
            if (btn.dataset.mode === 'download') {
                PH.downloadURL(canvas.toDataURL('image/png'), 'vulnerabilities_' + type + '_chart.png');
            } else {
                PH.copyImage(canvas).then(function () {
                    PH.toast(t(type === 'bar' ? 'graphs.barCopied' : 'graphs.pieCopied'));
                }).catch(function () {
                    PH.toast(t('common.copyFailed'), { type: 'error', text: t('common.clipboardBlockedDownload') });
                });
            }
        });
    });

    update();
})();
