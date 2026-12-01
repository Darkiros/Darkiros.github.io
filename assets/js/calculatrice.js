/* CVSS 3.1 calculator page */
(function () {
    'use strict';

    const $ = function (id) { return document.getElementById(id); };
    const t = PH.t;
    const LVL = CvssRisk.LEVEL_CLASS;
    const MATRIX = [[0, 0, 1, 1], [0, 1, 1, 2], [1, 1, 2, 3], [1, 2, 3, 3]];
    let lang = PH.lang();
    let result = CvssRisk.evaluate(CvssRisk.EMPTY_VECTOR, lang);

    const radar = CvssRisk.createRadar($('radar'), { mode: 'auto', lang: lang });

    // ---- Risk matrix (static table, highlighted cell follows the score) ----
    function buildMatrix() {
        const L = CvssRisk.LABELS[lang];
        let html = '<thead><tr><th>' + PH.escapeHTML(t('cvss.matrixCorner')) + '</th>' +
            L.exploitability.map(function (e) { return '<th class="center">' + e + '</th>'; }).join('') + '</tr></thead><tbody>';
        for (let i = 3; i >= 0; i--) {
            html += '<tr><th scope="row" class="' + LVL[i] + '"><span class="sev-text" style="text-transform:none;font-size:12px;">' + L.levels[i] + '</span></th>';
            for (let e = 0; e < 4; e++) {
                const r = MATRIX[i][e];
                html += '<td class="center ' + LVL[r] + '" data-cell="' + i + '-' + e + '"><span class="badge sev-badge">' + L.levels[r] + '</span></td>';
            }
            html += '</tr>';
        }
        $('risk-matrix').innerHTML = html + '</tbody>';
    }

    function setMetric(el, part, extraLabel) {
        el.classList.remove.apply(el.classList, LVL);
        if (!part) {
            el.querySelector('.value').textContent = '–';
            el.querySelector('.sub').innerHTML = '&nbsp;';
            return;
        }
        el.classList.add(LVL[part.level]);
        el.querySelector('.value').textContent = part.label;
        el.querySelector('.sub').textContent = extraLabel !== undefined ? extraLabel : part.value.toFixed(1);
    }

    function render() {
        const vector = board.get().vector;
        result = CvssRisk.evaluate(vector, lang);
        $('vector').textContent = vector;

        const ring = $('score-ring');
        const sev = result.severity;
        ring.className = 'score-ring sev-' + sev.key;
        ring.style.setProperty('--pct', result.complete ? (parseFloat(result.score) * 10) : 0);
        $('score').textContent = result.complete ? result.score : '–';
        const sevEl = $('severity');
        sevEl.className = 'severity sev-' + sev.key;
        sevEl.style.color = 'var(--sev)';
        sevEl.textContent = result.complete ? sev.label : t('cvss.notScored');
        const picked = Object.values(CvssRisk.parse(vector)).filter(Boolean).length;
        $('completion').textContent = result.complete ? vector.replace('CVSS:3.1/', '') : t('cvss.picked', { n: picked });

        setMetric($('m-expl'), result.exploitability);
        setMetric($('m-impact'), result.impact);
        setMetric($('m-risk'), result.risk, result.complete ? t('cvss.fromMatrix') : undefined);

        document.querySelectorAll('#risk-matrix td').forEach(function (td) { td.classList.remove('is-current'); });
        if (result.complete) {
            const cell = document.querySelector('[data-cell="' + result.impact.level + '-' + result.exploitability.level + '"]');
            if (cell) cell.classList.add('is-current');
        }

        radar.update(result);

        const hash = picked ? '#' + vector : '';
        if (location.hash !== hash) history.replaceState(null, '', location.pathname + location.search + hash);
    }

    buildMatrix();
    const board = new CVSS('cvssboard', { onchange: render });
    CvssRisk.enhanceBoard($('cvssboard'), lang);

    if (location.hash.length > 1) board.set(decodeURIComponent(location.hash.slice(1)));
    else render();

    window.addEventListener('hashchange', function () {
        if (location.hash.length > 1) board.set(decodeURIComponent(location.hash.slice(1)));
    });

    window.addEventListener('ph:langchange', function () {
        lang = PH.lang();
        CvssRisk.enhanceBoard($('cvssboard'), lang);
        radar.setLang(lang);
        buildMatrix();
        render();
    });

    // ---- Exports ----
    function requireComplete() {
        if (result.complete) return true;
        PH.toast(t('cvss.selectAllFirst'), { type: 'warning' });
        return false;
    }

    /** Report-ready image of the three metrics (white background). */
    function metricsCanvas() {
        const scale = 2, W = 720, H = 230;
        const c = document.createElement('canvas');
        c.width = W * scale; c.height = H * scale;
        const ctx = c.getContext('2d');
        ctx.scale(scale, scale);
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, W, H);

        ctx.fillStyle = '#0f172a';
        ctx.font = '700 20px Inter, Arial, sans-serif';
        ctx.textBaseline = 'alphabetic';
        ctx.fillText('CVSS 3.1 — ' + result.score + ' (' + result.severity.label + ')', 28, 44);
        ctx.fillStyle = '#64748b';
        ctx.font = '500 12px "JetBrains Mono", monospace';
        ctx.fillText(board.get().vector, 28, 66);

        const items = [
            [t('risk.exploitability'), result.exploitability.label, result.exploitability.value.toFixed(1), result.exploitability.level],
            [t('risk.impact'), result.impact.label, result.impact.value.toFixed(1), result.impact.level],
            [t('risk.risk'), result.risk.label, '', result.risk.level],
        ];
        const boxW = (W - 28 * 2 - 16 * 2) / 3;
        items.forEach(function (it, i) {
            const x = 28 + i * (boxW + 16), y = 90, h = 110;
            const col = '#' + CvssRisk.LEVEL_HEX[it[3]];
            ctx.fillStyle = '#f8fafc';
            roundRect(ctx, x, y, boxW, h, 12); ctx.fill();
            ctx.strokeStyle = '#e2e8f0'; ctx.lineWidth = 1; ctx.stroke();
            ctx.fillStyle = col;
            roundRect(ctx, x, y, 5, h, 3); ctx.fill();
            ctx.fillStyle = '#64748b';
            ctx.font = '600 12px Inter, Arial, sans-serif';
            ctx.fillText(it[0].toUpperCase(), x + 20, y + 30);
            ctx.fillStyle = col;
            ctx.font = '700 24px Inter, Arial, sans-serif';
            ctx.fillText(it[1], x + 20, y + 66);
            if (it[2]) {
                ctx.fillStyle = '#94a3b8';
                ctx.font = '500 13px Inter, Arial, sans-serif';
                ctx.fillText(it[2], x + 20, y + 90);
            }
        });
        return c;
    }

    function roundRect(ctx, x, y, w, h, r) {
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.arcTo(x + w, y, x + w, y + h, r);
        ctx.arcTo(x + w, y + h, x, y + h, r);
        ctx.arcTo(x, y + h, x, y, r);
        ctx.arcTo(x, y, x + w, y, r);
        ctx.closePath();
    }

    function dataUrlToCanvas(url) {
        return new Promise(function (resolve) {
            const img = new Image();
            img.onload = function () {
                const c = document.createElement('canvas');
                c.width = img.naturalWidth; c.height = img.naturalHeight;
                c.getContext('2d').drawImage(img, 0, 0);
                resolve(c);
            };
            img.src = url;
        });
    }

    function copied(key) { PH.toast(t(key)); }
    function copyFailed() { PH.toast(t('common.copyFailed'), { type: 'error', text: t('common.clipboardBlockedDownload') }); }

    $('download-radar').addEventListener('click', function () {
        if (!requireComplete()) return;
        PH.downloadURL(CvssRisk.radarImage(result, lang), 'cvss-radar.png');
    });
    $('copy-radar').addEventListener('click', function () {
        if (!requireComplete()) return;
        dataUrlToCanvas(CvssRisk.radarImage(result, lang)).then(PH.copyImage).then(function () { copied('cvss.radarCopied'); }).catch(copyFailed);
    });
    $('download-metrics').addEventListener('click', function () {
        if (!requireComplete()) return;
        PH.downloadURL(metricsCanvas().toDataURL('image/png'), 'cvss-metrics.png');
    });
    $('copy-metrics').addEventListener('click', function () {
        if (!requireComplete()) return;
        PH.copyImage(metricsCanvas()).then(function () { copied('cvss.metricsCopied'); }).catch(copyFailed);
    });
    $('copy-vector').addEventListener('click', function () {
        PH.copyText(board.get().vector).then(function () { copied('cvss.vectorCopied'); }).catch(copyFailed);
    });
    $('copy-link').addEventListener('click', function () {
        PH.copyText(location.href).then(function () { copied('cvss.linkCopied'); }).catch(copyFailed);
    });
    $('reset').addEventListener('click', function () { board.set(CvssRisk.EMPTY_VECTOR); });
})();
