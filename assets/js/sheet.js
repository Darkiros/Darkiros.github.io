/* =========================================================================
   Vulnerability sheet ("fiche") — a printable, always-light preview shared by
   the sheet generator and the project editor.  Exposed as window.Sheet.
   ========================================================================= */
(function () {
    'use strict';

    const PLACEHOLDERS = {
        EN: {
            name: 'Vulnerability name',
            description: 'Describe the vulnerability…',
            steps: 'Detail the steps to reproduce…',
            impacts: 'Describe the impact…',
            recommandation: 'Provide recommendations…',
            vector: 'Select the CVSS metrics to compute the risk.',
        },
        FR: {
            name: 'Nom de la vulnérabilité',
            description: 'Décrivez la vulnérabilité…',
            steps: 'Détaillez les étapes pour reproduire…',
            impacts: "Décrivez l'impact…",
            recommandation: 'Indiquez les recommandations…',
            vector: 'Sélectionnez les métriques CVSS pour calculer le risque.',
        },
    };

    const TEMPLATE =
        '<h2 data-f="name"></h2>' +
        '<h3 data-t="description"></h3><p data-f="description"></p>' +
        '<h3 data-t="steps"></h3><p data-f="steps"></p>' +
        '<h3 data-t="impacts"></h3><p data-f="impacts"></p>' +
        '<h3 data-t="evaluation"></h3>' +
        '<table class="paper-metrics"><tr><th data-t="exploitability"></th><th data-t="impact"></th><th data-t="risk"></th></tr>' +
        '<tr><td data-m="exploitability"></td><td data-m="impact"></td><td data-m="risk"></td></tr></table>' +
        '<h3 data-t="cvss"></h3>' +
        '<div class="radar-box"><canvas role="img" aria-label="CVSS radar"></canvas></div>' +
        '<p class="small center" data-f="vector" style="color:#6b7280;margin-top:6px;"></p>' +
        '<h3 data-t="recommendations"></h3><p data-f="recommandation"></p>';

    function mount(container) {
        container.classList.add('paper');
        container.innerHTML = TEMPLATE;
        const q = function (sel) { return container.querySelector(sel); };
        const radar = CvssRisk.createRadar(q('canvas'), { mode: 'paper' });
        let last = { lang: 'EN', result: null };

        function setText(field, value, lang) {
            const el = q('[data-f="' + field + '"]');
            const v = String(value || '').trim();
            el.textContent = v ? String(value) : PLACEHOLDERS[lang][field];
            el.classList.toggle('is-empty', !v);
        }

        /** data: { name, description, steps, impacts, recommandation, vector, lang } */
        function render(data) {
            const lang = data.lang === 'FR' ? 'FR' : 'EN';
            const L = CvssRisk.LABELS[lang].sheet;
            container.querySelectorAll('[data-t]').forEach(function (el) {
                const k = el.dataset.t;
                el.textContent = L[k] + (el.tagName === 'H3' ? (lang === 'FR' ? ' :' : '') : '');
            });
            const nameEl = q('[data-f="name"]');
            nameEl.textContent = (data.name || '').trim() || PLACEHOLDERS[lang].name;
            nameEl.style.opacity = (data.name || '').trim() ? '' : '0.45';
            setText('description', data.description, lang);
            setText('steps', data.steps, lang);
            setText('impacts', data.impacts, lang);
            setText('recommandation', data.recommandation, lang);

            const result = CvssRisk.evaluate(data.vector || CvssRisk.EMPTY_VECTOR, lang);
            ['exploitability', 'impact', 'risk'].forEach(function (k) {
                const td = q('[data-m="' + k + '"]');
                td.className = '';
                if (result.complete) {
                    td.textContent = result[k].label;
                    td.classList.add(CvssRisk.LEVEL_CLASS[result[k].level]);
                } else {
                    td.textContent = '–';
                }
            });
            const vecEl = q('[data-f="vector"]');
            vecEl.textContent = result.complete
                ? data.vector + ' · ' + result.score + ' (' + result.severity.label + ')'
                : PLACEHOLDERS[lang].vector;

            if (last.lang !== lang) radar.setLang(lang);
            radar.update(result);
            last = { lang: lang, result: result };
            return result;
        }

        /** Rasterise the sheet (white background, 2x) with html2canvas. */
        function toCanvas() {
            return html2canvas(container, { backgroundColor: '#ffffff', scale: 2, logging: false, useCORS: true });
        }

        return { render: render, toCanvas: toCanvas, radar: radar, element: container };
    }

    window.Sheet = { mount: mount, PLACEHOLDERS: PLACEHOLDERS };
})();
