/* =========================================================================
   CVSS 3.1 helpers shared by the calculator, the sheet generator and the
   project page: risk evaluation (exploitability × impact matrix), labels in
   EN/FR, colors and the radar chart.  Exposed as window.CvssRisk.
   ========================================================================= */
(function () {
    'use strict';

    const METRICS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

    const WEIGHTS = {
        AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
        AC: { L: 0.77, H: 0.44 },
        UI: { N: 0.85, R: 0.62 },
        CIA: { H: 0.56, L: 0.22, N: 0 },
        PR_U: { N: 0.85, L: 0.62, H: 0.27 },
        PR_C: { N: 0.85, L: 0.68, H: 0.5 },
    };

    // 0 = least dangerous … 2 = most dangerous (radar axis)
    const RADAR_POINTS = {
        AV: { N: 2, A: 1, L: 0, P: 0 },
        AC: { L: 2, H: 0 },
        PR: { N: 2, L: 1, H: 0 },
        UI: { N: 2, R: 0 },
        S: { C: 2, U: 0 },
        C: { H: 2, L: 1, N: 0 },
        I: { H: 2, L: 1, N: 0 },
        A: { H: 2, L: 1, N: 0 },
    };
    const RADAR_ORDER = ['I', 'A', 'AV', 'AC', 'PR', 'UI', 'S', 'C'];

    // risk = RISK_MATRIX[impactLevel][exploitabilityLevel]
    const RISK_MATRIX = [
        [0, 0, 1, 1],
        [0, 1, 1, 2],
        [1, 1, 2, 3],
        [1, 2, 3, 3],
    ];

    const LABELS = {
        EN: {
            levels: ['Minor', 'Important', 'Major', 'Critical'],
            exploitability: ['Very hard', 'Hard', 'Medium', 'Easy'],
            radar: ['Integrity', 'Availability', 'Access vector', 'Attack complexity', 'Privileges required', 'User interaction', 'Scope', 'Confidentiality'],
            sheet: {
                name: 'Vulnerability name',
                description: 'Description',
                steps: 'Steps to reproduce',
                impacts: 'Impact',
                evaluation: 'Risk evaluation',
                exploitability: 'Exploitability',
                impact: 'Impact',
                risk: 'Risk',
                cvss: 'CVSS 3.1 evaluation',
                recommendations: 'Recommendations',
            },
        },
        FR: {
            levels: ['Mineur', 'Important', 'Majeur', 'Critique'],
            exploitability: ['Très difficile', 'Difficile', 'Moyen', 'Facile'],
            radar: ['Intégrité', 'Disponibilité', "Vecteur d'accès", 'Complexité', 'Privilèges requis', 'Interaction', 'Portée', 'Confidentialité'],
            sheet: {
                name: 'Nom de la vulnérabilité',
                description: 'Description',
                steps: 'Étapes pour reproduire',
                impacts: 'Impacts',
                evaluation: 'Évaluation du risque',
                exploitability: 'Exploitabilité',
                impact: 'Impact',
                risk: 'Risque',
                cvss: 'Évaluation CVSS 3.1',
                recommendations: 'Recommandations',
            },
        },
    };

    // Colors for levels 0..3 (green, yellow, orange, red) — hex without '#', usable in docx too.
    const LEVEL_HEX = ['22C55E', 'EAB308', 'F97316', 'EF4444'];
    const LEVEL_CLASS = ['lvl-0', 'lvl-1', 'lvl-2', 'lvl-3'];

    // Every label ever produced by older versions → level (keeps old saved projects working).
    const LEGACY_LEVEL = {
        'minor': 0, 'mineur': 0, 'important': 1, 'major': 2, 'majeur': 2, 'critical': 3, 'critique': 3,
        'very hard': 0, 'très difficile': 0, 'hard': 1, 'elevée': 1, 'elevee': 1, 'élevée': 1,
        'medium': 2, 'moyen': 2, 'easy': 3, 'facile': 3,
    };

    function roundUp1(input) {
        const int = Math.round(input * 100000);
        return int % 10000 === 0 ? int / 100000 : (Math.floor(int / 10000) + 1) / 10;
    }

    function parse(vector) {
        const out = {};
        METRICS.forEach(function (m) {
            const re = new RegExp('(?:^|/)' + m + ':([A-Z_])');
            const match = re.exec(vector || '');
            out[m] = match && match[1] !== '_' ? match[1] : null;
        });
        return out;
    }

    function isComplete(vector) {
        const p = parse(vector);
        return METRICS.every(function (m) { return p[m] && RADAR_POINTS[m][p[m]] !== undefined; });
    }

    const SEVERITY_LABELS = {
        EN: { none: 'None', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' },
        FR: { none: 'Aucune', low: 'Faible', medium: 'Moyenne', high: 'Élevée', critical: 'Critique' },
    };

    function severityOf(score, lang) {
        const s = parseFloat(score);
        let key;
        if (isNaN(s) || s === 0) key = 'none';
        else if (s < 4) key = 'low';
        else if (s < 7) key = 'medium';
        else if (s < 9) key = 'high';
        else key = 'critical';
        return { key: key, label: SEVERITY_LABELS[lang === 'FR' ? 'FR' : 'EN'][key] };
    }

    /**
     * Evaluate a CVSS 3.1 vector.
     * Returns { complete, score, severity, impact:{value,level,label,text}, exploitability:{…}, risk:{level,label}, radar:[…] }
     */
    function evaluate(vector, lang) {
        const L = LABELS[lang === 'FR' ? 'FR' : 'EN'];
        const p = parse(vector);
        const radar = RADAR_ORDER.map(function (m) {
            return p[m] && RADAR_POINTS[m][p[m]] !== undefined ? RADAR_POINTS[m][p[m]] : 0;
        });

        if (!isComplete(vector)) {
            return { complete: false, score: null, severity: severityOf(null, lang), radar: radar };
        }

        const scopeChanged = p.S === 'C';
        const pr = (scopeChanged ? WEIGHTS.PR_C : WEIGHTS.PR_U)[p.PR];
        const iss = 1 - (1 - WEIGHTS.CIA[p.C]) * (1 - WEIGHTS.CIA[p.I]) * (1 - WEIGHTS.CIA[p.A]);
        const impactRaw = scopeChanged
            ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
            : 6.42 * iss;
        const explRaw = 8.22 * WEIGHTS.AV[p.AV] * WEIGHTS.AC[p.AC] * pr * WEIGHTS.UI[p.UI];

        let score = 0;
        if (impactRaw > 0) {
            score = scopeChanged ? roundUp1(Math.min(1.08 * (impactRaw + explRaw), 10)) : roundUp1(Math.min(impactRaw + explRaw, 10));
        }

        const impact = Math.max(0, Math.round(impactRaw * 10) / 10);
        const expl = Math.round(explRaw * 10) / 10;

        const impactLevel = impact <= 2.5 ? 0 : impact <= 4 ? 1 : impact <= 5.5 ? 2 : 3;
        // Historical tweak of the methodology: with an unchanged scope, an exploitability of
        // exactly 4.0 is treated as "Medium" rather than "Easy".
        const explForLevel = !scopeChanged && expl === 4 ? 3 : expl;
        const explLevel = explForLevel <= 1 ? 0 : explForLevel <= 2 ? 1 : explForLevel <= 3 ? 2 : 3;
        const riskLevel = RISK_MATRIX[impactLevel][explLevel];

        return {
            complete: true,
            score: score.toFixed(1),
            severity: severityOf(score, lang),
            impact: { value: impact, level: impactLevel, label: L.levels[impactLevel], text: L.levels[impactLevel] + ' ' + impact },
            exploitability: { value: expl, level: explLevel, label: L.exploitability[explLevel], text: L.exploitability[explLevel] + ' ' + expl },
            risk: { level: riskLevel, label: L.levels[riskLevel], text: L.levels[riskLevel] },
            radar: radar,
        };
    }

    /** Level (0..3) from a stored label such as "Majeur 4.7" or "Hard 1.6". */
    function levelFromText(text) {
        const word = String(text || '').replace(/[\d.\s]+$/, '').trim().toLowerCase();
        return LEGACY_LEVEL.hasOwnProperty(word) ? LEGACY_LEVEL[word] : -1;
    }

    // ---------------------------------------------------------------------
    // Radar chart (Chart.js 4)
    // ---------------------------------------------------------------------
    function sevColor(key) {
        const map = { none: '#64748b', low: '#22c55e', medium: '#eab308', high: '#f97316', critical: '#ef4444' };
        return map[key] || map.none;
    }

    function alpha(hex, a) {
        const n = parseInt(hex.slice(1), 16);
        return 'rgba(' + (n >> 16 & 255) + ',' + (n >> 8 & 255) + ',' + (n & 255) + ',' + a + ')';
    }

    function themeColors(mode) {
        const paper = mode === 'paper' || (mode !== 'dark' && document.documentElement.getAttribute('data-theme') === 'light');
        return paper
            ? { text: '#334155', grid: 'rgba(15,23,42,0.12)', center: '#0f172a', font: '#475569' }
            : { text: '#cbd5e1', grid: 'rgba(148,163,184,0.18)', center: '#f8fafc', font: '#94a3b8' };
    }

    /**
     * Create a radar chart on a canvas.
     * opts.mode: 'paper' (always light, for sheets/exports) or 'auto' (follows the site theme).
     * Returns { chart, update(result), setLang(lang), toDataURL() }.
     */
    function createRadar(canvas, opts) {
        opts = opts || {};
        const mode = opts.mode || 'auto';
        let state = { result: null, lang: opts.lang || 'EN' };

        const centerText = {
            id: 'centerScore',
            afterDraw: function (chart) {
                const r = state.result;
                const text = r && r.complete ? r.score : '–';
                const scale = chart.scales.r;
                if (!scale) return;
                const ctx = chart.ctx;
                const size = Math.max(16, Math.round(scale.drawingArea / 4.2));
                ctx.save();
                ctx.font = '700 ' + size + 'px Inter, system-ui, sans-serif';
                ctx.textAlign = 'center';
                ctx.textBaseline = 'middle';
                ctx.lineWidth = Math.max(3, size / 6);
                ctx.strokeStyle = mode === 'paper' || themeColors(mode).center === '#0f172a' ? 'rgba(255,255,255,0.9)' : 'rgba(10,13,20,0.85)';
                ctx.strokeText(text, scale.xCenter, scale.yCenter);
                ctx.fillStyle = themeColors(mode).center;
                ctx.fillText(text, scale.xCenter, scale.yCenter);
                ctx.restore();
            },
        };

        const colors = themeColors(mode);
        const chart = new Chart(canvas, {
            type: 'radar',
            data: {
                labels: LABELS[state.lang].radar,
                datasets: [{
                    label: 'Score',
                    data: [0, 0, 0, 0, 0, 0, 0, 0],
                    backgroundColor: alpha(sevColor('none'), 0.2),
                    borderColor: sevColor('none'),
                    pointBackgroundColor: sevColor('none'),
                    borderWidth: 2,
                    pointRadius: 3,
                }],
            },
            options: {
                responsive: opts.responsive !== false,
                maintainAspectRatio: true,
                aspectRatio: 1,
                devicePixelRatio: opts.devicePixelRatio || window.devicePixelRatio || 1,
                animation: opts.animate === false ? false : { duration: 400 },
                layout: { padding: 8 },
                plugins: { legend: { display: false }, tooltip: { enabled: false }, datalabels: { display: false } },
                scales: {
                    r: {
                        min: -1, max: 2,
                        ticks: { display: false, stepSize: 1 },
                        grid: { color: colors.grid },
                        angleLines: { color: colors.grid },
                        pointLabels: { color: colors.text, font: { family: 'Inter, system-ui, sans-serif', size: 11, weight: '600' } },
                    },
                },
            },
            plugins: [centerText],
        });

        function applyTheme() {
            const c = themeColors(mode);
            const r = chart.options.scales.r;
            r.grid.color = c.grid;
            r.angleLines.color = c.grid;
            r.pointLabels.color = c.text;
            chart.update('none');
        }
        if (mode !== 'paper') window.addEventListener('ph:themechange', applyTheme);

        return {
            chart: chart,
            update: function (result) {
                state.result = result;
                const ds = chart.data.datasets[0];
                const col = sevColor(result && result.complete ? result.severity.key : 'none');
                ds.data = result ? result.radar.slice() : [0, 0, 0, 0, 0, 0, 0, 0];
                ds.backgroundColor = alpha(col, 0.22);
                ds.borderColor = col;
                ds.pointBackgroundColor = col;
                chart.update();
            },
            setLang: function (lang) {
                state.lang = lang === 'FR' ? 'FR' : 'EN';
                chart.data.labels = LABELS[state.lang].radar;
                chart.update('none');
            },
            /** PNG of the chart; transparent unless a background colour is given. */
            toDataURL: function (background) {
                if (!background) return chart.toBase64Image('image/png', 1);
                const src = chart.canvas;
                const out = document.createElement('canvas');
                out.width = src.width;
                out.height = src.height;
                const ctx = out.getContext('2d');
                ctx.fillStyle = background;
                ctx.fillRect(0, 0, out.width, out.height);
                ctx.drawImage(src, 0, 0);
                return out.toDataURL('image/png');
            },
        };
    }

    /** Render a standalone radar PNG (white background, light theme) — used for exports and reports. */
    function radarImage(result, lang, size) {
        size = size || 520;
        const canvas = document.createElement('canvas');
        canvas.style.cssText = 'position:fixed;left:-10000px;top:0;width:' + size + 'px;height:' + size + 'px;';
        canvas.width = size;
        canvas.height = size;
        document.body.appendChild(canvas);
        const radar = createRadar(canvas, { mode: 'paper', lang: lang, animate: false, responsive: false, devicePixelRatio: 2 });
        radar.update(result);
        const url = radar.toDataURL('#ffffff');
        radar.chart.destroy();
        canvas.remove();
        return url;
    }

    // French labels for the cvss.js board (English comes from cvss.js itself).
    const BOARD_FR = {
        groups: {
            AV: "Vecteur d'attaque", AC: "Complexité d'attaque", PR: 'Privilèges requis', UI: 'Interaction utilisateur',
            S: 'Portée', C: 'Confidentialité', I: 'Intégrité', A: 'Disponibilité',
        },
        values: {
            AVN: ['Réseau', "Exploitable à distance via le réseau, potentiellement depuis Internet."],
            AVA: ['Adjacent', "Limité au réseau adjacent (même segment, Wi-Fi, Bluetooth, VPN d'administration…)."],
            AVL: ['Local', "Nécessite un accès local (console, SSH) ou l'action d'un utilisateur sur la machine."],
            AVP: ['Physique', "Nécessite de manipuler physiquement le composant (evil maid, DMA via USB…)."],
            ACL: ['Faible', "Aucune condition particulière : l'attaque réussit de façon reproductible."],
            ACH: ['Élevée', "Le succès dépend de conditions hors du contrôle de l'attaquant (préparation, timing…)."],
            PRN: ['Aucun', "L'attaquant n'a besoin d'aucun accès préalable."],
            PRL: ['Faibles', "Nécessite des privilèges d'utilisateur standard."],
            PRH: ['Élevés', "Nécessite des privilèges importants (administrateur)."],
            UIN: ['Aucune', "Exploitable sans aucune action d'un utilisateur."],
            UIR: ['Requise', "Un utilisateur doit effectuer une action (cliquer, ouvrir un fichier…)."],
            SC: ['Modifiée', "L'exploitation impacte des ressources au-delà du composant vulnérable."],
            SU: ['Inchangée', "L'impact reste limité au périmètre du composant vulnérable."],
            CH: ['Élevée', "Perte totale de confidentialité, ou divulgation d'informations critiques (mots de passe, clés)."],
            CL: ['Faible', "Divulgation partielle, sans contrôle de l'attaquant sur les informations obtenues."],
            CN: ['Aucune', "Aucune perte de confidentialité."],
            IH: ['Élevée', "Perte totale d'intégrité : l'attaquant peut modifier n'importe quelle donnée protégée."],
            IL: ['Faible', "Modification possible mais limitée, sans conséquence directe grave."],
            IN: ['Aucune', "Aucune perte d'intégrité."],
            AH: ['Élevée', "Perte totale de disponibilité (déni de service complet ou persistant)."],
            AL: ['Faible', "Performances dégradées ou interruptions partielles du service."],
            AN: ['Aucune', "Aucun impact sur la disponibilité."],
        },
    };

    /**
     * Make the cvss.js board nicer: metric abbreviations, tooltips with the descriptions,
     * and French labels when lang === 'FR'. Safe to call again on language change.
     */
    function enhanceBoard(container, lang) {
        const fr = lang === 'FR';
        container.classList.add('cvss-board');
        container.querySelectorAll('.cvssjs dl').forEach(function (dl) {
            const dt = dl.querySelector('dt');
            const cls = dl.getAttribute('class');
            if (!dt || !cls || METRICS.indexOf(cls) === -1) return;
            if (!dt.querySelector('.abbr')) {
                dt.dataset.en = dt.textContent.trim();
                dt.insertAdjacentHTML('beforeend', ' <span class="abbr">' + cls + '</span>');
            }
            dt.firstChild.nodeValue = (fr ? BOARD_FR.groups[cls] : dt.dataset.en) + ' ';
            dl.querySelectorAll('dd').forEach(function (dd) {
                const small = dd.querySelector('small');
                const label = dd.querySelector('label');
                const input = dd.querySelector('input');
                if (!label || !input) return;
                const textNode = label.lastChild;
                if (!label.dataset.en) {
                    label.dataset.en = textNode.nodeValue.trim();
                    label.dataset.enTitle = small ? small.textContent.trim() : '';
                }
                const tr = fr ? BOARD_FR.values[cls + input.value] : null;
                textNode.nodeValue = tr ? tr[0] : label.dataset.en;
                label.title = tr ? tr[1] : label.dataset.enTitle;
            });
        });
    }

    const EMPTY_VECTOR = 'CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_';

    window.CvssRisk = {
        LABELS: LABELS,
        LEVEL_HEX: LEVEL_HEX,
        LEVEL_CLASS: LEVEL_CLASS,
        EMPTY_VECTOR: EMPTY_VECTOR,
        parse: parse,
        isComplete: isComplete,
        evaluate: evaluate,
        severityOf: severityOf,
        SEVERITY_LABELS: SEVERITY_LABELS,
        levelFromText: levelFromText,
        sevColor: sevColor,
        createRadar: createRadar,
        radarImage: radarImage,
        enhanceBoard: enhanceBoard,
    };
})();
