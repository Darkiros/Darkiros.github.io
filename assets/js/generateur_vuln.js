/* Vulnerability sheet generator */
(function () {
    'use strict';

    const DRAFT_KEY = 'ph-sheet-draft';
    const t = PH.t;
    const $ = function (id) { return document.getElementById(id); };
    const FIELDS = { name: 'name', description: 'description', steps: 'step', impacts: 'impacts', recommandation: 'recommandation' };

    const sheet = Sheet.mount($('fiche'));
    const board = new CVSS('cvssboard', { onchange: function () { render(); } });
    CvssRisk.enhanceBoard($('cvssboard'), PH.lang());
    window.addEventListener('ph:langchange', function () { CvssRisk.enhanceBoard($('cvssboard'), PH.lang()); });

    ['description', 'step', 'impacts', 'recommandation'].forEach(function (id) { PH.autosize($(id)); });

    function lang() { return $('lang-fr').checked ? 'FR' : 'EN'; }

    function data() {
        const d = { vector: board.get().vector, lang: lang() };
        Object.keys(FIELDS).forEach(function (k) { d[k] = $(FIELDS[k]).value; });
        return d;
    }

    let saveTimer;
    let result;
    function render() {
        const d = data();
        result = sheet.render(d);
        clearTimeout(saveTimer);
        saveTimer = setTimeout(function () { PH.store.set(DRAFT_KEY, d); }, 250);
    }

    function load(d) {
        Object.keys(FIELDS).forEach(function (k) { $(FIELDS[k]).value = d[k] || ''; });
        $(d.lang === 'FR' ? 'lang-fr' : 'lang-en').checked = true;
        board.set(d.vector || CvssRisk.EMPTY_VECTOR); // triggers render()
        render();
        PH.refreshAutosize();
    }

    Object.keys(FIELDS).forEach(function (k) { $(FIELDS[k]).addEventListener('input', render); });
    document.querySelectorAll('input[name="lang"]').forEach(function (r) { r.addEventListener('change', render); });

    // ---- Export / import (same JSON format as before, compatible with the project page) ----
    $('export').addEventListener('click', function () {
        const d = data();
        const r = CvssRisk.evaluate(d.vector, d.lang);
        PH.downloadJSON({
            vuln_name: d.name,
            vuln_description: d.description,
            vuln_step: d.steps,
            vuln_impacts: d.impacts,
            poc: [],
            exploitability: r.complete ? r.exploitability.text : '',
            impact: r.complete ? r.impact.text : '',
            risk: r.complete ? r.risk.text : '',
            vuln_cvss: d.vector,
            vuln_recommandation: d.recommandation,
            language: d.lang,
        }, PH.safeFilename(d.name, 'vulnerability') + '.json');
    });

    $('import').addEventListener('click', function () {
        PH.pickFile('application/json,.json').then(function (file) {
            if (!file) return;
            return PH.readText(file).then(function (text) {
                const j = JSON.parse(text);
                if (typeof j !== 'object' || j === null || !('vuln_name' in j || 'vuln_cvss' in j)) throw new Error('format');
                load({
                    name: j.vuln_name, description: j.vuln_description, steps: j.vuln_step, impacts: j.vuln_impacts,
                    recommandation: j.vuln_recommandation, vector: j.vuln_cvss, lang: j.language,
                });
                PH.toast(t('sheet.imported'), { text: j.vuln_name || file.name });
            });
        }).catch(function () {
            PH.alert({ title: t('common.importFailed'), text: t('vuln.importBadFile') });
        });
    });

    $('clear').addEventListener('click', function () {
        PH.confirm({ title: t('sheet.clearTitle'), text: t('sheet.clearText'), ok: t('common.clear') }).then(function (ok) {
            if (ok) load({ lang: lang() });
        });
    });

    // ---- Image export ----
    function busy(btn, on) {
        btn.disabled = on;
    }

    $('download').addEventListener('click', function () {
        const btn = this;
        busy(btn, true);
        sheet.toCanvas().then(function (canvas) {
            PH.downloadURL(canvas.toDataURL('image/png'), PH.safeFilename(data().name, 'vulnerability_sheet') + '.png');
            PH.toast(t('sheet.downloaded'));
        }).catch(function (e) {
            PH.toast(t('common.exportFailed'), { type: 'error', text: String(e && e.message || e) });
        }).finally(function () { busy(btn, false); });
    });

    $('copy-image').addEventListener('click', function () {
        const btn = this;
        busy(btn, true);
        sheet.toCanvas().then(PH.copyImage).then(function () {
            PH.toast(t('sheet.copied'));
        }).catch(function () {
            PH.toast(t('common.copyFailed'), { type: 'error', text: t('common.clipboardBlockedDownload') });
        }).finally(function () { busy(btn, false); });
    });

    // ---- Restore draft ----
    const draft = PH.store.get(DRAFT_KEY, null);
    if (draft && typeof draft === 'object') load(draft);
    else load({ lang: PH.lang() });
})();
