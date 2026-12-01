/* =========================================================================
   Project page: engagement details, findings list, vulnerability & note
   editors, import/export and DOCX generation.

   Storage format (unchanged, compatible with older exports):
     localStorage.list_vuln      JSON array of findings
     localStorage.project_name   string      localStorage.pentester  string
     localStorage.dateFrom/To    yyyy-mm-dd  localStorage.language   'EN' | 'FR'
   Finding: { id, name, description, steps, impacts, recommandation, poc: [{data,width,height}],
              cvss, exploitability, impact, risk, cvss_graph, score }      (score "" = note)
   ========================================================================= */
(function () {
    'use strict';

    const $ = function (id) { return document.getElementById(id); };
    const esc = PH.escapeHTML;
    const t = PH.t;
    const SEVERITY_KEYS = ['low', 'medium', 'high', 'critical'];

    // ---------------------------------------------------------------------
    // Data
    // ---------------------------------------------------------------------
    let list = loadList();

    function loadList() {
        const raw = PH.store.raw('list_vuln');
        if (raw === null) return [];
        let parsed;
        try { parsed = JSON.parse(raw); } catch (e) { parsed = undefined; }
        if (!Array.isArray(parsed)) {
            // Never wipe unreadable data silently: offer a backup first.
            setTimeout(function () {
                PH.confirm({
                    title: t('project.unreadable'),
                    text: t('project.unreadableText'),
                    ok: t('project.downloadBackup'), cancel: t('common.discard'), tone: 'warning',
                }).then(function (ok) {
                    if (ok) PH.saveAs(new Blob([raw], { type: 'text/plain' }), 'pentest-helper-backup.txt');
                    PH.store.set('list_vuln', []);
                });
            }, 0);
            return [];
        }
        // Normalise + migrate: drop unused rendered sheets (they only filled the storage quota).
        let changed = false;
        const items = parsed.filter(function (v) { return v && typeof v === 'object'; }).map(function (v) {
            if ('fiche' in v || 'fiche_width' in v || 'fiche_height' in v) {
                delete v.fiche; delete v.fiche_width; delete v.fiche_height;
                changed = true;
            }
            if (!Array.isArray(v.poc)) { v.poc = []; changed = true; }
            if (v.score === undefined || v.score === null) { v.score = ''; changed = true; }
            ['name', 'description', 'steps', 'impacts', 'recommandation'].forEach(function (k) {
                if (v[k] !== undefined && typeof v[k] !== 'string') { v[k] = String(v[k]); changed = true; }
            });
            return v;
        });
        items.sort(function (a, b) { return (a.id || 0) - (b.id || 0); });
        if (renumber(items)) changed = true;
        if (changed) PH.store.set('list_vuln', items);
        return items;
    }

    function renumber(items) {
        let changed = false;
        items.forEach(function (v, i) { if (v.id !== i + 1) { v.id = i + 1; changed = true; } });
        return changed;
    }

    function persist() {
        renumber(list);
        const ok = PH.store.set('list_vuln', list);
        renderTable();
        renderStats();
        renderStorage();
        return ok;
    }

    function isNote(v) { return v.score === ''; }

    function restore(item, json) {
        Object.keys(item).forEach(function (k) { delete item[k]; });
        Object.assign(item, JSON.parse(json));
    }

    function lang() { return $('lang-fr').checked ? 'FR' : 'EN'; }

    // ---------------------------------------------------------------------
    // Engagement details
    // ---------------------------------------------------------------------
    const today = new Date().toISOString().split('T')[0];
    $('project_name').value = PH.store.raw('project_name') || '';
    $('pentester').value = PH.store.raw('pentester') || '';
    $('dateFrom').value = PH.store.raw('dateFrom') || today;
    $('dateTo').value = PH.store.raw('dateTo') || today;
    $((PH.store.raw('language') || PH.lang()) === 'FR' ? 'lang-fr' : 'lang-en').checked = true;

    function renderHeader() {
        const name = $('project_name').value.trim() || t('nav.project');
        $('title').textContent = name;
        PH.setTitle(name);
        document.title = name + ' · Pentest Helper';
        const fmt = function (d) {
            if (!d) return '?';
            const date = new Date(d + 'T00:00:00');
            return isNaN(date) ? d : date.toLocaleDateString(I18N.locale(), { day: 'numeric', month: 'short', year: 'numeric' });
        };
        const who = $('pentester').value.trim();
        $('subtitle').textContent = fmt($('dateFrom').value) + ' → ' + fmt($('dateTo').value) + (who ? ' · ' + who : '');
    }

    $('project_name').addEventListener('input', function () { PH.store.setRaw('project_name', this.value); renderHeader(); });
    $('pentester').addEventListener('input', function () { PH.store.setRaw('pentester', this.value); renderHeader(); });
    ['dateFrom', 'dateTo'].forEach(function (id) {
        $(id).addEventListener('change', function () {
            if ($('dateFrom').value && $('dateTo').value && $('dateFrom').value > $('dateTo').value) {
                PH.toast(t('project.dateOrder'), { type: 'warning' });
                $('dateTo').value = $('dateFrom').value;
            }
            PH.store.setRaw('dateFrom', $('dateFrom').value);
            PH.store.setRaw('dateTo', $('dateTo').value);
            renderHeader();
        });
    });
    document.querySelectorAll('input[name="lang"]').forEach(function (r) {
        r.addEventListener('change', function () { PH.store.setRaw('language', r.value); });
    });

    // ---------------------------------------------------------------------
    // Stats, storage, table
    // ---------------------------------------------------------------------
    function renderStats() {
        const counts = { low: 0, medium: 0, high: 0, critical: 0 };
        list.forEach(function (v) {
            if (isNote(v)) return;
            const k = CvssRisk.severityOf(v.score).key;
            if (counts[k] !== undefined) counts[k]++;
        });
        const total = SEVERITY_KEYS.reduce(function (a, k) { return a + counts[k]; }, 0);
        SEVERITY_KEYS.forEach(function (k) {
            $(k + '-count').textContent = counts[k];
            $(k + '-bar').style.width = total ? (counts[k] / total * 100) + '%' : '0%';
        });
        $('findings-count').textContent = list.length;
    }

    function renderStorage() {
        let bytes = 0;
        try {
            for (let i = 0; i < localStorage.length; i++) {
                const k = localStorage.key(i);
                bytes += (k.length + (localStorage.getItem(k) || '').length) * 2;
            }
        } catch (e) { /* ignore */ }
        const mb = bytes / 1024 / 1024;
        $('storage-info').textContent = t('project.storage', { mb: mb < 0.1 ? '< 0.1' : mb.toFixed(1) });
        $('storage-info').style.color = mb > 4 ? 'var(--danger)' : '';
    }

    function renderTable() {
        const body = $('findings-body');
        const q = $('filter').value.trim().toLowerCase();
        $('findings-empty').hidden = list.length !== 0;
        $('findings').hidden = list.length === 0;
        body.innerHTML = list.map(function (v) {
            const hay = (v.name + ' ' + v.description).toLowerCase();
            if (q && hay.indexOf(q) === -1) return '';
            let cvss;
            if (isNote(v)) cvss = '<span class="faint">—</span>';
            else {
                const sev = CvssRisk.severityOf(v.score, PH.lang());
                cvss = '<span class="badge sev-badge sev-' + sev.key + '" title="' + esc(v.cvss || '') + '">' + esc(v.score) + ' · ' + sev.label + '</span>';
            }
            const desc = String(v.description || '').replace(/\s+/g, ' ').trim();
            return '<tr data-id="' + v.id + '" draggable="' + (!q) + '">' +
                '<td class="col-handle" title="' + esc(t('project.dragHint')) + '">' + (q ? '' : PH.icon('grip', 'icon-sm')) + '</td>' +
                '<td class="num">' + v.id + '</td>' +
                '<td class="name-cell">' + esc(v.name || t('common.untitledParen')) + (isNote(v) ? '<span class="badge">' + esc(t('project.noteBadge')) + '</span>' : '') + '</td>' +
                '<td class="desc-cell"><span class="truncate">' + esc(desc) + '</span></td>' +
                '<td>' + cvss + '</td>' +
                '<td class="faint poc-cell">' + (v.poc.length ? PH.icon('image', 'icon-sm') + v.poc.length : '') + '</td>' +
                '<td class="col-actions">' +
                '<button type="button" class="btn btn-ghost btn-icon btn-sm" data-edit="' + v.id + '" title="' + esc(t('common.edit')) + '" aria-label="' + esc(t('common.edit')) + '">' + PH.icon('edit', 'icon-sm') + '</button>' +
                '<button type="button" class="btn btn-ghost btn-icon btn-sm" data-delete="' + v.id + '" title="' + esc(t('common.delete')) + '" aria-label="' + esc(t('common.delete')) + '">' + PH.icon('trash', 'icon-sm') + '</button>' +
                '</td></tr>';
        }).join('');
    }

    $('filter').addEventListener('input', renderTable);

    $('findings-body').addEventListener('click', function (e) {
        const edit = e.target.closest('[data-edit]');
        const del = e.target.closest('[data-delete]');
        if (edit) return openItem(+edit.dataset.edit);
        if (del) return removeItem(+del.dataset.delete);
        const row = e.target.closest('tr[data-id]');
        if (row && !e.target.closest('.col-handle')) openItem(+row.dataset.id);
    });

    function openItem(id) {
        const v = list.find(function (x) { return x.id === id; });
        if (!v) return;
        if (isNote(v)) openNote(v); else openVuln(v);
    }

    function removeItem(id) {
        const v = list.find(function (x) { return x.id === id; });
        if (!v) return;
        PH.confirm({
            title: t('project.deleteTitle', { name: v.name || t('common.untitled') }),
            text: t(isNote(v) ? 'project.deleteNoteText' : 'project.deleteVulnText'),
        }).then(function (ok) {
            if (!ok) return;
            list = list.filter(function (x) { return x !== v; });
            persist();
            PH.toast(t(isNote(v) ? 'project.noteDeleted' : 'project.vulnDeleted'));
        });
    }

    // ---- Drag & drop reordering ----
    let dragFrom = null;
    const tbody = $('findings-body');
    tbody.addEventListener('dragstart', function (e) {
        const row = e.target.closest('tr[data-id]');
        if (!row) return;
        dragFrom = +row.dataset.id;
        row.classList.add('is-dragging');
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', String(dragFrom));
    });
    tbody.addEventListener('dragover', function (e) {
        const row = e.target.closest('tr[data-id]');
        if (dragFrom === null || !row) return;
        e.preventDefault();
        const rect = row.getBoundingClientRect();
        const after = e.clientY > rect.top + rect.height / 2;
        tbody.querySelectorAll('.drop-before, .drop-after').forEach(function (r) { r.classList.remove('drop-before', 'drop-after'); });
        row.classList.add(after ? 'drop-after' : 'drop-before');
    });
    tbody.addEventListener('drop', function (e) {
        const row = e.target.closest('tr[data-id]');
        if (dragFrom === null || !row) return;
        e.preventDefault();
        const after = row.classList.contains('drop-after');
        const from = list.findIndex(function (v) { return v.id === dragFrom; });
        const item = list.splice(from, 1)[0];
        let to = list.findIndex(function (v) { return v.id === +row.dataset.id; });
        if (to === -1) to = list.length; else if (after) to++;
        list.splice(to, 0, item);
        dragFrom = null;
        persist();
    });
    tbody.addEventListener('dragend', function () {
        dragFrom = null;
        tbody.querySelectorAll('.is-dragging, .drop-before, .drop-after').forEach(function (r) { r.classList.remove('is-dragging', 'drop-before', 'drop-after'); });
    });

    // ---------------------------------------------------------------------
    // Screenshot galleries (shared by both editors)
    // ---------------------------------------------------------------------
    function renderGallery(container, pocs, onChange) {
        container.innerHTML = pocs.map(function (p, i) {
            return '<figure class="shot" style="margin:0">' +
                '<img src="' + p.data + '" alt="' + esc(t('vuln.screenshot', { n: i + 1 })) + '" loading="lazy">' +
                '<figcaption class="shot-bar"><span>#' + (i + 1) + ' · ' + p.width + '×' + p.height + '</span>' +
                '<button type="button" class="btn btn-ghost btn-icon btn-sm" data-move="' + i + '" data-dir="-1" title="' + esc(t('vuln.moveEarlier')) + '" aria-label="' + esc(t('vuln.moveEarlier')) + '"' + (i === 0 ? ' disabled' : '') + '>←</button>' +
                '<button type="button" class="btn btn-ghost btn-icon btn-sm" data-move="' + i + '" data-dir="1" title="' + esc(t('vuln.moveLater')) + '" aria-label="' + esc(t('vuln.moveLater')) + '"' + (i === pocs.length - 1 ? ' disabled' : '') + '>→</button>' +
                '<button type="button" class="btn btn-ghost btn-icon btn-sm" data-remove="' + i + '" title="' + esc(t('vuln.removeShot')) + '" aria-label="' + esc(t('vuln.removeShot')) + '">' + PH.icon('trash', 'icon-sm') + '</button>' +
                '</figcaption></figure>';
        }).join('');
        container.onclick = function (e) {
            const rm = e.target.closest('[data-remove]');
            const mv = e.target.closest('[data-move]');
            if (rm) { pocs.splice(+rm.dataset.remove, 1); }
            else if (mv) {
                const i = +mv.dataset.move, j = i + +mv.dataset.dir;
                if (j < 0 || j >= pocs.length) return;
                const t = pocs[i]; pocs[i] = pocs[j]; pocs[j] = t;
            } else return;
            renderGallery(container, pocs, onChange);
            onChange();
        };
    }

    function addImages(files, pocs, after) {
        const images = Array.from(files || []).filter(function (f) { return /^image\/(png|jpe?g)$/.test(f.type); });
        if (!images.length) {
            if (files && files.length) PH.toast(t('vuln.onlyImages'), { type: 'warning' });
            return Promise.resolve();
        }
        return PH.readImages(images).then(function (imgs) {
            imgs.forEach(function (i) { pocs.push(i); });
            after();
            PH.toast(imgs.length > 1 ? t('vuln.shotsAdded', { n: imgs.length }) : t('vuln.shotAdded'));
        }).catch(function (e) {
            PH.alert({ title: t('vuln.imageError'), text: String(e && e.message || e) });
        });
    }

    function wireDropzone(zone, input, getPocs, after) {
        input.addEventListener('change', function () {
            addImages(input.files, getPocs(), after).then(function () { input.value = ''; });
        });
        ['dragenter', 'dragover'].forEach(function (ev) {
            zone.addEventListener(ev, function () { zone.classList.add('is-dragover'); });
        });
        ['dragleave', 'drop'].forEach(function (ev) {
            zone.addEventListener(ev, function () { zone.classList.remove('is-dragover'); });
        });
    }

    function imagesFromPaste(e) {
        const items = e.clipboardData ? Array.from(e.clipboardData.items || []) : [];
        return items.filter(function (it) { return it.kind === 'file' && /^image\//.test(it.type); })
            .map(function (it) { return it.getAsFile(); }).filter(Boolean);
    }

    // ---------------------------------------------------------------------
    // Vulnerability editor
    // ---------------------------------------------------------------------
    const vulnDlg = $('vuln-dialog');
    const sheet = Sheet.mount($('fiche'));
    const board = new CVSS('cvssboard', { onchange: function () { markDirty(); refreshPreview(); } });
    CvssRisk.enhanceBoard($('cvssboard'), PH.lang());
    const F = { name: 'name', description: 'description', steps: 'step', impacts: 'impacts', recommandation: 'recommandation' };
    ['description', 'step', 'impacts', 'recommandation'].forEach(function (id) { PH.autosize($(id)); });

    let editing = null;   // finding being edited (null = new)
    let draftPoc = [];
    let dirty = false;
    let loading = false;

    function markDirty() { if (!loading) dirty = true; }

    function formData() {
        const d = { vector: board.get().vector, lang: lang() };
        Object.keys(F).forEach(function (k) { d[k] = $(F[k]).value; });
        return d;
    }

    function refreshPreview() { return sheet.render(formData()); }

    Object.keys(F).forEach(function (k) {
        $(F[k]).addEventListener('input', function () { markDirty(); refreshPreview(); });
    });

    function showTab(name) {
        vulnDlg.querySelectorAll('[data-tab]').forEach(function (t) { t.setAttribute('aria-selected', String(t.dataset.tab === name)); });
        vulnDlg.querySelectorAll('[data-panel]').forEach(function (p) { p.hidden = p.dataset.panel !== name; });
    }
    vulnDlg.querySelectorAll('[data-tab]').forEach(function (t) {
        t.addEventListener('click', function () { showTab(t.dataset.tab); });
    });

    function renderVulnPocs() {
        $('poc-count').textContent = draftPoc.length;
        renderGallery($('poc_display'), draftPoc, function () { markDirty(); $('poc-count').textContent = draftPoc.length; });
    }

    function fillVulnForm(d) {
        loading = true;
        Object.keys(F).forEach(function (k) { $(F[k]).value = d[k] || ''; });
        board.set(d.vector || CvssRisk.EMPTY_VECTOR);
        loading = false;
        refreshPreview();
        PH.refreshAutosize(vulnDlg);
    }

    function openVuln(v) {
        editing = v || null;
        draftPoc = v ? v.poc.slice() : [];
        $('vuln-title').textContent = v ? t('vuln.editTitle', { name: v.name || t('common.untitled') }) : t('vuln.newTitle');
        fillVulnForm(v ? { name: v.name, description: v.description, steps: v.steps, impacts: v.impacts, recommandation: v.recommandation, vector: v.cvss } : {});

        const pos = $('position');
        $('position-field').hidden = !v || list.length < 2;
        if (v) {
            pos.innerHTML = list.map(function (x, i) {
                return '<option value="' + i + '"' + (x === v ? ' selected' : '') + '>' + (i + 1) + ' — ' + esc(x === v ? t('vuln.currentPosition') : (x.name || t('common.untitled'))) + '</option>';
            }).join('');
        }
        $('vuln-hint').textContent = t('vuln.langHint', { lang: lang() });
        renderVulnPocs();
        showTab('details');
        dirty = false;
        vulnDlg.showModal();
        vulnDlg.querySelector('.modal-body').scrollTop = 0;
        $('name').focus();
    }

    vulnDlg.beforeClose = function () {
        if (!dirty) return true;
        return PH.confirm({ title: t('common.discardTitle'), text: t('vuln.discardText'), ok: t('common.discard'), cancel: t('common.keepEditing') });
    };

    wireDropzone($('poc-drop'), $('poc'), function () { return draftPoc; }, function () { markDirty(); renderVulnPocs(); });

    vulnDlg.addEventListener('paste', function (e) {
        const files = imagesFromPaste(e);
        if (!files.length) return;
        e.preventDefault();
        addImages(files, draftPoc, function () { markDirty(); renderVulnPocs(); });
    });

    $('position').addEventListener('change', markDirty);

    $('save').addEventListener('click', function () {
        const d = formData();
        const missing = [];
        if (!d.name.trim()) missing.push(['name', t('vuln.m.name')]);
        if (!d.description.trim()) missing.push(['description', t('vuln.m.description')]);
        if (!d.steps.trim()) missing.push(['step', t('vuln.m.steps')]);
        if (!d.impacts.trim()) missing.push(['impacts', t('vuln.m.impact')]);
        if (!d.recommandation.trim()) missing.push(['recommandation', t('vuln.m.reco')]);
        const result = CvssRisk.evaluate(d.vector, d.lang);
        if (missing.length || !result.complete) {
            showTab('details');
            const parts = missing.map(function (m) { return m[1]; });
            if (!result.complete) parts.push(t('vuln.m.cvss'));
            PH.toast(t('vuln.fillIn', { fields: parts.join(', ') }), { type: 'warning', timeout: 4000 });
            if (missing.length) $(missing[0][0]).focus();
            else $('cvssboard').scrollIntoView({ behavior: 'smooth', block: 'center' });
            return;
        }

        const item = editing || {};
        const before = editing ? JSON.stringify(editing) : null;
        Object.assign(item, {
            name: d.name.trim(),
            description: d.description,
            steps: d.steps,
            impacts: d.impacts,
            recommandation: d.recommandation,
            poc: draftPoc.slice(),
            cvss: d.vector,
            exploitability: result.exploitability.text,
            impact: result.impact.text,
            risk: result.risk.text,
            cvss_graph: CvssRisk.radarImage(result, d.lang, 360),
            score: result.score,
        });

        const snapshot = list.slice();
        if (!editing) list.push(item);
        if (editing && !$('position-field').hidden) {
            const target = +$('position').value;
            const from = list.indexOf(item);
            if (target !== from) {
                list.splice(from, 1);
                list.splice(target, 0, item);
            }
        }
        if (!persist()) {
            // Storage full: roll back so the UI matches what is really saved.
            list = snapshot;
            if (before) restore(item, before);
            persist();
            return;
        }
        dirty = false;
        vulnDlg.close();
        PH.toast(t(editing ? 'vuln.updated' : 'vuln.added'), { text: item.name });
    });

    $('vuln-export').addEventListener('click', function () {
        const d = formData();
        const r = CvssRisk.evaluate(d.vector, d.lang);
        PH.downloadJSON({
            vuln_name: d.name, vuln_description: d.description, vuln_step: d.steps, vuln_impacts: d.impacts,
            exploitability: r.complete ? r.exploitability.text : '', impact: r.complete ? r.impact.text : '', risk: r.complete ? r.risk.text : '',
            vuln_cvss: d.vector, vuln_recommandation: d.recommandation, language: d.lang,
        }, PH.safeFilename(d.name, 'vulnerability') + '.json');
    });

    $('vuln-import').addEventListener('click', function () {
        PH.pickFile('application/json,.json').then(function (file) {
            if (!file) return;
            return PH.readText(file).then(function (text) {
                const j = JSON.parse(text);
                if (!j || typeof j !== 'object' || !('vuln_name' in j || 'vuln_cvss' in j)) throw new Error('format');
                fillVulnForm({
                    name: j.vuln_name, description: j.vuln_description, steps: j.vuln_step, impacts: j.vuln_impacts,
                    recommandation: j.vuln_recommandation, vector: j.vuln_cvss,
                });
                dirty = true;
                PH.toast(t('vuln.loaded'), { text: t('vuln.loadedText') });
            });
        }).catch(function () {
            PH.alert({ title: t('common.importFailed'), text: t('vuln.importBadFile') });
        });
    });

    // ---------------------------------------------------------------------
    // Note editor
    // ---------------------------------------------------------------------
    const noteDlg = $('note-dialog');
    PH.autosize($('note'));
    let editingNote = null;
    let notePoc = [];
    let noteDirty = false;

    function renderNotePocs() {
        renderGallery($('note_poc_display'), notePoc, function () { noteDirty = true; });
    }

    function openNote(v) {
        editingNote = v || null;
        notePoc = v ? v.poc.slice() : [];
        $('note-title').textContent = v ? t('note.editTitle', { name: v.name || t('common.untitled') }) : t('note.newTitle');
        $('note_name').value = v ? v.name : '';
        $('note').value = v ? v.description : '';
        renderNotePocs();
        noteDirty = false;
        noteDlg.showModal();
        PH.refreshAutosize(noteDlg);
        $('note_name').focus();
    }

    ['note_name', 'note'].forEach(function (id) { $(id).addEventListener('input', function () { noteDirty = true; }); });

    noteDlg.beforeClose = function () {
        if (!noteDirty) return true;
        return PH.confirm({ title: t('common.discardTitle'), text: t('note.discardText'), ok: t('common.discard'), cancel: t('common.keepEditing') });
    };

    wireDropzone($('note-drop'), $('note_poc'), function () { return notePoc; }, function () { noteDirty = true; renderNotePocs(); });
    noteDlg.addEventListener('paste', function (e) {
        const files = imagesFromPaste(e);
        if (!files.length) return;
        e.preventDefault();
        addImages(files, notePoc, function () { noteDirty = true; renderNotePocs(); });
    });

    $('save_note').addEventListener('click', function () {
        const name = $('note_name').value.trim();
        if (!name) { PH.toast(t('note.needTitle'), { type: 'warning' }); $('note_name').focus(); return; }
        const item = editingNote || { score: '' };
        const before = editingNote ? JSON.stringify(editingNote) : null;
        Object.assign(item, { name: name, description: $('note').value, poc: notePoc.slice(), score: '' });
        const snapshot = list.slice();
        if (!editingNote) list.push(item);
        if (!persist()) {
            list = snapshot;
            if (before) restore(item, before);
            persist();
            return;
        }
        noteDirty = false;
        noteDlg.close();
        PH.toast(t(editingNote ? 'note.updated' : 'note.added'));
    });

    $('add-vuln').addEventListener('click', function () { openVuln(null); });
    $('add-note').addEventListener('click', function () { openNote(null); });

    // ---------------------------------------------------------------------
    // Project import / export / reset
    // ---------------------------------------------------------------------
    function projectData() {
        return {
            list_vuln: list,
            language: lang(),
            dateFrom: $('dateFrom').value,
            dateTo: $('dateTo').value,
            pentester: $('pentester').value,
            project_name: $('project_name').value,
        };
    }

    $('export-project').addEventListener('click', function () {
        PH.downloadJSON(projectData(), PH.safeFilename($('project_name').value, 'Project') + '.json');
        PH.toast(t('project.exported'));
    });

    function applyProject(content, fallbackName) {
        if (!content || !Array.isArray(content.list_vuln)) throw new Error('format');
        const raw = JSON.stringify(content.list_vuln);
        if (!PH.store.setRaw('list_vuln', raw)) return false;
        PH.store.setRaw('language', content.language === 'FR' ? 'FR' : 'EN');
        PH.store.setRaw('dateFrom', content.dateFrom || today);
        PH.store.setRaw('dateTo', content.dateTo || today);
        PH.store.setRaw('pentester', content.pentester || '');
        PH.store.setRaw('project_name', content.project_name || fallbackName || '');
        list = loadList();
        $('project_name').value = PH.store.raw('project_name') || '';
        $('pentester').value = PH.store.raw('pentester') || '';
        $('dateFrom').value = PH.store.raw('dateFrom');
        $('dateTo').value = PH.store.raw('dateTo');
        $(PH.store.raw('language') === 'FR' ? 'lang-fr' : 'lang-en').checked = true;
        renderAll();
        return true;
    }

    $('import-project').addEventListener('click', function () {
        const ask = list.length
            ? PH.confirm({ title: t('project.replaceTitle'), text: t('project.replaceText'), ok: t('common.import'), tone: 'warning' })
            : Promise.resolve(true);
        ask.then(function (ok) {
            if (!ok) return;
            return PH.pickFile('application/json,.json').then(function (file) {
                if (!file) return;
                return PH.readText(file).then(function (text) {
                    if (applyProject(JSON.parse(text), file.name.replace(/\.json$/i, ''))) {
                        PH.toast(t('project.imported'), { text: t('project.nFindings', { n: list.length }) });
                    }
                });
            });
        }).catch(function () {
            PH.alert({ title: t('common.importFailed'), text: t('project.importBadFile') });
        });
    });

    $('new-project').addEventListener('click', function () {
        PH.confirm({
            title: t('project.newTitle'),
            text: t('project.newText'),
            ok: t('project.newOk'),
        }).then(function (ok) {
            if (!ok) return;
            applyProject({ list_vuln: [], language: lang(), dateFrom: today, dateTo: today, pentester: $('pentester').value, project_name: '' });
            PH.toast(t('project.newDone'));
        });
    });

    // ---------------------------------------------------------------------
    // DOCX
    // ---------------------------------------------------------------------
    $('generate-docx').addEventListener('click', function () {
        const btn = this;
        if (!list.length) {
            PH.toast(t('project.needFinding'), { type: 'warning' });
            return;
        }
        if (typeof docx === 'undefined') {
            PH.alert({ title: t('project.docxMissing'), text: t('project.docxMissingText') });
            return;
        }
        const label = btn.innerHTML;
        btn.disabled = true;
        btn.textContent = t('project.generating');
        generateDocx(lang()).then(function () {
            PH.toast(t('project.generated'));
        }).catch(function (e) {
            console.error(e);
            PH.alert({ title: t('project.generateFailed'), text: String(e && e.message || e) });
        }).finally(function () {
            btn.disabled = false;
            btn.innerHTML = label;
        });
    });

    // ---------------------------------------------------------------------
    function renderAll() {
        renderHeader();
        renderTable();
        renderStats();
        renderStorage();
    }

    window.addEventListener('ph:langchange', function () {
        CvssRisk.enhanceBoard($('cvssboard'), PH.lang());
        renderAll();
    });

    renderAll();
    PH.requestPersistence();
})();
