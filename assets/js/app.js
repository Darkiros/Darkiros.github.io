/* =========================================================================
   Pentest Helper — shared shell & UI helpers (exposed as window.PH)
   ========================================================================= */
(function () {
    'use strict';

    const I18N = window.I18N;
    const t = function (key, vars) { return I18N ? I18N.t(key, vars) : key; };

    // ---------------------------------------------------------------------
    // Icons (paths from Lucide, ISC license)
    // ---------------------------------------------------------------------
    const ICONS = {
        home: '<path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M9 22V12h6v10"/>',
        terminal: '<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>',
        gauge: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
        chart: '<path d="M3 3v18h18"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/>',
        pie: '<path d="M21.21 15.89A10 10 0 1 1 8 2.83"/><path d="M22 12A10 10 0 0 0 12 2v10z"/>',
        file: '<path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5z"/><path d="M14 2v6h6"/><path d="M16 13H8"/><path d="M16 17H8"/><path d="M10 9H8"/>',
        fileDown: '<path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5z"/><path d="M14 2v6h6"/><path d="M12 18v-6"/><path d="m9 15 3 3 3-3"/>',
        folder: '<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/>',
        github: '<path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.4 5.4 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4"/><path d="M9 18c-4.51 2-5-2-7-2"/>',
        sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
        moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
        menu: '<path d="M4 12h16M4 6h16M4 18h16"/>',
        x: '<path d="M18 6 6 18M6 6l12 12"/>',
        copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
        download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
        upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m17 8-5-5-5 5"/><path d="M12 3v12"/>',
        plus: '<path d="M5 12h14M12 5v14"/>',
        edit: '<path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/>',
        trash: '<path d="M3 6h18M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
        eye: '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
        grip: '<circle cx="9" cy="12" r="1"/><circle cx="9" cy="5" r="1"/><circle cx="9" cy="19" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="15" cy="5" r="1"/><circle cx="15" cy="19" r="1"/>',
        check: '<path d="M20 6 9 17l-5-5"/>',
        checkCircle: '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="m9 11 3 3L22 4"/>',
        alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/>',
        alertCircle: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
        info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
        search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
        image: '<rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.09-3.09a2 2 0 0 0-2.82 0L6 21"/>',
        note: '<path d="M15.5 3H5a2 2 0 0 0-2 2v14c0 1.1.9 2 2 2h14a2 2 0 0 0 2-2V8.5z"/><path d="M15 3v6h6"/>',
        external: '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
        arrowRight: '<path d="M5 12h14M12 5l7 7-7 7"/>',
        shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/>',
        zap: '<path d="M13 2 3 14h9l-1 8 10-12h-9z"/>',
        bug: '<path d="m8 2 1.88 1.88M14.12 3.88 16 2M9 7.13v-1a3 3 0 1 1 6 0v1"/><path d="M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6M12 20v-9M6.53 9C4.6 8.8 3 7.1 3 5M6 13H2M3 21c0-2.1 1.7-3.9 3.8-4M20.97 5c0 2.1-1.6 3.8-3.5 4M22 13h-4M17.2 17c2.1.1 3.8 1.9 3.8 4"/>',
        link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
        lock: '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        device: '<rect width="14" height="20" x="5" y="2" rx="2"/><path d="M12 18h.01"/>',
        reset: '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
        list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
        globe: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20"/>',
        sliders: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
    };

    function icon(name, cls) {
        const body = ICONS[name] || ICONS.info;
        return '<svg class="icon' + (cls ? ' ' + cls : '') + '" viewBox="0 0 24 24" aria-hidden="true">' + body + '</svg>';
    }

    /** Replace every <i data-icon="name"> placeholder by its SVG. */
    function hydrateIcons(root) {
        (root || document).querySelectorAll('i[data-icon]').forEach(function (el) {
            const tpl = document.createElement('template');
            tpl.innerHTML = icon(el.dataset.icon, el.className);
            el.replaceWith(tpl.content.firstChild);
        });
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------
    function escapeHTML(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function cssVar(name) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }

    function autosize(textarea) {
        const fit = function () {
            textarea.style.height = 'auto';
            textarea.style.height = (textarea.scrollHeight + 2) + 'px';
        };
        textarea.classList.add('autosize');
        textarea.addEventListener('input', fit);
        textarea._autosize = fit;
        requestAnimationFrame(fit);
        return fit;
    }

    function refreshAutosize(root) {
        (root || document).querySelectorAll('textarea.autosize').forEach(function (t) {
            if (t._autosize) t._autosize();
        });
    }

    // ---------------------------------------------------------------------
    // Storage (localStorage with quota handling)
    // ---------------------------------------------------------------------
    const store = {
        raw: function (key) {
            try { return localStorage.getItem(key); } catch (e) { return null; }
        },
        get: function (key, fallback) {
            const raw = store.raw(key);
            if (raw === null || raw === undefined) return fallback;
            try { return JSON.parse(raw); } catch (e) { return fallback; }
        },
        setRaw: function (key, value) {
            try {
                localStorage.setItem(key, value);
                return true;
            } catch (e) {
                const quota = e && (e.name === 'QuotaExceededError' || e.code === 22 || e.code === 1014);
                toast(quota ? t('storage.full') : t('storage.error'), {
                    type: 'error',
                    text: quota ? t('storage.fullText') : String(e && e.message || e),
                    timeout: 8000,
                });
                return false;
            }
        },
        set: function (key, value) {
            return store.setRaw(key, JSON.stringify(value));
        },
    };

    // ---------------------------------------------------------------------
    // Toasts
    // ---------------------------------------------------------------------
    let toastHost;
    function toast(title, opts) {
        opts = opts || {};
        const type = opts.type || 'success';
        if (!toastHost) {
            toastHost = document.createElement('div');
            toastHost.className = 'toasts';
            toastHost.setAttribute('role', 'status');
            toastHost.setAttribute('aria-live', 'polite');
            if (typeof toastHost.showPopover === 'function') toastHost.setAttribute('popover', 'manual');
            document.body.appendChild(toastHost);
        }
        // Keep toasts above open modal dialogs (top layer): re-show the popover so it is last in the stack.
        // While a dialog is open, show them at the top so they don't cover its action buttons.
        toastHost.classList.toggle('is-top', !!document.querySelector('dialog[open]'));
        if (toastHost.hasAttribute('popover')) {
            try { if (toastHost.matches(':popover-open')) toastHost.hidePopover(); toastHost.showPopover(); } catch (e) { /* ignore */ }
        } else {
            const openDialogs = document.querySelectorAll('dialog[open]');
            const parent = openDialogs.length ? openDialogs[openDialogs.length - 1] : document.body;
            if (toastHost.parentNode !== parent) parent.appendChild(toastHost);
        }
        const iconName = { success: 'checkCircle', error: 'alertCircle', warning: 'alert', info: 'info' }[type] || 'info';
        const el = document.createElement('div');
        el.className = 'toast toast-' + type;
        el.innerHTML = icon(iconName) + '<div><strong>' + escapeHTML(title) + '</strong>' +
            (opts.text ? '<span>' + escapeHTML(opts.text) + '</span>' : '') + '</div>';
        toastHost.appendChild(el);
        const close = function () {
            el.classList.add('is-leaving');
            setTimeout(function () { el.remove(); }, 200);
        };
        el.addEventListener('click', close);
        setTimeout(close, opts.timeout || 2600);
    }

    // ---------------------------------------------------------------------
    // Dialogs (alert / confirm) on top of native <dialog>
    // ---------------------------------------------------------------------
    function simpleDialog(opts) {
        return new Promise(function (resolve) {
            const dlg = document.createElement('dialog');
            dlg.className = 'modal dialog-simple';
            const tone = opts.tone || 'info';
            const iconName = tone === 'danger' ? 'trash' : tone === 'warning' ? 'alert' : tone === 'error' ? 'alertCircle' : 'info';
            const toneCls = tone === 'danger' || tone === 'error' ? 'is-danger' : tone === 'warning' ? 'is-warning' : '';
            dlg.innerHTML =
                '<div class="modal-body">' +
                '<div class="dialog-icon ' + toneCls + '">' + icon(iconName) + '</div>' +
                '<h2>' + escapeHTML(opts.title) + '</h2>' +
                (opts.text ? '<p>' + escapeHTML(opts.text) + '</p>' : '') +
                '</div><div class="modal-footer">' +
                (opts.cancel ? '<button type="button" class="btn" data-v="0">' + escapeHTML(opts.cancel) + '</button>' : '') +
                '<button type="button" class="btn ' + (tone === 'danger' ? 'btn-danger-solid' : 'btn-primary') + '" data-v="1">' + escapeHTML(opts.ok || t('common.ok')) + '</button>' +
                '</div>';
            document.body.appendChild(dlg);
            let result = false;
            dlg.addEventListener('click', function (e) {
                const btn = e.target.closest('[data-v]');
                if (btn) { result = btn.dataset.v === '1'; dlg.close(); }
                else if (e.target === dlg) { dlg.close(); }
            });
            dlg.addEventListener('close', function () { dlg.remove(); resolve(result); });
            dlg.showModal();
            const primary = dlg.querySelector('[data-v="1"]');
            if (primary && !opts.cancel) primary.focus();
        });
    }

    function alertDialog(opts) {
        return simpleDialog(Object.assign({ tone: 'error', ok: t('common.ok') }, opts)).then(function () {});
    }

    function confirmDialog(opts) {
        return simpleDialog(Object.assign({ tone: 'danger', ok: t('common.delete'), cancel: t('common.cancel') }, opts));
    }

    /**
     * Wire close buttons, Escape and backdrop click for page-defined <dialog class="modal">.
     * A page can set `dlg.beforeClose = () => Promise<boolean>` to guard unsaved changes.
     */
    function requestClose(dlg) {
        if (typeof dlg.beforeClose !== 'function') { dlg.close(); return; }
        Promise.resolve(dlg.beforeClose()).then(function (ok) { if (ok) dlg.close(); });
    }

    function setupDialog(dlg) {
        if (dlg._phSetup) return dlg;
        dlg._phSetup = true;
        dlg.addEventListener('click', function (e) {
            if (e.target.closest('[data-dialog-close]')) requestClose(dlg);
            else if (e.target === dlg && !dlg.hasAttribute('data-static')) requestClose(dlg);
        });
        dlg.addEventListener('cancel', function (e) {
            if (typeof dlg.beforeClose === 'function') { e.preventDefault(); requestClose(dlg); }
        });
        return dlg;
    }

    // ---------------------------------------------------------------------
    // Clipboard / download / files
    // ---------------------------------------------------------------------
    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text);
        }
        return new Promise(function (resolve, reject) {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            const ok = document.execCommand('copy');
            ta.remove();
            ok ? resolve() : reject(new Error('Copy failed'));
        });
    }

    function canvasToBlob(canvas) {
        return new Promise(function (resolve, reject) {
            canvas.toBlob(function (b) { b ? resolve(b) : reject(new Error('Empty image')); }, 'image/png');
        });
    }

    function copyImage(canvas) {
        if (navigator.clipboard && window.ClipboardItem && window.isSecureContext) {
            // Passing a promise keeps the user-activation alive in Safari.
            return navigator.clipboard.write([new ClipboardItem({ 'image/png': canvasToBlob(canvas) })]);
        }
        // Legacy fallback: select an <img> in a contenteditable and execCommand.
        return new Promise(function (resolve, reject) {
            const div = document.createElement('div');
            div.contentEditable = 'true';
            div.style.position = 'fixed';
            div.style.opacity = '0';
            const img = document.createElement('img');
            img.src = canvas.toDataURL('image/png');
            div.appendChild(img);
            document.body.appendChild(div);
            const range = document.createRange();
            range.selectNodeContents(div);
            const sel = window.getSelection();
            sel.removeAllRanges();
            sel.addRange(range);
            const ok = document.execCommand('copy');
            sel.removeAllRanges();
            div.remove();
            ok ? resolve() : reject(new Error('Copy failed'));
        });
    }

    function downloadURL(url, filename) {
        const a = document.createElement('a');
        a.href = url;
        a.download = filename || 'download';
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    function saveAs(blob, filename) {
        const url = URL.createObjectURL(blob);
        downloadURL(url, filename);
        setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
    }

    function downloadJSON(data, filename) {
        saveAs(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), filename);
    }

    function safeFilename(name, fallback) {
        const clean = String(name || '').trim().replace(/[\\/:*?"<>|]+/g, '').replace(/\s+/g, '_');
        return clean || fallback || 'export';
    }

    function pickFile(accept, multiple) {
        return new Promise(function (resolve) {
            const input = document.createElement('input');
            input.type = 'file';
            if (accept) input.accept = accept;
            if (multiple) input.multiple = true;
            input.addEventListener('change', function () {
                resolve(multiple ? Array.from(input.files) : (input.files[0] || null));
            });
            input.click();
        });
    }

    function readText(file) {
        return new Promise(function (resolve, reject) {
            const r = new FileReader();
            r.onload = function () { resolve(r.result); };
            r.onerror = function () { reject(r.error); };
            r.readAsText(file, 'UTF-8');
        });
    }

    function readDataURL(file) {
        return new Promise(function (resolve, reject) {
            const r = new FileReader();
            r.onload = function () { resolve(r.result); };
            r.onerror = function () { reject(r.error); };
            r.readAsDataURL(file);
        });
    }

    /** Read image files into {data, width, height} objects (format used by projects). */
    function readImages(files) {
        return Promise.all(Array.from(files || []).filter(function (f) {
            return /^image\//.test(f.type);
        }).map(function (file) {
            return readDataURL(file).then(function (data) {
                return new Promise(function (resolve, reject) {
                    const img = new Image();
                    img.onload = function () { resolve({ data: data, width: img.naturalWidth, height: img.naturalHeight }); };
                    img.onerror = function () { reject(new Error('Invalid image: ' + file.name)); };
                    img.src = data;
                });
            });
        }));
    }

    // ---------------------------------------------------------------------
    // Theme
    // ---------------------------------------------------------------------
    function currentTheme() {
        return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    }

    function setTheme(theme) {
        if (theme === 'light') document.documentElement.setAttribute('data-theme', 'light');
        else document.documentElement.setAttribute('data-theme', 'dark');
        try { localStorage.setItem('ph-theme', theme); } catch (e) { /* ignore */ }
        updateThemeButton();
        window.dispatchEvent(new CustomEvent('ph:themechange', { detail: { theme: theme } }));
    }

    function updateThemeButton() {
        const btn = document.getElementById('theme-toggle');
        if (!btn) return;
        const light = currentTheme() === 'light';
        btn.innerHTML = icon(light ? 'moon' : 'sun');
        btn.title = light ? t('shell.themeDark') : t('shell.themeLight');
        btn.setAttribute('aria-label', btn.title);
    }

    // ---------------------------------------------------------------------
    // Shell (sidebar + topbar)
    // ---------------------------------------------------------------------
    const NAV = [
        { section: null, items: [{ id: 'home', href: 'index.html', label: 'nav.home', icon: 'home' }] },
        { section: 'nav.cheatsheet', items: [{ id: 'commands', href: 'commands.html', label: 'nav.commands', icon: 'terminal' }] },
        {
            section: 'nav.tools', items: [
                { id: 'cvss', href: 'calculatrice.html', label: 'nav.cvss', icon: 'gauge' },
                { id: 'graphs', href: 'graphs.html', label: 'nav.graphs', icon: 'chart' },
                { id: 'sheet', href: 'generateur_vuln.html', label: 'nav.sheet', icon: 'file' },
            ]
        },
        { section: 'nav.report', items: [{ id: 'project', href: 'project.html', label: 'nav.project', icon: 'folder' }] },
    ];

    const REPO = 'https://github.com/Darkiros/Darkiros.github.io';

    function renderShell() {
        const prevTitle = document.getElementById('topbar-title');
        const keepTitle = prevTitle && prevTitle.dataset.custom === '1' ? prevTitle.textContent : null;
        const page = document.body.dataset.page;
        const sidebar = document.getElementById('sidebar');
        let current = null;
        let currentSection = null;

        if (sidebar) {
            let html = '<a class="sidebar-brand" href="index.html">' +
                '<img src="assets/images/emblem.png" alt="" class="brand-logo">' +
                '<div><strong>Pentest Helper</strong><span>' + escapeHTML(t('shell.tagline')) + '</span></div></a>' +
                '<nav class="sidebar-nav">';
            NAV.forEach(function (group) {
                if (group.section) html += '<div class="nav-section">' + escapeHTML(t(group.section)) + '</div>';
                group.items.forEach(function (item) {
                    const active = item.id === page;
                    if (active) { current = item; currentSection = group.section; }
                    html += '<a class="nav-link" href="' + item.href + '"' + (active ? ' aria-current="page"' : '') + '>' +
                        icon(item.icon) + '<span>' + escapeHTML(t(item.label)) + '</span></a>';
                });
            });
            html += '</nav><div class="sidebar-footer">' +
                '<img src="assets/images/Darkiros.jpg" alt="" loading="lazy">' +
                '<div>' + escapeHTML(t('shell.madeBy')) + ' <a href="https://github.com/Darkiros" target="_blank" rel="noopener noreferrer">Darkiros</a></div></div>';
            sidebar.innerHTML = html;
        }

        const topbar = document.getElementById('topbar');
        if (topbar) {
            const title = keepTitle || (current ? t(current.label) : document.title);
            const other = I18N && I18N.lang() === 'FR' ? 'EN' : 'FR';
            topbar.innerHTML =
                '<button type="button" class="btn btn-ghost btn-icon menu-toggle" id="menu-toggle" aria-label="' + escapeHTML(t('shell.openNav')) + '">' + icon('menu') + '</button>' +
                '<div class="topbar-title">' + (currentSection ? '<span class="topbar-crumb">' + escapeHTML(t(currentSection)) + ' / </span>' : '') +
                '<span id="topbar-title"' + (keepTitle ? ' data-custom="1"' : '') + '>' + escapeHTML(title) + '</span></div>' +
                '<div class="topbar-actions">' +
                (I18N ? '<button type="button" class="btn btn-ghost btn-sm lang-toggle" id="lang-toggle" title="' + escapeHTML(t('shell.switchLang')) + '" aria-label="' + escapeHTML(t('shell.switchLang')) + '">' + icon('globe', 'icon-sm') + '<span>' + other + '</span></button>' : '') +
                '<button type="button" class="btn btn-ghost btn-icon" id="theme-toggle"></button>' +
                '<a class="btn btn-ghost btn-icon" href="' + REPO + '" target="_blank" rel="noopener noreferrer" title="' + escapeHTML(t('shell.github')) + '" aria-label="' + escapeHTML(t('shell.github')) + '">' + icon('github') + '</a>' +
                '</div>';
            if (I18N) {
                document.getElementById('lang-toggle').addEventListener('click', function () {
                    I18N.setLang(I18N.lang() === 'FR' ? 'EN' : 'FR');
                });
            }
            updateThemeButton();
            document.getElementById('theme-toggle').addEventListener('click', function () {
                setTheme(currentTheme() === 'light' ? 'dark' : 'light');
            });
            document.getElementById('menu-toggle').addEventListener('click', function () {
                document.body.classList.toggle('nav-open');
            });
        }

        hydrateIcons(document);
        document.querySelectorAll('dialog.modal').forEach(setupDialog);
    }

    function initShell() {
        if (I18N) I18N.apply(document);
        renderShell();
        document.querySelectorAll('[data-nav-close]').forEach(function (el) {
            el.addEventListener('click', function () { document.body.classList.remove('nav-open'); });
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') document.body.classList.remove('nav-open');
        });
        window.addEventListener('ph:langchange', function () {
            I18N.apply(document);
            renderShell();
        });
        document.documentElement.classList.remove('i18n-pending');
    }

    /** Set a custom topbar title (kept across language changes). */
    function setTitle(text) {
        const el = document.getElementById('topbar-title');
        if (!el) return;
        el.textContent = text;
        el.dataset.custom = '1';
    }

    /** Ask the browser to keep our storage (best effort, silent). */
    function requestPersistence() {
        if (!navigator.storage || !navigator.storage.persist) return Promise.resolve(false);
        return navigator.storage.persisted().then(function (already) {
            return already || navigator.storage.persist();
        }).catch(function () { return false; });
    }

    window.PH = {
        icon: icon,
        hydrateIcons: hydrateIcons,
        escapeHTML: escapeHTML,
        cssVar: cssVar,
        autosize: autosize,
        refreshAutosize: refreshAutosize,
        store: store,
        toast: toast,
        alert: alertDialog,
        confirm: confirmDialog,
        setupDialog: setupDialog,
        copyText: copyText,
        copyImage: copyImage,
        canvasToBlob: canvasToBlob,
        downloadURL: downloadURL,
        saveAs: saveAs,
        downloadJSON: downloadJSON,
        safeFilename: safeFilename,
        pickFile: pickFile,
        readText: readText,
        readDataURL: readDataURL,
        readImages: readImages,
        theme: currentTheme,
        setTheme: setTheme,
        requestPersistence: requestPersistence,
        setTitle: setTitle,
        t: t,
        lang: function () { return I18N ? I18N.lang() : 'EN'; },
    };

    initShell();
})();
