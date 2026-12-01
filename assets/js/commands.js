/* =========================================================================
   Command cheat sheet — search, filters, parameter filling.
   Data comes from cheatSheet.js (global `data`).
   Placeholders: [name] or [name|default value]
   ========================================================================= */
(function () {
    'use strict';

    const esc = PH.escapeHTML;
    const t = PH.t;
    const PARAMS_KEY = 'ph-cmd-params';
    const COMMANDS = (window.data || []).slice();
    const TOKEN_RE = /\[([^\[\]\n]+)\]/g;

    // ---------------------------------------------------------------------
    // Placeholder parsing
    // ---------------------------------------------------------------------
    /** True when a [token] is a fill-in parameter and not regex / PowerShell syntax. */
    function isParam(cmd, index, length, inner) {
        const name = inner.split('|')[0].trim();
        const after = cmd.slice(index + length, index + length + 2);
        const before = cmd[index - 1];
        if (!/^[A-Za-z_][\w .:\-]*$/.test(name)) return false;          // ^a-z, "quoted", /flag…
        if (/^[A-Za-z0-9]-[A-Za-z0-9]/.test(name)) return false;          // char ranges: a-f, 0-9
        if (after === '::' || /^[.$\d]/.test(after)) return false;       // [Type]::, [Ref].X, [IntPtr]$x, [uint32]5
        if (before === '[' || after === '[]') return false;
        return true;
    }

    /** Split a command into text and parameter tokens. */
    function tokenize(cmd) {
        const parts = [];
        let last = 0;
        let m;
        TOKEN_RE.lastIndex = 0;
        while ((m = TOKEN_RE.exec(cmd))) {
            if (!isParam(cmd, m.index, m[0].length, m[1])) continue;
            if (m.index > last) parts.push({ text: cmd.slice(last, m.index) });
            const pipe = m[1].indexOf('|');
            parts.push({
                param: (pipe === -1 ? m[1] : m[1].slice(0, pipe)).trim(),
                def: pipe === -1 ? '' : m[1].slice(pipe + 1),
            });
            last = m.index + m[0].length;
        }
        if (last < cmd.length) parts.push({ text: cmd.slice(last) });
        return parts;
    }

    function paramsOf(cmd) {
        const seen = new Map();
        tokenize(cmd).forEach(function (p) {
            if (p.param && !seen.has(p.param)) seen.set(p.param, p.def);
            else if (p.param && !seen.get(p.param) && p.def) seen.set(p.param, p.def);
        });
        return Array.from(seen, function (e) { return { name: e[0], def: e[1] }; });
    }

    let remembered = PH.store.get(PARAMS_KEY, {}) || {};

    function valueFor(name, def, overrides) {
        if (overrides && overrides[name] !== undefined) return overrides[name];
        if (remembered[name]) return remembered[name];
        return def || '';
    }

    function fill(cmd, overrides) {
        return tokenize(cmd).map(function (p) {
            if (!p.param) return p.text;
            const v = valueFor(p.param, p.def, overrides);
            return v !== '' ? v : '[' + p.param + ']';
        }).join('');
    }

    function fillHTML(cmd, overrides) {
        return tokenize(cmd).map(function (p) {
            if (!p.param) return esc(p.text);
            const v = valueFor(p.param, p.def, overrides);
            return v !== ''
                ? '<span class="ph-filled" title="' + esc(p.param) + '">' + esc(v) + '</span>'
                : '<span class="ph">[' + esc(p.param) + ']</span>';
        }).join('');
    }

    function rawHTML(cmd) {
        return tokenize(cmd).map(function (p) {
            return p.param ? '<span class="ph">[' + esc(p.param) + ']</span>' : esc(p.text);
        }).join('');
    }

    // ---------------------------------------------------------------------
    // Tool colours (stable hue from the tool name)
    // ---------------------------------------------------------------------
    function hue(str) {
        let h = 0;
        for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) % 360;
        return h;
    }
    function toolBadge(tool) {
        return '<span class="badge tool-badge" style="--h:' + hue(String(tool).toLowerCase()) + '">' + esc(tool) + '</span>';
    }

    // ---------------------------------------------------------------------
    // State & rendering
    // ---------------------------------------------------------------------
    const els = {
        search: document.getElementById('search'),
        tool: document.getElementById('tool-filter'),
        cats: document.getElementById('categories'),
        list: document.getElementById('command-list'),
        count: document.getElementById('result-count'),
        total: document.getElementById('total-count'),
        empty: document.getElementById('empty'),
        reset: document.getElementById('reset-filters'),
    };
    const state = { q: '', tool: '', cat: '', page: 1, size: 25 };
    const PAGE_SIZE_KEY = 'ph-cmd-page-size';
    const savedSize = parseInt(PH.store.raw(PAGE_SIZE_KEY), 10);
    if ([25, 50, 100].indexOf(savedSize) !== -1) state.size = savedSize;
    els.pageSize = document.getElementById('page-size');
    els.pages = document.getElementById('pages');
    els.pager = document.getElementById('pager');
    els.pageSize.value = String(state.size);

    const byCategory = {};
    const byTool = {};
    COMMANDS.forEach(function (c) {
        byCategory[c.category] = (byCategory[c.category] || 0) + 1;
        byTool[c.tool] = (byTool[c.tool] || 0) + 1;
        c._search = [c.tool, c.category, c.information, c.command].join(' ').toLowerCase();
    });

    function renderTotal() {
        els.total.textContent = t('commands.total', { n: COMMANDS.length, tools: Object.keys(byTool).length });
    }

    Object.keys(byTool).sort(function (a, b) { return a.localeCompare(b, undefined, { sensitivity: 'base' }); }).forEach(function (t) {
        const o = document.createElement('option');
        o.value = t;
        o.textContent = t + ' (' + byTool[t] + ')';
        els.tool.appendChild(o);
    });

    function renderCategories() {
        const cats = Object.keys(byCategory).sort();
        els.cats.innerHTML = '<button type="button" class="chip" data-cat="" aria-pressed="' + (state.cat === '') + '">' + esc(t('commands.all')) + ' <span class="count">' + COMMANDS.length + '</span></button>' +
            cats.map(function (c) {
                return '<button type="button" class="chip" data-cat="' + esc(c) + '" aria-pressed="' + (state.cat === c) + '">' +
                    esc(c.replace(/_/g, ' ').toLowerCase()) + ' <span class="count">' + byCategory[c] + '</span></button>';
            }).join('');
    }

    function matches(c) {
        if (state.cat && c.category !== state.cat) return false;
        if (state.tool && c.tool !== state.tool) return false;
        if (!state.q) return true;
        return state.q.split(/\s+/).every(function (w) { return c._search.indexOf(w) !== -1; });
    }

    function render() {
        const items = COMMANDS.filter(matches).sort(function (a, b) {
            return a.tool.localeCompare(b.tool, undefined, { sensitivity: 'base' }) || a.id - b.id;
        });
        const pageCount = Math.max(1, Math.ceil(items.length / state.size));
        state.page = Math.min(Math.max(1, state.page), pageCount);
        const start = (state.page - 1) * state.size;
        const pageItems = items.slice(start, start + state.size);

        els.count.textContent = items.length
            ? t('commands.range', { from: start + 1, to: start + pageItems.length, total: items.length }) +
              (items.length !== COMMANDS.length ? ' ' + t('commands.filteredFrom', { n: COMMANDS.length }) : '')
            : t('commands.none');
        els.empty.hidden = items.length !== 0;
        els.reset.hidden = !(state.q || state.tool || state.cat);
        els.pager.hidden = items.length <= 25;
        renderPages(pageCount);
        els.list.innerHTML = pageItems.map(function (c) {
            return '<div class="cmd-item" role="button" tabindex="0" data-id="' + c.id + '">' +
                '<div class="cmd-meta">' + toolBadge(c.tool) + '<span class="cmd-cat">' + esc(c.category) + '</span></div>' +
                '<div class="cmd-actions">' +
                '<button type="button" class="btn btn-ghost btn-icon btn-sm" data-copy="' + c.id + '" title="' + esc(t('commands.copyCommand')) + '" aria-label="' + esc(t('commands.copyCommand')) + '">' + PH.icon('copy', 'icon-sm') + '</button>' +
                '</div>' +
                '<div class="cmd-info">' + esc(c.information) + '</div>' +
                '<div class="cmd-code">' + rawHTML(c.command.split('\n')[0]) + (c.command.indexOf('\n') !== -1 ? ' …' : '') + '</div>' +
                '</div>';
        }).join('');
    }

    /** Page buttons: first, last, current ±1, with ellipses in between. */
    function renderPages(count) {
        const cur = state.page;
        const pages = [];
        for (let p = 1; p <= count; p++) {
            if (p === 1 || p === count || Math.abs(p - cur) <= 1) pages.push(p);
            else if (pages[pages.length - 1] !== '…') pages.push('…');
        }
        const btn = function (label, page, opts) {
            opts = opts || {};
            return '<button type="button" class="btn btn-sm ' + (opts.current ? 'btn-primary' : 'btn-ghost') + (opts.icon ? ' btn-icon' : '') + '"' +
                ' data-page="' + page + '"' + (opts.disabled ? ' disabled' : '') +
                (opts.current ? ' aria-current="page"' : '') + (opts.label ? ' aria-label="' + opts.label + '"' : '') + '>' + label + '</button>';
        };
        els.pages.innerHTML =
            btn('‹', cur - 1, { disabled: cur === 1, icon: true, label: t('pager.prev') }) +
            pages.map(function (p) {
                return p === '…' ? '<span class="pager-gap">…</span>' : btn(p, p, { current: p === cur, label: t('pager.page', { n: p }) });
            }).join('') +
            btn('›', cur + 1, { disabled: cur === count, icon: true, label: t('pager.next') });
    }

    function goTo(page) {
        state.page = page;
        render();
        const top = els.count.closest('.spread').getBoundingClientRect().top;
        if (top < 70) window.scrollBy({ top: top - 76, behavior: 'smooth' });
    }

    els.pages.addEventListener('click', function (e) {
        const b = e.target.closest('[data-page]');
        if (b && !b.disabled) goTo(+b.dataset.page);
    });

    els.pageSize.addEventListener('change', function () {
        state.size = +els.pageSize.value;
        state.page = 1;
        PH.store.setRaw(PAGE_SIZE_KEY, String(state.size));
        render();
    });

    function copyCommand(cmd) {
        PH.copyText(fill(cmd.command)).then(function () {
            PH.toast(t('commands.copied'), { text: cmd.information });
        }).catch(function () {
            PH.toast(t('common.copyFailed'), { type: 'error', text: t('common.clipboardBlocked') });
        });
    }

    // ---------------------------------------------------------------------
    // Detail dialog
    // ---------------------------------------------------------------------
    const dlg = document.getElementById('command-dialog');
    const d = {
        title: document.getElementById('cmd-title'),
        meta: document.getElementById('cmd-meta'),
        link: document.getElementById('cmd-link'),
        params: document.getElementById('cmd-params'),
        paramsWrap: document.getElementById('cmd-params-wrap'),
        code: document.getElementById('cmd-code'),
        copy: document.getElementById('cmd-copy'),
        clear: document.getElementById('cmd-clear'),
    };
    let current = null;
    let overrides = {};

    function refreshCode() {
        d.code.innerHTML = fillHTML(current.command, overrides);
    }

    function open(id) {
        current = COMMANDS.find(function (c) { return String(c.id) === String(id); });
        if (!current) return;
        overrides = {};
        d.title.textContent = current.information;
        d.meta.innerHTML = toolBadge(current.tool) + '<span class="badge">' + esc(current.category) + '</span>';
        if (current.link) {
            d.link.hidden = false;
            d.link.href = current.link;
            d.link.querySelector('span').textContent = current.link.replace(/^https?:\/\/(www\.)?/, '');
        } else {
            d.link.hidden = true;
        }
        const params = paramsOf(current.command);
        d.paramsWrap.hidden = params.length === 0;
        d.clear.hidden = params.length === 0;
        d.params.innerHTML = params.map(function (p, i) {
            const val = valueFor(p.name, p.def);
            return '<div class="field"><label for="param-' + i + '">' + esc(p.name) + '</label>' +
                '<input class="input input-mono" id="param-' + i + '" data-param="' + esc(p.name) + '" value="' + esc(val) + '" placeholder="' + esc(p.def || p.name) + '" autocomplete="off" spellcheck="false"></div>';
        }).join('');
        refreshCode();
        dlg.showModal();
        const first = d.params.querySelector('input');
        if (first) first.focus();
    }

    d.params.addEventListener('input', function (e) {
        const input = e.target.closest('[data-param]');
        if (!input) return;
        overrides[input.dataset.param] = input.value;
        refreshCode();
    });

    function rememberOverrides() {
        let changed = false;
        Object.keys(overrides).forEach(function (k) {
            const v = overrides[k];
            if (v) { if (remembered[k] !== v) { remembered[k] = v; changed = true; } }
            else if (remembered[k]) { delete remembered[k]; changed = true; }
        });
        if (changed) PH.store.set(PARAMS_KEY, remembered);
    }

    d.copy.addEventListener('click', function () {
        rememberOverrides();
        PH.copyText(fill(current.command, overrides)).then(function () {
            PH.toast(t('commands.copied'));
            dlg.close();
        }).catch(function () {
            PH.toast(t('common.copyFailed'), { type: 'error', text: t('common.clipboardBlocked') });
        });
    });

    d.clear.addEventListener('click', function () {
        d.params.querySelectorAll('[data-param]').forEach(function (input) {
            input.value = '';
            overrides[input.dataset.param] = '';
        });
        refreshCode();
    });

    dlg.addEventListener('close', rememberOverrides);
    dlg.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) d.copy.click();
    });

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------
    let searchTimer;
    els.search.addEventListener('input', function () {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(function () {
            state.q = els.search.value.trim().toLowerCase();
            state.page = 1;
            render();
        }, 60);
    });
    els.tool.addEventListener('change', function () { state.tool = els.tool.value; state.page = 1; render(); });
    els.cats.addEventListener('click', function (e) {
        const chip = e.target.closest('[data-cat]');
        if (!chip) return;
        state.cat = chip.dataset.cat;
        state.page = 1;
        renderCategories();
        render();
    });
    els.reset.addEventListener('click', function () {
        state.q = ''; state.tool = ''; state.cat = ''; state.page = 1;
        els.search.value = ''; els.tool.value = '';
        renderCategories();
        render();
    });

    els.list.addEventListener('click', function (e) {
        const copyBtn = e.target.closest('[data-copy]');
        if (copyBtn) {
            e.stopPropagation();
            const cmd = COMMANDS.find(function (c) { return String(c.id) === copyBtn.dataset.copy; });
            if (cmd) copyCommand(cmd);
            return;
        }
        const item = e.target.closest('.cmd-item');
        if (item) open(item.dataset.id);
    });
    els.list.addEventListener('keydown', function (e) {
        if ((e.key === 'Enter' || e.key === ' ') && e.target.classList.contains('cmd-item')) {
            e.preventDefault();
            open(e.target.dataset.id);
        }
    });

    document.addEventListener('keydown', function (e) {
        const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
        if (e.key === '/' && !typing && !dlg.open) {
            e.preventDefault();
            els.search.focus();
            els.search.select();
        }
    });

    window.addEventListener('ph:langchange', function () {
        renderTotal();
        renderCategories();
        render();
    });

    renderTotal();
    renderCategories();
    render();
})();
