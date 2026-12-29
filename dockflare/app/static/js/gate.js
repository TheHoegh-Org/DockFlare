/*
 * The gate view on the dashboard.
 *
 * Draws what /ui/gate/overview returns: who signed in (left), the gate with one
 * lane per door and one frame per check (middle), the published containers
 * (right), the last 24 hours, and the chosen container with what its door asks.
 *
 * The page is re-rendered from the model on every change. Names, addresses and
 * e-mail addresses come from containers, agents and Cloudflare's log, so every
 * value is escaped before it is written into the page.
 */
(function () {
    'use strict';

    var root = document.getElementById('gate');
    if (!root) return;

    function part(name) { return root.querySelector('[data-g="' + name + '"]'); }
    var el = {
        lead: part('lead'), scroll: part('scroll'), flow: part('flow'), aside: part('aside'),
        day: part('day'), dock: part('dock'), find: part('find'), live: part('live'), liveText: part('livetext')
    };
    var urls = {
        overview: root.getAttribute('data-overview-url'),
        access: root.getAttribute('data-access-url'),
        policies: root.getAttribute('data-policies-url')
    };
    var csrf = root.getAttribute('data-csrf') || '';
    var labelName = 'dockflare.enable=true';
    var reduceMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

    var state = {
        model: null, byId: {}, doors: {},
        sel: null,          // the chosen service
        chk: null,          // the check frame that was clicked: { door, key }
        q: '',              // the filter text
        busy: false,        // a door change is on its way to Cloudflare
        notice: null,       // { text, bad } or { changed: service id }
        seen: null,         // sign-ins already shown, by key
        paths: {},          // the drawn path of every service, for the travelling dots
        mode: 'flow', width: 0, online: true, fetching: false, lastFetch: 0
    };

    // ---------- small helpers ----------
    function T(key, params) { return window.t('gate.' + key, params); }
    function TN(key, n, params) {
        var p = { n: n };
        for (var k in (params || {})) { if (Object.prototype.hasOwnProperty.call(params, k)) p[k] = params[k]; }
        return T(key + (n === 1 ? '_one' : '_other'), p);
    }
    var ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    function esc(value) { return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) { return ESC[c]; }); }
    function px(n) { return (Math.round(n * 10) / 10) + 'px'; }
    function num(n) { return String(Math.round(n * 10) / 10); }
    function pad2(n) { return (n < 10 ? '0' : '') + n; }

    var LANG = (function () {
        var lang = window.DF_LANG || 'en';
        return lang === 'ch-barnduetsch' ? 'de-CH' : lang;
    })();
    function fmtTime(iso) {
        var d = new Date(iso);
        return pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    }
    var measure = null;
    function textWidth(text, font) {
        if (measure === null) {
            try { measure = document.createElement('canvas').getContext('2d') || false; } catch (e) { measure = false; }
        }
        if (!measure) return text.length * 7.5;
        measure.font = font;
        return measure.measureText(text).width;
    }
    var regionNames = null, listFormat = null;
    try { regionNames = new Intl.DisplayNames([LANG], { type: 'region' }); } catch (e) { regionNames = null; }
    try { listFormat = new Intl.ListFormat(LANG, { style: 'long', type: 'conjunction' }); } catch (e) { listFormat = null; }
    function country(code) {
        try { return (regionNames && regionNames.of(code)) || code; } catch (e) { return code; }
    }
    function joinNames(items) {
        if (listFormat) { try { return listFormat.format(items); } catch (e) { /* fall through */ } }
        return items.join(', ');
    }
    function timeLeft(iso) {
        var ms = new Date(iso).getTime() - Date.now();
        if (!(ms > 45000)) return '';
        var minutes = Math.round(ms / 60000);
        if (minutes < 90) return TN('minutes', minutes);
        return TN('hours', Math.round(minutes / 60));
    }
    function sessionText(value) {
        var m = /^(\d+)\s*([hm])$/i.exec(String(value || ''));
        if (!m) return '';
        var n = parseInt(m[1], 10);
        if (m[2].toLowerCase() === 'm') return TN('minutes', n);
        if (n >= 48 && n % 24 === 0) return TN('days', n / 24);
        return TN('hours', n);
    }

    // ---------- reading the model ----------
    function setModel(model) {
        state.model = model;
        state.byId = {};
        state.doors = {};
        model.services.forEach(function (s) { state.byId[s.id] = s; });
        model.doors.forEach(function (d) { state.doors[d.id] = d; });
        if (!state.sel || !state.byId[state.sel]) state.sel = defaultSelection(model);
        if (state.chk && !state.doors[state.chk.door]) state.chk = null;
    }
    function defaultSelection(model) {
        var remembered = null;
        try { remembered = sessionStorage.getItem('df.gate.sel'); } catch (e) { remembered = null; }
        if (remembered && state.byId[remembered]) return remembered;
        return model.services.length ? model.services[0].id : null;
    }
    function select(id) {
        state.sel = id;
        try { sessionStorage.setItem('df.gate.sel', id); } catch (e) { /* not remembered */ }
    }
    function doorName(d) {
        if (!d) return '';
        if (d.kind === 'open') return T('door_open');
        if (d.kind === 'zone') return T('door_zone', { zone: d.zone });
        if (d.kind === 'custom') return T('door_custom');
        return d.name;
    }
    function doorNote(d) {
        if (d.kind === 'open') return T('note_open');
        if (d.kind === 'zone') return T('note_zone');
        if (d.kind === 'custom') return T('note_custom');
        if (d.kind === 'broken') return T(d.broken === 'empty' ? 'note_empty' : 'note_missing');
        if (d.kind === 'public') return T('note_public');
        return '';
    }
    function methodName(m) {
        if (m.type === 'onetimepin') return T('who_pin');
        return m.name || m.type || T('who_unknown');
    }
    // An address without a door of its own is open, unless a rule covers its whole zone.
    function noDoorName(s, d) {
        if (d && d.kind === 'zone') return T('door_zone', { zone: d.zone || s.zone });
        return s.zone_default ? T('door_zone', { zone: s.zone }) : T('door_open');
    }
    function noticeText() {
        var n = state.notice;
        if (!n) return '';
        if (!n.changed) return n.text;
        var s = state.byId[n.changed], d = s ? state.doors[s.door] : null;
        if (!s || !d) return '';
        return d.kind === 'open' ? T('changed_open', { name: s.tag }) : T('changed_door', { name: s.tag, door: doorName(d) });
    }
    function doorChecks(d) {
        var c = d.checks || {}, out = [];
        if (c.where) {
            var codes = c.where.countries || [];
            var short = codes.length <= 2;
            out.push({
                key: 'where', col: 0, q: T('q_where'),
                label: c.where.mode === 'only'
                    ? (short ? T('where_only', { codes: codes.join(', ') }) : TN('where_only_n', codes.length))
                    : (short ? T('where_not', { codes: codes.join(', ') }) : TN('where_blocked', codes.length))
            });
        }
        if (c.who) {
            var methods = c.who.methods || [];
            out.push({
                key: 'who', col: 1, q: T('q_who'),
                label: !methods.length ? T('who_any') : methods.length === 1 ? methodName(methods[0]) : TN('who_methods', methods.length)
            });
        }
        if (c.list) {
            var count = (c.list.emails || []).length + (c.list.domains || []).length;
            out.push({ key: 'list', col: 2, q: T('q_list'), label: c.list.everyone ? T('list_everyone') : TN('list_n', count) });
        }
        return out;
    }
    function stopColumn(checks, reason) {
        var want = reason === 'where' ? 'where' : reason === 'list' ? 'list' : 'who';
        for (var i = 0; i < checks.length; i++) { if (checks[i].key === want) return checks[i].col; }
        return checks.length ? checks[0].col : 1;
    }
    function matches(s, q) {
        if (!q) return true;
        var hay = [s.tag, s.address, s.target, s.machine, doorName(state.doors[s.door])].join(' ').toLowerCase();
        return hay.indexOf(q) !== -1;
    }
    function tagHtml(s) {
        var kind = s.status !== 'running' ? 'stop' : s.source === 'manual' ? 'quiet' : 'net';
        return '<span class="g-ctn ' + kind + (s.tag.length > 8 ? ' long' : '') + '" title="' + esc(s.tag) + '">' + esc(s.tag) + '</span>';
    }
    function rowLine(s) {
        if (s.status !== 'running') {
            var left = s.delete_at ? timeLeft(s.delete_at) : '';
            return left ? T('row_stopped_in', { time: left }) : T('row_stopped');
        }
        if (s.unconfirmed) return T('row_unconfirmed');
        return (s.machine ? s.machine + ' · ' : '') + s.target;
    }
    function rowHtml(s, style) {
        var cur = s.id === state.sel;
        var counted = s.counted && s.status === 'running';
        return '<div class="g-row' + (cur ? ' cur' : '') + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<button type="button" class="g-pick" data-act="pick" data-id="' + esc(s.id) + '" data-fid="pick:' + esc(s.id) + '"' +
            ' aria-pressed="' + cur + '" aria-label="' + esc(T('row_aria', { name: s.tag, address: s.address, door: doorName(state.doors[s.door]) })) + '"></button>' +
            tagHtml(s) +
            '<span class="g-ad" title="' + esc(s.address + ' → ' + s.target) + '"><b>' + esc(s.address) + '</b>' +
            '<small' + (s.unconfirmed && s.status === 'running' ? ' class="bad"' : '') + '>' + esc(rowLine(s)) + '</small></span>' +
            '<span class="g-nn"' + (counted ? ' title="' + esc(T('count_title', { ok: s.allowed, no: s.denied })) + '"' : '') + '>' + (counted ? s.allowed : '') + '</span>' +
            '</div>';
    }
    function visitorHtml(v, fixedHeight) {
        var s = state.byId[v.service];
        if (!s) return null;
        var why = v.allowed ? '' : T('why_' + (v.reason || 'other'));
        var h = 48 + (why ? 18 : 0) + (v.can_add ? 24 : 0);
        var who = v.who || T('someone');
        var line = T(v.allowed ? 'v_in' : 'v_stop', { name: s.tag });
        var html = '<div class="g-vi' + (v.service === state.sel ? ' cur' : '') + '"' + (fixedHeight ? ' style="height:' + h + 'px"' : '') + '>' +
            '<button type="button" class="g-go" data-act="pick" data-id="' + esc(v.service) + '" data-fid="go:' + esc(v.key) + '"' +
            ' aria-label="' + esc(who + ', ' + fmtTime(v.at) + '. ' + line + (why ? '. ' + why : '')) + '"></button>' +
            '<i class="' + (v.allowed ? 'ok' : 'no') + '" aria-hidden="true">' + (v.allowed ? '✓' : '✕') + '</i>' +
            '<span class="g-vn">' + esc(who) + '</span><span class="g-vt">' + esc(fmtTime(v.at)) + '</span>' +
            '<span class="g-vl">' + esc(line) + '</span>' +
            (why ? '<span class="g-vw">' + esc(why) + '</span>' : '') +
            (v.can_add ? '<button type="button" class="g-lnk" data-act="add" data-door="' + esc(v.door) + '" data-email="' + esc(v.who) + '" data-fid="add:' + esc(v.key) + '">' + esc(T('let_in')) + '</button>' : '') +
            '</div>';
        return { html: html, h: h };
    }
    // Cloudflare only logs sign-ins, so there are numbers only where a door can ask for one.
    function countsSignIns() {
        return !!state.model.sign_ins.expected;
    }
    function counting() {
        return state.model.sign_ins.status === 'ok' && countsSignIns();
    }
    function logMessage() {
        var status = state.model.sign_ins.status;
        if (!countsSignIns()) return { title: T('log_no_auth_title'), text: T('log_no_auth') };
        if (status === 'ok') return null;
        if (status === 'forbidden') return { title: T('log_forbidden_title'), text: T('log_forbidden') };
        if (status === 'error') return { title: T('log_error_title'), text: T('log_error') };
        if (status === 'unconfigured') return { title: T('log_forbidden_title'), text: T('log_unconfigured') };
        return { title: T('log_loading'), text: '' };
    }

    // ---------- the header lines ----------
    function renderLead() {
        var m = state.model, totals = m.totals, si = m.sign_ins, html = '';
        var bits = [];
        if (!totals.services) {
            bits.push(T('lead_empty'));
        } else {
            bits.push(TN('lead_addresses', totals.services));
            bits.push(T('lead_split', { open: totals.open, asking: totals.asking }));
            if (totals.unknown) bits.push(T('lead_unknown', { n: totals.unknown }));
            if (counting()) {
                bits.push(si.total ? TN('lead_signins', si.total, { ok: si.allowed, no: si.denied }) : T('lead_signins_none'));
            }
        }
        html += '<p class="g-lead">' + esc(bits.join(' ')) + '</p>';

        var stopped = m.services.filter(function (s) { return s.status !== 'running'; });
        if (stopped.length) {
            var first = stopped[0], text;
            if (stopped.length === 1) {
                var left = first.delete_at ? timeLeft(first.delete_at) : '';
                text = left ? T('warn_stopped_in', { name: first.tag, address: first.address, time: left })
                            : T('warn_stopped', { name: first.tag, address: first.address });
            } else {
                text = T('warn_stopped_many', { n: stopped.length });
            }
            html += '<p class="g-warn" role="status"><i aria-hidden="true">!</i><span>' + esc(text) +
                ' <button type="button" class="g-lnk" data-act="pick" data-id="' + esc(first.id) + '" data-fid="warn-stop">' + esc(T('show', { name: first.tag })) + '</button></span></p>';
        }
        var loose = m.services.filter(function (s) { return s.unconfirmed; });
        if (loose.length) {
            html += '<p class="g-warn" role="status"><i aria-hidden="true">!</i><span>' + esc(T('warn_unconfirmed', { address: loose[0].address })) +
                ' <button type="button" class="g-lnk" data-act="pick" data-id="' + esc(loose[0].id) + '" data-fid="warn-loose">' + esc(T('show', { name: loose[0].tag })) + '</button></span></p>';
        }
        var broken = m.services.filter(function (s) { return state.doors[s.door] && state.doors[s.door].kind === 'broken'; });
        if (broken.length) {
            var lost = state.doors[broken[0].door];
            html += '<p class="g-warn" role="status"><i aria-hidden="true">!</i><span>' +
                esc(T(lost.broken === 'empty' ? 'warn_empty' : 'warn_missing', { address: broken[0].address, door: lost.name })) +
                ' <button type="button" class="g-lnk" data-act="pick" data-id="' + esc(broken[0].id) + '" data-fid="warn-broken">' + esc(T('show', { name: broken[0].tag })) + '</button></span></p>';
        }
        var notice = noticeText();
        if (notice) {
            html += '<p class="' + (state.notice.bad ? 'g-warn' : 'g-note') + '" role="status"><i aria-hidden="true">' + (state.notice.bad ? '!' : '✓') + '</i><span>' + esc(notice) + '</span></p>';
        }
        el.lead.innerHTML = html;

        el.live.className = 'g-live' + (state.online ? '' : ' off');
        el.liveText.textContent = state.online ? T('live') : T('live_off');
    }

    // ---------- the picture ----------
    var RH = 54, GG = 14, GT = 12, GHEAD = 62, HEAD = 26;
    var NAME_FONT = "600 13.5px 'IBM Plex Sans', sans-serif";

    // Below this width the picture is replaced by a list.
    var FLOW_MIN = 1120;

    function geometry(W) {
        var t = Math.max(0, Math.min(1, (W - FLOW_MIN) / 256));
        var whoW = Math.round(200 + 40 * t);
        var XS = whoW + 28;
        var GL = XS + Math.round(100 + 62 * t);
        var GW = Math.round(396 + 44 * t);
        var GR = GL + GW;
        return {
            W: W, whoW: whoW, XS: XS, GL: GL, GW: GW, GR: GR,
            XC: GR + Math.round(72 + 43 * t),
            COL: [GL + Math.round(GW * 0.36), GL + Math.round(GW * 0.59), GL + Math.round(GW * 0.845)],
            LW: Math.round(GW * 0.225) - 4
        };
    }
    function curve(x0, y0, x1, y1) {
        var xm = num((x0 + x1) / 2);
        return 'C' + xm + ',' + num(y0) + ' ' + xm + ',' + num(y1) + ' ' + num(x1) + ',' + num(y1);
    }
    function arc(dx, dy) { return Math.sqrt(dx * dx + dy * dy) * (1 + 0.1 * Math.min(1, Math.abs(dy) / dx)); }

    function layoutDoors(q, G) {
        var m = state.model, maxN = 1;
        m.services.forEach(function (s) {
            if (!s.counted) return;
            maxN = Math.max(maxN, s.allowed);
            Object.keys(s.reasons || {}).forEach(function (r) { maxN = Math.max(maxN, s.reasons[r]); });
        });
        var k = Math.min(0.95, 40 / maxN);
        var gy = GT + GHEAD, doors = [], rows = [];
        m.doors.forEach(function (door) {
            var mine = door.services.map(function (id) { return state.byId[id]; }).filter(function (s) { return s && matches(s, q); });
            if (!mine.length) return;
            var d = { door: door, rows: mine, checks: doorChecks(door), str: [] };
            mine.forEach(function (s) {
                if (s.status !== 'running') return;
                d.str.push({ s: s, ok: true, hollow: !s.counted, n: s.allowed, h: s.counted ? (s.allowed > 0 ? Math.max(4, s.allowed * k) : 3) : 8 });
            });
            var stopped = [];
            mine.forEach(function (s) {
                if (s.status !== 'running' || !s.counted) return;
                Object.keys(s.reasons || {}).forEach(function (r) {
                    var n = s.reasons[r];
                    if (n > 0) stopped.push({ s: s, ok: false, reason: r, col: stopColumn(d.checks, r), n: n, h: Math.max(3, n * k) });
                });
            });
            // the first to be stopped lies outermost
            stopped.sort(function (a, b) { return b.col - a.col; });
            d.str = d.str.concat(stopped);
            d.inH = d.str.length ? d.str.reduce(function (a, t) { return a + t.h; }, 0) + 2 * (d.str.length - 1) : 0;
            d.hasRej = stopped.length > 0;
            d.name = doorName(door);
            d.note = d.checks.length ? '' : doorNote(door);
            // check frames are only drawn where a path runs through them
            d.frames = d.checks.length > 0 && d.inH > 0;
            d.room = !G ? 0 : d.frames ? G.COL[d.checks[0].col] - G.GL - G.LW / 2 - 18 : G.GW - 24;
            d.tall = !!G && d.frames && textWidth(d.name, NAME_FONT) + 16 > d.room;
            if (d.tall) d.room = G.GW - 24;
            d.head = HEAD + (d.tall ? 20 : 0);
            var natural = d.head + (d.inH ? d.inH + 10 : 4) + (d.hasRej ? 24 : 4);
            d.h = Math.max(natural, mine.length * RH, 40);
            d.headTop = gy + (d.h - natural) / 2;
            d.laneTop = d.headTop + d.head + (d.inH ? 5 : 0);
            d.cy = d.laneTop + d.inH / 2;
            var rt = gy + (d.h - mine.length * RH) / 2;
            mine.forEach(function (s, i) { rows.push({ s: s, y: rt + i * RH, cy: rt + i * RH + RH / 2, d: d }); });
            var oy = d.laneTop;
            d.str.forEach(function (t) { t.ly = oy; oy += t.h + 2; });
            doors.push(d);
            gy += d.h + GG;
        });
        return { doors: doors, rows: rows, gateEnd: gy - GG + 12 };
    }

    function renderFlow() {
        var m = state.model;
        var W = el.scroll.clientWidth;
        state.width = W;
        state.paths = {};
        var q = state.q.trim().toLowerCase();

        if (!m.services.length) {
            state.mode = 'empty';
            el.flow.style.height = '';
            el.flow.innerHTML = '<div class="g-empty"><h2>' + esc(T('empty_title')) + '</h2><p>' +
                esc(T('empty_body_a')) + ' <code>' + esc(labelName) + '</code> ' + esc(T('empty_body_b')) + '</p></div>';
            return;
        }
        var wide = W >= FLOW_MIN;
        var G = wide ? geometry(W) : null;
        var L = layoutDoors(q, G);
        if (!L.doors.length) {
            state.mode = 'empty';
            el.flow.style.height = '';
            el.flow.innerHTML = '<div class="g-empty"><h2>' + esc(T('find_none', { q: state.q.trim() })) + '</h2><p>' + esc(T('find_none_hint')) + '</p></div>';
            return;
        }
        if (!wide) { state.mode = 'list'; renderList(L); return; }
        state.mode = 'flow';

        var si = m.sign_ins, h = [], svg = [], rowBy = {};
        L.rows.forEach(function (r) { rowBy[r.s.id] = r; });

        // where the paths start
        var fed = L.doors.filter(function (d) { return d.inH > 0; });
        var total = fed.reduce(function (a, d) { return a + d.inH; }, 0) + 2 * Math.max(0, fed.length - 1);
        var srcCy = fed.length ? fed.reduce(function (a, d) { return a + d.cy; }, 0) / fed.length : 190;
        var oy = srcCy - total / 2;
        fed.forEach(function (d) { d.str.forEach(function (t) { t.sy = oy; oy += t.h + 2; }); });

        // who knocks
        var avail = Math.max(L.gateEnd - 52, 300);
        var who = '', whoH = 50, message = logMessage();
        if (message) {
            who = '<div class="g-msg"><b>' + esc(message.title) + '</b>' + esc(message.text) + '</div>';
            whoH += message.text ? 150 : 30;
        } else {
            (si.recent || []).some(function (v) {
                var s = state.byId[v.service];
                if (!s || !matches(s, q)) return false;
                var item = visitorHtml(v, true);
                if (whoH + item.h > avail && whoH > 50) return true;
                who += item.html;
                whoH += item.h;
                return false;
            });
            if (si.truncated) {
                who += '<div class="g-msg">' + esc(T('log_truncated')) + '</div>';
                whoH += 62;
            }
            if (si.unmatched) {
                who += '<div class="g-msg">' + esc(TN('log_unmatched', si.unmatched)) + '</div>';
                whoH += 62;
            }
        }
        var whoTop = Math.max(52, Math.min(srcCy - whoH / 2, 52 + avail - whoH));
        var keysRoom = W < 1180 ? 78 : 52;
        var flowH = Math.max(L.gateEnd, whoTop + whoH) + keysRoom;

        h.push('<span class="g-cap" style="left:28px">' + esc(T('cap_outside')) + '</span>');
        h.push('<span class="g-cap" style="left:' + G.XC + 'px">' + esc(T('cap_inside')) + '</span>');
        if (counting()) h.push('<span class="g-cap" style="right:28px">' + esc(T('cap_count')) + '</span>');

        // Written in reading order, left to right, so the Tab key follows the picture.
        var line = counting() ? (si.total ? TN('internet_line', si.total) : T('internet_none')) : T('internet_plain');
        h.push('<div class="g-who" style="top:' + px(whoTop) + ';width:' + G.whoW + 'px">' +
            '<div class="g-wh"><i aria-hidden="true"></i><span><b>' + esc(T('internet')) + '</b><small>' + esc(line) + '</small></span></div>' + who + '</div>');

        // the gate with its three questions
        var gate = '<div class="g-gt"><b>' + esc(T('gate_name')) + '</b>' + (G.GW >= 430 ? '<small>' + esc(T('gate_sub')) + '</small>' : '') + '</div>';
        [T('q_where'), T('q_who'), T('q_list')].forEach(function (text, i) {
            gate += '<span class="g-gq" style="left:' + (G.COL[i] - G.GL) + 'px">' + esc(text) + '</span>' +
                '<i class="g-gl" aria-hidden="true" style="left:' + (G.COL[i] - G.GL) + 'px"></i>';
        });
        h.push('<div class="g-gate" style="left:' + G.GL + 'px;width:' + G.GW + 'px;height:' + px(L.gateEnd - GT) + '">' + gate + '</div>');

        L.doors.forEach(function (d) {
            var door = d.door, name = d.name;
            if (d.inH) h.push('<div class="g-track" aria-hidden="true" style="left:' + G.GL + 'px;width:' + G.GW + 'px;top:' + px(d.headTop + d.head) + ';height:' + px(d.inH + 10) + '"></div>');

            // one path per container: from the internet, through its lane, to the container
            d.str.forEach(function (t) {
                var s = t.s, row = rowBy[s.id];
                var ys = t.sy + t.h / 2, yd = t.ly + t.h / 2;
                var start = 'M' + G.XS + ',' + num(ys) + ' ' + curve(G.XS, ys, G.GL, yd);
                var path, len, tip;
                if (t.ok) {
                    path = start + ' L' + G.GR + ',' + num(yd) + ' ' + curve(G.GR, yd, G.XC, row.cy);
                    len = arc(G.GL - G.XS, yd - ys) + G.GW + arc(G.XC - G.GR, row.cy - yd);
                    tip = !t.hollow ? TN('tip_in', t.n, { door: name, name: s.tag })
                        : T(door.kind === 'auth' ? 'tip_path' : door.kind === 'open' || door.kind === 'public' ? 'tip_open' : 'tip_unread', { door: name, name: s.tag });
                    state.paths[s.id] = state.paths[s.id] || { no: {} };
                    state.paths[s.id].ok = { d: path, len: len };
                } else {
                    var cx = G.COL[t.col];
                    path = start + ' L' + cx + ',' + num(yd);
                    len = arc(G.GL - G.XS, yd - ys) + cx - G.GL;
                    tip = TN('tip_stop_' + t.reason, t.n, { name: s.tag });
                    svg.push('<rect class="g-stopbar" x="' + (cx - 2) + '" y="' + num(t.ly) + '" width="4" height="' + num(t.h) + '" rx="1"/>');
                    state.paths[s.id] = state.paths[s.id] || { no: {} };
                    state.paths[s.id].no[t.reason] = { d: path, len: len };
                }
                svg.push('<g class="g-path' + (s.id === state.sel ? ' hot' : '') + '" data-act="pick" data-id="' + esc(s.id) + '" data-tip="' + esc(tip) + '">' +
                    '<path class="g-st" d="' + path + '" stroke-width="' + num(t.h) + '"/>' +
                    (t.hollow ? '<path class="g-core" d="' + path + '" stroke-width="' + num(t.h - 4) + '"/>' : '') +
                    '<path class="g-hit" d="' + path + '" stroke-width="' + num(Math.max(t.h, 14)) + '"/></g>');
            });
            d.rows.forEach(function (s) {
                if (s.status === 'running') return;
                svg.push('<line class="g-stub" x1="' + G.GR + '" y1="' + num(d.cy) + '" x2="' + G.XC + '" y2="' + num(rowBy[s.id].cy) + '"/>');
            });

            // the door's name, then one frame per check
            h.push('<div class="g-dn" style="left:' + (G.GL + 10) + 'px;top:' + px(d.headTop) + ';max-width:' + px(d.room) + '" title="' + esc(name) + '"><b>' + esc(name) + '</b>' +
                (d.note ? '<small>' + esc(d.note) + '</small>' : '') + '</div>');
            d.checks.forEach(function (c) {
                var on = !!state.chk && state.chk.door === door.id && state.chk.key === c.key;
                if (d.frames) {
                    h.push('<button type="button" class="g-stn' + (on ? ' on' : '') + '" data-act="check" data-door="' + esc(door.id) + '" data-key="' + c.key + '"' +
                        ' data-fid="chk:' + esc(door.id) + ':' + c.key + '" aria-pressed="' + on + '"' +
                        ' aria-label="' + esc(T('check_aria', { q: c.q, door: name, label: c.label })) + '"' +
                        ' style="left:' + G.COL[c.col] + 'px;top:' + px(d.headTop + d.head - HEAD) + ';height:' + px(HEAD + d.inH + 12) + ';width:' + G.LW + 'px">' +
                        '<span>' + esc(c.label) + '</span><i aria-hidden="true"></i></button>');
                }
            });
            // what was stopped, under the frame that stopped it
            var byCol = {};
            d.str.forEach(function (t) {
                if (t.ok) return;
                byCol[t.col] = byCol[t.col] || { n: 0, reason: t.reason };
                byCol[t.col].n += t.n;
                if (byCol[t.col].reason !== t.reason) byCol[t.col].reason = 'other';
            });
            Object.keys(byCol).forEach(function (col) {
                h.push('<div class="g-rj" style="left:' + G.COL[col] + 'px;top:' + px(d.headTop + d.head + d.inH + 15) + '"><i class="g-x" aria-hidden="true">✕</i>' +
                    esc(TN('rej_' + byCol[col].reason, byCol[col].n)) + '</div>');
            });
        });

        h.push('<svg class="g-svg" width="' + W + '" height="' + px(flowH) + '" aria-hidden="true">' + svg.join('') + '</svg>');
        if (fed.length) {
            var nodeH = Math.max(total, 6);
            h.push('<span class="g-node" aria-hidden="true" style="left:' + (G.XS - 8) + 'px;top:' + px(srcCy - nodeH / 2) + ';height:' + px(nodeH) + '"></span>');
        }

        L.rows.forEach(function (r) { h.push(rowHtml(r.s, 'left:' + (G.XC - 12) + 'px;top:' + px(r.y))); });

        var keys = '';
        if (counting()) keys += '<span><i class="s" aria-hidden="true"></i>' + esc(T('key_counted')) + '</span>';
        keys += '<span><i class="h" aria-hidden="true"></i>' + esc(T('key_hollow')) + '</span>' +
            '<span><i class="f" aria-hidden="true"></i>' + esc(T('key_check')) + '</span>';
        if (counting()) {
            keys += '<span><i class="g-x" aria-hidden="true">✕</i>' + esc(T('key_stopped')) + '</span>';
            if (!reduceMotion) keys += '<span><i class="d" aria-hidden="true"></i>' + esc(T('key_dot')) + '</span>';
        }
        h.push('<div class="g-keys">' + keys + '</div>');
        h.push('<div class="g-tip" data-g="tip" role="tooltip"></div>');

        el.flow.style.height = px(flowH);
        el.flow.innerHTML = h.join('');
    }

    // narrow screens: the same doors, as a list
    function renderList(L) {
        var m = state.model, si = m.sign_ins, h = ['<div class="g-list">'];
        L.doors.forEach(function (d) {
            var door = d.door, name = d.name, note = d.note;
            h.push('<section class="g-ldoor"><header><b>' + esc(name) + '</b>' + (note ? '<small>' + esc(note) + '</small>' : '') + '</header>');
            if (d.checks.length) {
                h.push('<div class="g-lchecks">');
                d.checks.forEach(function (c) {
                    var on = !!state.chk && state.chk.door === door.id && state.chk.key === c.key;
                    h.push('<button type="button" class="' + (on ? 'on' : '') + '" data-act="check" data-door="' + esc(door.id) + '" data-key="' + c.key + '"' +
                        ' data-fid="chk:' + esc(door.id) + ':' + c.key + '" aria-pressed="' + on + '" aria-label="' + esc(T('check_aria', { q: c.q, door: name, label: c.label })) + '">' + esc(c.label) + '</button>');
                });
                h.push('</div>');
            }
            var stops = [];
            Object.keys(door.reasons || {}).forEach(function (r) { if (door.reasons[r] > 0) stops.push(TN('rej_' + r, door.reasons[r])); });
            if (stops.length && si.status === 'ok') h.push('<p class="g-lrej"><i class="g-x" aria-hidden="true">✕</i>' + esc(stops.join(', ')) + '</p>');
            d.rows.forEach(function (s) { h.push(rowHtml(s, '')); });
            h.push('</section>');
        });
        var message = logMessage(), q = state.q.trim().toLowerCase();
        h.push('<section class="g-lwho"><h3>' + esc(T('cap_outside')) + '</h3>');
        if (message) {
            h.push('<div class="g-msg"><b>' + esc(message.title) + '</b>' + esc(message.text) + '</div>');
        } else {
            var shown = 0;
            (si.recent || []).forEach(function (v) {
                var s = state.byId[v.service];
                if (shown >= 6 || !s || !matches(s, q)) return;
                h.push(visitorHtml(v, false).html);
                shown++;
            });
            if (!shown) h.push('<div class="g-msg">' + esc(T('internet_none')) + '</div>');
        }
        h.push('</section></div>');
        el.flow.style.height = '';
        el.flow.innerHTML = h.join('');
    }

    function renderAside() {
        var u = state.model.unshared;
        if (!u || !u.total || !state.model.services.length) { el.aside.hidden = true; el.aside.innerHTML = ''; return; }
        var names = joinNames(u.names), more = u.total - u.names.length;
        var text = more > 0 ? T('unshared_more', { names: u.names.join(', '), n: more }) : TN('unshared', u.total, { names: names });
        el.aside.hidden = false;
        el.aside.innerHTML = '<span class="g-ctn quiet" aria-hidden="true">' + u.total + '</span><span>' + esc(text) + '</span>';
    }

    // ---------- the last 24 hours ----------
    function renderDay() {
        var si = state.model.sign_ins, loading = si.status === 'loading';
        if ((si.status !== 'ok' && !loading) || !countsSignIns()) { el.day.hidden = true; el.day.innerHTML = ''; return; }
        var hours = si.hours || [], peak = -1, top = 0;
        hours.forEach(function (hh, i) { var sum = hh.allowed + hh.denied; if (sum > top) { top = sum; peak = i; } });
        var unit = Math.min(5, 52 / Math.max(1, top));
        var nowHour = new Date().getHours();
        var hourOf = function (i) { return ((nowHour - (hours.length - 1 - i)) % 24 + 24) % 24; };
        var bars = '';
        hours.forEach(function (hh, i) {
            var hour = hourOf(i), last = i === hours.length - 1;
            var seg = function (v) { return v ? px(Math.max(2, v * unit)) : ''; };
            var tip = T('day_tip', { from: pad2(hour) + ':00', to: pad2((hour + 1) % 24) + ':00', ok: hh.allowed, no: hh.denied });
            bars += '<div class="g-hr' + (last ? ' now' : '') + (i < 8 ? ' lt' : i > 15 ? ' rt' : '') + '">' +
                '<div class="g-stack" aria-hidden="true">' +
                (hh.denied ? '<i class="r" style="height:' + seg(hh.denied) + '"></i>' : '') +
                (hh.allowed ? '<i class="n" style="height:' + seg(hh.allowed) + '"></i>' : '') +
                '</div><div class="g-tip" role="tooltip">' + esc(tip) + '</div>' +
                '<span>' + (last ? esc(T('now')) : hour % 6 === 0 ? pad2(hour) : '') + '</span></div>';
        });
        var summary = loading ? T('log_loading') : top ? T('day_peak', { from: pad2(hourOf(peak)) + ':00', to: pad2((hourOf(peak) + 1) % 24) + ':00' }) : T('day_none');
        el.day.hidden = false;
        el.day.innerHTML = '<div class="g-dl"><h2>' + esc(T('day_title')) + '</h2><p>' + esc(summary) + '</p>' +
            '<p class="g-dleg"><span><i class="n" aria-hidden="true"></i>' + esc(T('day_in')) + '</span><span><i class="r" aria-hidden="true"></i>' + esc(T('day_stopped')) + '</span></p></div>' +
            '<div class="g-dbars" role="img" aria-label="' + esc(T('day_aria', { ok: si.allowed, no: si.denied })) + '">' + bars + '</div>';
    }

    // ---------- the chosen container and what its door asks ----------
    function currentOption(d) {
        if (d.kind === 'open' || d.kind === 'zone') return '';
        if ((d.kind === 'auth' || d.kind === 'public') && d.group_ids.length === 1 && !d.missing_groups.length) return d.group_ids[0];
        return null;
    }
    function renderDock() {
        var m = state.model, s = state.byId[state.sel];
        if (!s) { el.dock.hidden = true; el.dock.innerHTML = ''; return; }
        var d = state.doors[s.door], current = currentOption(d);
        var locked = state.busy || s.status !== 'running';
        var h = '<div class="g-dl"><div class="g-dh">' + tagHtml(s) + '<h2>' + esc(s.tag) + '</h2>';
        if (s.status !== 'running') h += '<p class="g-status off"><i aria-hidden="true"></i>' + esc(T('dock_stopped')) + '</p>';
        else if (s.source === 'manual') h += '<p class="g-status manual"><i aria-hidden="true"></i>' + esc(T('dock_manual', { target: s.target })) + '</p>';
        else h += '<p class="g-status"><i aria-hidden="true"></i>' + esc(s.machine ? T('dock_running_on', { machine: s.machine, target: s.target }) : T('dock_running', { target: s.target })) + '</p>';
        h += '</div><p class="g-adr">' + esc(s.address) +
            (s.url ? '<a class="g-lnk" href="' + esc(s.url) + '" target="_blank" rel="noopener noreferrer" data-fid="open">' + esc(T('open_link')) + '</a>' : '') + '</p>';

        h += '<h3>' + esc(T('dock_who_can', { name: s.tag })) + '</h3><div class="g-seg" role="group" aria-label="' + esc(T('dock_who_can', { name: s.tag })) + '">';
        if (current === null) {
            h += '<button type="button" class="on" disabled aria-pressed="true"><i class="' + (d.kind === 'auth' ? 'auth' : d.kind === 'public' ? 'open' : '') + '" aria-hidden="true"></i><span>' + esc(doorName(d)) + '</span></button>';
        }
        m.options.forEach(function (o) {
            var on = current !== null && o.id === current;
            var name = o.id ? o.name : noDoorName(s, d);
            var off = (locked && !on) || (on && state.busy) || (o.empty && !on);
            var mark = !o.id ? (name === T('door_open') ? 'open' : '') : o.kind === 'auth' ? 'auth' : 'open';
            h += '<button type="button" class="' + (on ? 'on' : '') + '" data-act="door" data-group="' + esc(o.id) + '" data-fid="opt:' + esc(o.id) + '" aria-pressed="' + on + '"' +
                (off ? ' disabled' : '') + ' title="' + esc(o.empty ? T('option_empty') : name) + '">' +
                '<i class="' + mark + '" aria-hidden="true"></i><span>' + esc(name) + '</span></button>';
        });
        h += '</div>';

        var say = [];
        if (state.busy) say.push({ text: T('asking') });
        if (s.unconfirmed) say.push({ text: T('say_unconfirmed'), bad: true });
        if (d.kind === 'open') say.push({ text: T('say_open') });
        else if (d.kind === 'public') say.push({ text: T('say_public') });
        else if (d.kind === 'zone') say.push({ text: T('say_zone', { zone: d.zone }) });
        else if (d.kind === 'custom') say.push({ text: T('say_custom') });
        else if (d.kind === 'broken' && d.broken === 'empty') say.push({ text: T('say_empty'), bad: true });
        if (d.group_ids.length > 1 && d.kind !== 'broken') say.push({ text: T('say_multi') });
        if (d.missing_groups.length) say.push({ text: T('say_missing', { names: d.missing_groups.join(', ') }), bad: true });
        if (d.kind === 'broken') say.push({ text: T('say_broken') });
        if (s.status !== 'running') say.push({ text: T('say_stopped') });
        else if (s.access_override && s.source !== 'manual') say.push({ text: T('say_override') });
        say.forEach(function (line) { h += '<p class="g-say' + (line.bad ? ' bad' : '') + '">' + esc(line.text) + '</p>'; });
        h += '</div>';

        // the door whose checks are shown: the clicked one, or the chosen container's
        var fd = state.chk && state.doors[state.chk.door] ? state.doors[state.chk.door] : d;
        var c = fd.checks || {}, steps = '', asks = 0;
        var mark = function (key, base) { return base + (state.chk && state.chk.door === fd.id && state.chk.key === key ? ' on' : ''); };
        if (c.where) {
            asks++;
            steps += '<li class="' + mark('where', '') + '"><span class="g-q">' + esc(T('q_where')) + '</span><strong>' +
                esc(T(c.where.mode === 'only' ? 'step_where_only' : 'step_where_block')) + '</strong><div class="g-chips">' +
                c.where.countries.map(function (code) { return '<span class="g-chip" title="' + esc(code) + '">' + esc(country(code)) + '</span>'; }).join('') + '</div></li>';
        }
        if (c.who) {
            asks++;
            var methods = c.who.methods || [], title, text;
            if (!methods.length) { title = T('who_any'); text = T('who_any_say'); }
            else if (methods.length === 1 && methods[0].type === 'onetimepin') { title = T('who_pin'); text = T('who_pin_say'); }
            else {
                title = joinNames(methods.map(methodName));
                text = methods.length === 1 ? T('who_idp_say', { name: methodName(methods[0]) }) : T('who_idps_say');
            }
            steps += '<li class="' + mark('who', '') + '"><span class="g-q">' + esc(T('q_who')) + '</span><strong>' + esc(title) + '</strong><p>' + esc(text) + '</p></li>';
        }
        if (c.list) {
            asks++;
            var entries = (c.list.emails || []).map(function (e) { return e; })
                .concat((c.list.domains || []).map(function (dom) { return T('list_domain', { domain: dom }); }));
            var body;
            if (c.list.everyone) body = '<p>' + esc(T('list_everyone_say')) + '</p>';
            else if (!entries.length) body = '<p>' + esc(T('list_empty')) + '</p>';
            else {
                var shown = entries.slice(0, 14);
                body = '<div class="g-chips">' + shown.map(function (e) { return '<span class="g-chip" title="' + esc(e) + '">' + esc(e) + '</span>'; }).join('') +
                    (entries.length > shown.length ? '<span class="g-chip">' + esc(T('list_more', { n: entries.length - shown.length })) + '</span>' : '') + '</div>';
            }
            steps += '<li class="' + mark('list', 'wide') + '"><span class="g-q">' + esc(T('q_list')) + '</span>' + body + '</li>';
        }

        var also = [];
        if (fd.ip_bypass && fd.ip_bypass.length) also.push(T('also_ip', { ips: fd.ip_bypass.join(', ') }));
        if (fd.other_rules && fd.other_rules.length) also.push(T('also_other', { types: fd.other_rules.join(', ') }));
        if (fd.extra_policies) also.push(T('also_policies'));
        if (fd.kind === 'auth' && sessionText(fd.session)) also.push(T('also_session', { time: sessionText(fd.session) }));
        var behind = fd.services.map(function (id) { return state.byId[id] ? state.byId[id].tag : null; }).filter(Boolean);
        if (behind.length) also.unshift(TN('behind', behind.length, { names: joinNames(behind) }));

        if (asks || fd.id !== d.id || fd.kind === 'auth' || fd.kind === 'public') {
            h += '<div class="g-dr"><h3>' + esc(asks ? TN('door_asks', asks, { name: doorName(fd) }) : T('door_asks_nothing', { name: doorName(fd) })) + '</h3>';
            if (asks) h += '<ol class="g-steps">' + steps + '</ol>';
            also.forEach(function (text) { h += '<p class="g-also">' + esc(text) + '</p>'; });
            if (fd.kind === 'auth' || fd.kind === 'public') {
                h += '<div class="g-doorbar">';
                if (fd.editable) h += '<button type="button" class="g-btn quiet" data-act="edit" data-door="' + esc(fd.id) + '" data-fid="edit-door">' + esc(T('edit_door')) + '</button>';
                else if (fd.system) h += '<span class="g-also">' + esc(T('door_builtin')) + '</span>';
                else h += '<a class="g-lnk" href="' + esc(urls.policies) + '" data-fid="edit-door">' + esc(T('edit_in_policies')) + '</a>';
                h += '</div>';
            }
            h += '</div>';
        }
        el.dock.hidden = false;
        el.dock.innerHTML = h;
    }

    function renderAll() {
        renderLead();
        renderFlow();
        renderAside();
        renderDay();
        renderDock();
    }
    // Re-rendering replaces the buttons; put the keyboard focus back where it was.
    function keepFocus(render) {
        var active = document.activeElement;
        var fid = active && active !== el.find && root.contains(active) ? active.getAttribute('data-fid') : null;
        render();
        if (!fid) return;
        var all = root.querySelectorAll('[data-fid]');
        for (var i = 0; i < all.length; i++) {
            if (all[i].getAttribute('data-fid') === fid) { all[i].focus({ preventScroll: true }); break; }
        }
    }

    // ---------- sign-ins travelling through the gate ----------
    function sendDot(v) {
        var paths = state.paths[v.service];
        if (!paths || state.mode !== 'flow') return;
        var item = v.allowed ? paths.ok : (paths.no[v.reason] || paths.no[Object.keys(paths.no)[0]]);
        if (!item) return;
        var dot = document.createElement('i');
        dot.className = 'g-dot' + (v.allowed ? '' : ' no');
        dot.setAttribute('aria-hidden', 'true');
        dot.style.offsetPath = "path('" + item.d + "')";
        dot.style.animationDuration = Math.max(1.4, item.len / 240).toFixed(2) + 's';
        dot.addEventListener('animationend', function () { if (dot.parentNode) dot.parentNode.removeChild(dot); });
        el.flow.appendChild(dot);
    }
    function announce(model) {
        if (model.sign_ins.status !== 'ok') return;
        var recent = model.sign_ins.recent || [], fresh;
        if (state.seen === null) {
            state.seen = {};
            fresh = recent.slice(0, 5);
        } else {
            fresh = recent.filter(function (v) { return !state.seen[v.key]; }).slice(0, 8);
        }
        recent.forEach(function (v) { state.seen[v.key] = true; });
        if (reduceMotion) return;
        fresh.reverse().forEach(function (v, i) { window.setTimeout(function () { sendDot(v); }, 350 + i * 420); });
    }

    // ---------- talking to the server ----------
    function fetchLive() {
        if (state.fetching || state.busy) return;
        state.fetching = true;
        var tz = -new Date().getTimezoneOffset();
        // Lets the next page load sort the sign-ins into this time zone's hours from the start.
        document.cookie = 'df_tz=' + tz + '; path=/; max-age=31536000; SameSite=Lax';
        fetch(urls.overview + '?tz=' + encodeURIComponent(tz), { credentials: 'same-origin', headers: { Accept: 'application/json' } })
            .then(function (response) {
                var type = response.headers.get('content-type') || '';
                if (!response.ok || type.indexOf('json') === -1) throw new Error('overview unavailable');
                return response.json();
            })
            .then(function (model) {
                state.online = true;
                // a page that stays open outlives its first token
                if (model.csrf) csrf = model.csrf;
                setModel(model);
                keepFocus(renderAll);
                announce(model);
            })
            .catch(function () {
                state.online = false;
                renderLead();
            })
            .then(function () {
                state.fetching = false;
                state.lastFetch = Date.now();
            });
    }

    function changeDoor(service, option) {
        var lines = [option.id ? T('confirm_to_door', { address: service.address, door: option.name })
            : service.zone_default ? T('confirm_to_zone', { address: service.address, zone: service.zone })
            : T('confirm_to_open', { address: service.address })];
        if (service.source !== 'manual') lines.push(T('confirm_labels'));
        window.dfConfirm(lines.join('\n\n'), T('confirm_title', { name: service.tag })).then(function (yes) {
            if (!yes) return;
            state.busy = true;
            state.notice = null;
            keepFocus(function () { renderLead(); renderDock(); });
            fetch(urls.access, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRFToken': csrf },
                body: JSON.stringify({ rule_key: service.id, group_id: option.id })
            })
                .then(function (response) {
                    var type = response.headers.get('content-type') || '';
                    if (type.indexOf('json') === -1) return { success: false, error: response.status === 400 ? 'expired' : 'session' };
                    return response.json();
                })
                .catch(function () { return { success: false, error: 'network' }; })
                .then(function (result) {
                    if (result && result.success) {
                        // The rules table below holds its own copy of every rule; reload so both agree.
                        try {
                            sessionStorage.setItem('df.gate.after', JSON.stringify({ sel: service.id, y: window.scrollY, changed: !!result.changed }));
                        } catch (e) { /* the reload still shows the new state */ }
                        window.location.reload();
                        return;
                    }
                    var known = { cloudflare: 1, stopped: 1, empty_group: 1, session: 1, expired: 1, not_found: 1, unknown_group: 1, network: 1 };
                    var code = result && known[result.error] ? result.error : 'generic';
                    state.busy = false;
                    state.notice = { text: T('err_' + code), bad: true };
                    keepFocus(function () { renderLead(); renderDock(); });
                    fetchLive();
                });
        });
    }

    function openDoorEditor(door, email) {
        if (!door || door.group_ids.length !== 1) { window.location.href = urls.policies; return; }
        try {
            sessionStorage.setItem('df.policies.open', JSON.stringify({ group: door.group_ids[0], add_email: email || '', at: Date.now() }));
        } catch (e) { /* the page opens without the editor */ }
        window.location.href = urls.policies;
    }

    // ---------- events ----------
    root.addEventListener('click', function (event) {
        var target = event.target.closest ? event.target.closest('[data-act]') : null;
        if (!target || !root.contains(target)) return;
        var act = target.getAttribute('data-act');
        if (act === 'pick') {
            select(target.getAttribute('data-id'));
            state.chk = null;
            state.notice = null;
            keepFocus(renderAll);
        } else if (act === 'check') {
            state.chk = { door: target.getAttribute('data-door'), key: target.getAttribute('data-key') };
            keepFocus(function () { renderFlow(); renderDock(); });
        } else if (act === 'door') {
            var service = state.byId[state.sel];
            var groupId = target.getAttribute('data-group');
            var option = null;
            state.model.options.forEach(function (o) { if (o.id === groupId) option = o; });
            if (!service || !option || state.busy) return;
            if (option.empty) return;
            if (currentOption(state.doors[service.door]) === option.id && !service.unconfirmed) return;
            changeDoor(service, option);
        } else if (act === 'add') {
            openDoorEditor(state.doors[target.getAttribute('data-door')], target.getAttribute('data-email'));
        } else if (act === 'edit') {
            openDoorEditor(state.doors[target.getAttribute('data-door')], '');
        } else if (act === 'addrule') {
            var modal = document.getElementById('add_manual_rule_modal');
            if (modal && modal.showModal) modal.showModal();
        }
    });

    // one tooltip for all paths
    el.flow.addEventListener('pointermove', function (event) {
        var tip = el.flow.querySelector('[data-g="tip"]');
        if (!tip) return;
        var hit = event.target.closest ? event.target.closest('[data-tip]') : null;
        if (!hit) { tip.className = 'g-tip'; return; }
        var box = el.flow.getBoundingClientRect();
        tip.textContent = hit.getAttribute('data-tip');
        tip.className = 'g-tip on';
        var x = event.clientX - box.left, y = event.clientY - box.top;
        var w = tip.offsetWidth;
        tip.style.left = px(Math.max(8, Math.min(x - w / 2, box.width - w - 8)));
        tip.style.top = px(y + 16);
    });
    el.flow.addEventListener('pointerleave', function () {
        var tip = el.flow.querySelector('[data-g="tip"]');
        if (tip) tip.className = 'g-tip';
    });

    if (el.find) {
        var hint = root.querySelector('.g-find kbd');
        if (hint && /Mac|iPhone|iPad/.test(navigator.platform || '')) hint.textContent = '⌘K';
        el.find.addEventListener('input', function () {
            state.q = el.find.value;
            renderFlow();
        });
        document.addEventListener('keydown', function (event) {
            if ((event.ctrlKey || event.metaKey) && (event.key === 'k' || event.key === 'K')) {
                if (document.querySelector('dialog[open]')) return;
                event.preventDefault();
                el.find.focus();
                el.find.select();
            } else if (event.key === 'Escape' && document.activeElement === el.find && el.find.value) {
                el.find.value = '';
                state.q = '';
                renderFlow();
            }
        });
    }

    if (window.ResizeObserver) {
        new ResizeObserver(function () {
            if (state.model && el.scroll.clientWidth !== state.width) keepFocus(renderFlow);
        }).observe(el.scroll);
    } else {
        window.addEventListener('resize', function () { if (state.model) renderFlow(); });
    }

    // main.js announces every state change it hears on the event stream
    var soon = null;
    document.addEventListener('df:state-update', function () {
        window.clearTimeout(soon);
        soon = window.setTimeout(fetchLive, 600);
    });
    document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'visible' && Date.now() - state.lastFetch > 60000) fetchLive();
    });
    window.setInterval(function () {
        if (document.visibilityState === 'visible') fetchLive();
    }, 60000);

    if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(function () { if (state.model && state.mode === 'flow') keepFocus(renderFlow); });
    }

    // ---------- start ----------
    var initial = null;
    try { initial = JSON.parse(document.getElementById('gate-initial').textContent); } catch (e) { initial = null; }
    try {
        var after = JSON.parse(sessionStorage.getItem('df.gate.after') || 'null');
        if (after) {
            sessionStorage.removeItem('df.gate.after');
            state.sel = after.sel || null;
            if (after.changed && after.sel) state.notice = { changed: after.sel };
            if (typeof after.y === 'number') window.setTimeout(function () { window.scrollTo(0, after.y); }, 0);
        }
    } catch (e) { /* start without it */ }
    if (initial && initial.services) {
        setModel(initial);
        renderAll();
    }
    fetchLive();
})();
