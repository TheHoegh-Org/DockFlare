/*
 * The gate view on the dashboard.
 *
 * Draws what /ui/gate/overview returns: who signed in (left), the gate with one
 * lane per door and one frame per check (middle), the published containers
 * (right), the last 24 hours, and the chosen container with what its door asks.
 *
 * There are two ways in. From the internet (amber), and from the account's own
 * devices, the ones that run the Cloudflare One client (teal). Devices pass
 * doors that ask for a device check, and reach containers that are shared
 * privately and have no address on the internet at all.
 *
 * With the account inventory the picture holds the whole Cloudflare account:
 * addresses that were made at Cloudflare outside DockFlare (their tunnel, what
 * they lead to and the Access rules in front of them) and the private networks
 * the devices are carried to. Those are shown, and left as they are.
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
        policies: root.getAttribute('data-policies-url'),
        priv: root.getAttribute('data-private-url'),
        accDoor: root.getAttribute('data-account-door-url'),
        accList: root.getAttribute('data-account-list-url'),
        accUndo: root.getAttribute('data-account-undo-url')
    };
    var csrf = root.getAttribute('data-csrf') || '';
    var labelName = 'dockflare.enable=true';
    var reduceMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

    var state = {
        model: null, byId: {}, doors: {},
        sel: null,          // the chosen service
        pane: null,         // 'devices' or 'account' while the panel shows that instead of a service
        names: {},          // the name each door goes by in the picture
        want: null,         // a service to choose as soon as the model holds it
        allShare: false,    // the list of containers to share is shown in full
        chk: null,          // the check frame that was clicked: { door, key }
        q: '',              // the filter text
        busy: false,        // a door change is on its way to Cloudflare
        notice: null,       // { text, bad, undo: change id } or { changed: service id }
        edit: null,         // the list being changed: { service, rule, stamp, add: [], remove: [], scope, text, bad }
        seen: null,         // sign-ins already shown, by key
        paths: {},          // the drawn path of every service, for the travelling dots
        mode: 'flow', width: 0, online: true, fetching: false, again: false, lastFetch: 0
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
    // How long ago, as "seen 5 minutes ago", or with short as just "5 minutes".
    function ago(iso, short) {
        var ms = Date.now() - new Date(iso).getTime();
        if (!(ms >= 0)) return '';
        var minutes = Math.round(ms / 60000);
        if (minutes < 2) return short ? T('now') : T('dev_seen_now');
        var hours = Math.round(minutes / 60);
        var time = minutes < 90 ? TN('minutes', minutes) : hours < 48 ? TN('hours', hours) : TN('days', Math.round(hours / 24));
        return short ? time : T('dev_seen', { time: time });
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
        nameDoors(model);
        if (state.want && state.byId[state.want]) {
            select(state.want);
            state.pane = null;
            state.want = null;
        }
        if (!state.sel || !state.byId[state.sel]) state.sel = defaultSelection(model);
        if (state.chk && !state.doors[state.chk.door]) state.chk = null;
        if (state.pane === 'devices' && !model.warp) state.pane = null;
        if (state.pane === 'account' && !model.account) state.pane = null;
        checkEdit();
    }
    // ---------- what was made at Cloudflare, outside DockFlare ----------
    function acct() { return (state.model && state.model.account) || null; }
    // A list that is being changed is given up when its rules changed at Cloudflare meanwhile.
    function checkEdit() {
        var e = state.edit;
        if (!e) return;
        var s = state.byId[e.service], rule = s ? (s.rules || [])[e.rule] : null;
        if (s && rule && rule.people && control(s).stamp === e.stamp) return;
        state.edit = null;
        // What a change that was just sent has to say stays: it knows more than this does.
        if (!state.busy && !(state.notice && state.notice.keep)) state.notice = { text: T('ed_moved'), bad: true };
    }
    function isAccount(s) { return s.source === 'cloudflare' && s.kind === 'public'; }
    // A private network the account's devices are carried to.
    function isNetwork(s) { return s.kind === 'network'; }
    function madeAtCloudflare(d) { return !!d && d.source === 'cloudflare'; }
    // What the gate can do about an address that was made at Cloudflare.
    function control(s) {
        return (s && s.control) || { mode: '', why: 'unread', form: '', lists: false, stamp: '', shares: [] };
    }
    // The last change the gate made at Cloudflare, while it can still be taken back.
    function lastChange() { var a = acct(); return a && a.status === 'ok' ? a.change || null : null; }
    // The doors such an address can be moved behind: the other ones made at Cloudflare whose rules can be copied.
    function targetDoors(s) {
        return state.model.doors.filter(function (d) { return madeAtCloudflare(d) && d.copy && d.id !== s.door; });
    }
    function doorMark(d) {
        return fromDevices(d) ? 'dev' : d.kind === 'auth' ? 'auth' : (d.kind === 'open' || d.kind === 'public') ? 'open' : '';
    }
    // Who gets through a door, in one sentence. Empty where its rules do not boil down to one.
    function doorWho(d) {
        if (d.kind === 'public') return T('ctl_confirm_public');
        if (d.kind === 'networks') return T('ctl_confirm_networks');
        var list = (d.checks || {}).list;
        if (!list || d.varies || d.kind !== 'auth') return '';
        if (list.everyone) return T(fromDevices(d) ? 'ctl_confirm_devices' : 'ctl_confirm_everyone');
        var entries = listEntries(list), shown = entries.slice(0, 6);
        if (!entries.length) return '';
        return entries.length > shown.length ? T('ctl_confirm_who_more', { who: shown.join(', '), n: entries.length - shown.length })
            : TN('ctl_confirm_who', entries.length, { who: joinNames(shown) });
    }
    // One entry of a list the way it is written: an e-mail address, or @domain for everyone there.
    function whoOf(term) { return term.t === 'domain' ? '@' + term.v : term.v; }
    function isPerson(term) { return term.t === 'email' || term.t === 'domain'; }
    function whoText(who) { return who.charAt(0) === '@' ? T('list_domain', { domain: who.slice(1) }) : who; }
    function readPerson(text) {
        var v = String(text || '').trim().toLowerCase();
        if (!v || v.length > 254) return '';
        if (/^@[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/.test(v)) return v;
        if (/^[^@\s,;<>()"']+@[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/.test(v)) return v;
        return '';
    }
    function changeText(c) {
        var text;
        if (c.kind === 'door') {
            var d = c.door ? state.doors[c.door] : null;
            text = d ? T('chg_door', { address: c.address, door: doorName(d) }) : T('chg_door_unknown', { address: c.address });
            if (c.made) text += ' ' + T('chg_made');
        } else {
            var bits = [];
            if ((c.added || []).length) bits.push(T('chg_added', { who: joinNames(c.added.map(whoText)) }));
            if ((c.removed || []).length) bits.push(T('chg_removed', { who: joinNames(c.removed.map(whoText)) }));
            text = T('chg_list', { address: c.address, what: bits.join('; ') });
            if (c.rules > 1) text += ' ' + T('chg_rules', { n: c.rules });
        }
        if (c.partial) text += ' ' + T('chg_partial');
        return text;
    }
    function changeHtml(c, fid) {
        var minutes = Math.round((Date.now() - new Date(c.at).getTime()) / 60000);
        var when = !(minutes >= 0) ? '' : minutes < 2 ? T('chg_when_now') : T('chg_when', { time: ago(c.at, true) });
        // Something about it was changed at Cloudflare since: taking it back would undo that as well.
        if (c.stale) return '<p class="g-say g-chg"><span>' + esc((when ? when + ' ' : '') + changeText(c) + ' ' + T('chg_stale')) + '</span></p>';
        return '<p class="g-say g-chg"><span>' + esc((when ? when + ' ' : '') + changeText(c)) + '</span> ' +
            '<button type="button" class="g-lnk" data-act="acc-undo" data-change="' + esc(c.id) + '" data-fid="' + fid + '"' +
            (state.busy ? ' disabled' : '') + '>' + esc(T('undo')) + '</button></p>';
    }
    function listEntries(list) {
        return (list.emails || []).concat((list.domains || []).map(function (dom) { return T('list_domain', { domain: dom }); }));
    }
    // A door made at Cloudflare is named after what it asks, unless its makers gave every rule behind it one name.
    function describeDoor(d) {
        if (d.kind === 'custom') return T('door_unread');
        if (d.kind === 'public') return T('door_cf_public');
        if (d.kind === 'networks') return T('door_cf_networks');
        if (d.kind === 'closed') return T('door_cf_closed');
        var list = (d.checks || {}).list;
        if (!list || list.everyone) return T('door_cf_everyone');
        var entries = listEntries(list);
        if (entries.length === 1) return T('door_cf_only', { who: entries[0] });
        if (entries.length === 2) return joinNames(entries);
        return TN('list_n', entries.length);
    }
    function methodsLabel(d) {
        var who = (d.checks || {}).who, methods = who ? who.methods || [] : [];
        if (!who) return '';
        return !methods.length ? T('who_any') : methods.length === 1 ? methodName(methods[0]) : TN('who_methods', methods.length);
    }
    function nameDoors(model) {
        var made = model.doors.filter(madeAtCloudflare), names = {}, zone = {};
        // A door that only stands in front of addresses through one wildcard rule is the door for that whole domain.
        made.forEach(function (d) {
            var from = {};
            d.services.forEach(function (id) {
                var s = state.byId[id];
                from[s && s.app && s.app.wildcard ? s.app.address : ''] = true;
            });
            var only = Object.keys(from);
            if (only.length === 1 && only[0].indexOf('*.') === 0 && only[0].indexOf('/') === -1) zone[d.id] = only[0].slice(2);
        });
        var clash = function () {
            var count = {};
            made.forEach(function (d) { count[names[d.id]] = (count[names[d.id]] || 0) + 1; });
            return function (d) { return count[names[d.id]] > 1; };
        };
        // Without a name of its own, a door with one application behind it and a longer list goes by that application.
        var own = function (d) {
            var list = (d.checks || {}).list;
            return d.kind === 'auth' && (d.apps || []).length === 1 && list && !list.everyone && listEntries(list).length > 2
                ? T('door_cf_app', { app: d.apps[0] }) : describeDoor(d);
        };
        made.forEach(function (d) { names[d.id] = zone[d.id] ? T('door_zone', { zone: zone[d.id] }) : (d.name || own(d)); });
        // Two doors with one name: say what each asks, then how one signs in, then count them.
        var twice = clash();
        made.forEach(function (d) { if (twice(d) && d.name && !zone[d.id]) names[d.id] = describeDoor(d); });
        twice = clash();
        made.forEach(function (d) { if (twice(d) && methodsLabel(d)) names[d.id] += ' · ' + methodsLabel(d); });
        var seen = {};
        made.forEach(function (d) {
            var name = names[d.id];
            seen[name] = (seen[name] || 0) + 1;
            if (seen[name] > 1) names[d.id] = name + ' (' + seen[name] + ')';
        });
        state.names = names;
    }
    function targetText(target) {
        var m = /^http_status:(\d+)$/.exec(String(target || ''));
        return m ? T('target_status', { code: m[1] }) : String(target || '');
    }
    // What is wrong with an address that leads nowhere, in one line.
    function accountLine(s) {
        var v = s.via || {};
        if (s.state === 'down') return T('row_down', { tunnel: v.name });
        if (s.state === 'gone') return v.name ? T('row_gone_named', { tunnel: v.name }) : T('row_gone');
        if (s.state === 'no_rule') return T('row_no_rule', { tunnel: v.name });
        if (s.state === 'worker') return T('row_worker', { name: v.name });
        if (s.state === 'origin') return T('row_origin', { target: s.target });
        return (s.tunnel ? s.tunnel + ' · ' : '') + targetText(s.target);
    }
    // Things at Cloudflare that look wrong, each with the address it is about where there is one.
    function findings() {
        var a = acct(), out = [];
        if (!a) return out;
        state.model.services.forEach(function (s) {
            var v = s.via || {};
            if (isAccount(s) && s.status !== 'running') {
                out.push({
                    group: s.state, id: s.id, tag: s.tag,
                    text: s.state === 'down' ? T('find_down', { address: s.address, tunnel: v.name })
                        : s.state === 'gone' ? T(v.name ? 'find_gone_named' : 'find_gone', { address: s.address, tunnel: v.name })
                        : T('find_no_rule', { address: s.address, tunnel: v.name })
                });
            } else if (isNetwork(s) && s.status !== 'running') {
                out.push({ group: 'network', id: s.id, tag: s.tag, text: T('find_network_down', { network: s.address, via: s.route.via }) });
            }
        });
        (a.notes || []).forEach(function (n) {
            if (n.kind !== 'token_expired') return;
            var at = null;
            state.model.services.forEach(function (s) { if (!at && n.addresses.indexOf(s.address) !== -1) at = s; });
            out.push({ group: 'token', id: at ? at.id : null, tag: at ? at.tag : '', text: T('find_token', { token: n.token, addresses: joinNames(n.addresses) }) });
        });
        (a.outside || []).forEach(function (o) {
            if (o.apps.length) out.push({ group: 'outside', text: TN('find_outside_apps', o.apps.length, { name: o.name, apps: joinNames(o.apps.map(function (app) { return '“' + app + '”'; })) }) });
        });
        return out;
    }
    function leftovers() {
        var a = acct();
        return ((a && a.notes) || []).filter(function (n) { return n.kind !== 'token_expired'; }).map(function (n) {
            return T('find_' + ({ unused_rule: 1, no_dns: 1, app_without_name: 1 }[n.kind] ? n.kind : 'other'), { address: n.address, tunnel: n.tunnel, app: n.app });
        });
    }
    // ---------- the account's own devices ----------
    function warp() { return (state.model && state.model.warp) || null; }
    function isPrivate(s) { return s.kind === 'private'; }
    // A door whose visitors come from the account's own devices.
    function fromDevices(d) { return !!(d && d.checks && d.checks.device); }
    function devicesLabel() {
        var w = warp();
        return w && w.status === 'ok' && w.count ? TN('dev_n', w.count) : T('dev_yours');
    }
    function devicesLine(w) {
        if (w.status === 'ok') {
            if (!w.count) return T('dev_none');
            return w.team ? TN('dev_line_team', w.count, { team: w.team }) : TN('dev_line', w.count);
        }
        if (w.status === 'forbidden') return T('dev_forbidden');
        if (w.status === 'loading') return T('dev_loading');
        if (w.status === 'missing') return T('dev_none');
        return T('dev_error');
    }
    var DEVICE_KINDS = { mac: 'Mac', windows: 'Windows', linux: 'Linux', ios: 'iOS', android: 'Android', chromeos: 'ChromeOS' };
    function deviceName(device) { return device.name || DEVICE_KINDS[device.kind] || T('dev_unnamed'); }
    function withPort(host, ports) {
        if (!host || !ports || ports.length !== 1) return host || '';
        return (host.indexOf(':') !== -1 ? '[' + host + ']' : host) + ':' + ports[0];
    }
    // The private name where Cloudflare took one, else the address.
    function privateAddress(s) {
        var p = s.private;
        return withPort(p.host || p.ip, p.ports) || s.tag;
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
        if (madeAtCloudflare(d)) return state.names[d.id] || d.name || describeDoor(d);
        if (d.kind === 'open') return T('door_open');
        if (d.kind === 'zone') return T('door_zone', { zone: d.zone });
        if (d.kind === 'custom') return T('door_custom');
        if (d.kind === 'devices') return T('door_devices');
        return d.name;
    }
    function doorNote(d) {
        if (madeAtCloudflare(d)) {
            return d.kind === 'public' ? T('note_cf_public') : d.kind === 'closed' ? T('note_cf_closed') : d.kind === 'custom' ? T('note_unread') : '';
        }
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
        if (n.moved) {
            var ms = state.byId[n.moved], md = ms ? state.doors[ms.door] : null;
            if (!ms || !md) return '';
            return T('changed_door', { name: ms.tag, door: doorName(md) }) + (n.more ? ' ' + n.more : '');
        }
        if (!n.changed) return n.text;
        var s = state.byId[n.changed], d = s ? state.doors[s.door] : null;
        if (!s || !d) return '';
        return d.kind === 'open' ? T('changed_open', { name: s.tag }) : T('changed_door', { name: s.tag, door: doorName(d) });
    }
    function doorChecks(d) {
        var c = d.checks || {}, out = [];
        // The private way in has one check and no sign-in: the device is enrolled, with the client on.
        if (d.kind === 'devices') return [{ key: 'list', col: 2, q: T('q_device'), label: devicesLabel() }];
        if (c.where) {
            var codes = c.where.countries || [];
            var short = codes.length <= 2;
            out.push({
                key: 'where', col: 0, q: T('q_where'),
                label: c.where.mode === 'networks' ? TN('where_networks', (c.where.networks || []).length)
                    : c.where.mode === 'only'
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
            var label = c.list.everyone ? T('list_everyone') : TN('list_n', count);
            // With a device check the list frame says who it comes down to: your own devices.
            if (c.device) label = c.list.everyone ? devicesLabel() : TN('dev_and_list', count);
            out.push({ key: 'list', col: 2, q: T('q_list'), label: label });
        }
        return out;
    }
    function stopColumn(checks, reason) {
        var want = (reason === 'where' || reason === 'network') ? 'where' : (reason === 'list' || reason === 'device') ? 'list' : 'who';
        for (var i = 0; i < checks.length; i++) { if (checks[i].key === want) return checks[i].col; }
        return checks.length ? checks[0].col : 1;
    }
    function matches(s, q) {
        if (!q) return true;
        var hay = [s.tag, s.address, s.target, s.machine, s.tunnel, s.app ? s.app.name : '', doorName(state.doors[s.door])].join(' ').toLowerCase();
        return hay.indexOf(q) !== -1;
    }
    function tagHtml(s) {
        var kind = s.status !== 'running' ? 'stop' : (isPrivate(s) || isNetwork(s)) ? 'dev' : s.source === 'manual' ? 'quiet' : 'net';
        return '<span class="g-ctn ' + kind + (s.tag.length > 8 ? ' long' : '') + '" title="' + esc(s.tag) + '">' + esc(s.tag) + '</span>';
    }
    function rowLine(s) {
        if (isPrivate(s)) {
            var known = { active: 'row_private', waiting: 'row_private_waiting', closing: 'row_private_closing' };
            return T(known[s.private.state] || 'row_private_error');
        }
        if (isNetwork(s)) return T(s.status === 'running' ? 'row_network' : 'row_network_down', { via: s.route.via });
        if (isAccount(s)) return s.path && s.status === 'running' && s.app ? s.app.name : accountLine(s);
        if (s.status !== 'running') {
            var left = s.delete_at ? timeLeft(s.delete_at) : '';
            return left ? T('row_stopped_in', { time: left }) : T('row_stopped');
        }
        if (s.unconfirmed) return T('row_unconfirmed');
        return (s.machine ? s.machine + ' · ' : '') + s.target;
    }
    function rowHtml(s, style) {
        var cur = s.id === state.sel && !state.pane;
        var counted = s.counted && s.status === 'running';
        // A row is narrow: a private name goes without its port, which the panel shows.
        // A part of an address with a door of its own goes by its path; the tag says which address.
        var address = isPrivate(s) ? (s.private.host || privateAddress(s)) : (isAccount(s) && s.path) ? s.path : s.address;
        var bad = isPrivate(s) ? s.private.state === 'error'
            : (isAccount(s) || isNetwork(s)) ? s.status !== 'running' : s.unconfirmed && s.status === 'running';
        return '<div class="g-row' + (cur ? ' cur' : '') + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<button type="button" class="g-pick" data-act="pick" data-id="' + esc(s.id) + '" data-fid="pick:' + esc(s.id) + '"' +
            ' aria-pressed="' + cur + '" aria-label="' + esc(T('row_aria', { name: s.tag, address: isPrivate(s) ? address : s.address, door: doorName(state.doors[s.door]) })) + '"></button>' +
            tagHtml(s) +
            '<span class="g-ad" title="' + esc(isPrivate(s) ? privateAddress(s) : s.address + ' → ' + targetText(s.target)) + '"><b>' + esc(address) + '</b>' +
            '<small' + (bad ? ' class="bad"' : '') + '>' + esc(rowLine(s)) + '</small></span>' +
            '<span class="g-nn"' + (counted ? ' title="' + esc(T('count_title', { ok: s.allowed, no: s.denied })) + '"' : '') + '>' + (counted ? s.allowed : '') + '</span>' +
            '</div>';
    }
    function visitorHtml(v, fixedHeight) {
        var s = state.byId[v.service];
        if (!s) return null;
        var why = v.allowed ? '' : T('why_' + (v.reason || 'other'));
        var h = 48 + (why ? 18 : 0) + (v.can_add ? 24 : 0);
        var who = v.machine ? (v.who ? T('v_key', { name: v.who }) : T('v_key_unnamed')) : (v.who || T('someone'));
        var line = T(v.allowed ? 'v_in' : 'v_stop', { name: s.tag });
        var html = '<div class="g-vi' + (v.service === state.sel ? ' cur' : '') + '"' + (fixedHeight ? ' style="height:' + h + 'px"' : '') + '>' +
            '<button type="button" class="g-go" data-act="pick" data-id="' + esc(v.service) + '" data-fid="go:' + esc(v.key) + '"' +
            ' aria-label="' + esc(who + ', ' + fmtTime(v.at) + '. ' + line + (why ? '. ' + why : '')) + '"></button>' +
            '<i class="' + (v.allowed ? 'ok' : 'no') + '" aria-hidden="true">' + (v.allowed ? '✓' : '✕') + '</i>' +
            '<span class="g-vn">' + esc(who) + '</span><span class="g-vt">' + esc(fmtTime(v.at)) + '</span>' +
            '<span class="g-vl">' + esc(line) + '</span>' +
            (why ? '<span class="g-vw">' + esc(why) + '</span>' : '') +
            (v.can_add ? '<button type="button" class="g-lnk" data-act="add" data-door="' + esc(v.door) + '" data-service="' + esc(v.service) + '" data-email="' + esc(v.who) + '" data-fid="add:' + esc(v.key) + '">' + esc(T('let_in')) + '</button>' : '') +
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
            if (totals.limited) bits.push(T('lead_limited', { n: totals.limited }));
            if (totals.closed) bits.push(T('lead_closed', { n: totals.closed }));
            if (totals.unknown) bits.push(T('lead_unknown', { n: totals.unknown }));
            if (counting()) {
                bits.push(si.total ? TN('lead_signins', si.total, { ok: si.allowed, no: si.denied }) : T('lead_signins_none'));
            }
        }
        if (totals['private']) bits.push(TN('lead_private', totals['private']));
        if (totals.networks) bits.push(TN('lead_networks', totals.networks));
        html += '<p class="g-lead">' + esc(bits.join(' ')) + '</p>';

        // The whole account: what could not be read, and what looks wrong in it.
        var a = acct();
        if (a && a.status === 'loading') {
            html += '<p class="g-lead">' + esc(T('lead_account_loading')) + '</p>';
        } else if (a && (a.status === 'forbidden' || a.status === 'error' || a.status === 'missing')) {
            html += '<p class="g-warn" role="status"><i aria-hidden="true">!</i><span>' + esc(T(a.status === 'forbidden' ? 'warn_account_forbidden' : 'warn_account_error')) + '</span></p>';
        }
        var found = findings();
        if (found.length) {
            var groups = {}, order = [];
            found.forEach(function (f) { if (!groups[f.group]) { groups[f.group] = 0; order.push(f.group); } groups[f.group]++; });
            var sums = order.map(function (g) { return TN('sum_' + g, groups[g]); });
            html += '<p class="g-warn" role="status"><i aria-hidden="true">!</i><span>' +
                esc(found.length === 1 ? found[0].text : T('warn_account', { list: sums.join('; ') })) +
                ' <button type="button" class="g-lnk" data-act="account" data-fid="warn-account" aria-expanded="' + (state.pane === 'account') + '">' + esc(T('show_all')) + '</button></span></p>';
        }

        // A private way in that is not what it was asked to be: not open, or not closed yet.
        [['error', 'warn_private'], ['closing', 'warn_private_closing']].forEach(function (pair) {
            // Not said twice: the answer to a click that just said the same is still on the page.
            var failing = m.services.filter(function (s) {
                return isPrivate(s) && s.private.state === pair[0] && !(state.notice && state.notice.about === s.id);
            });
            if (!failing.length) return;
            html += '<p class="g-warn" role="status"><i aria-hidden="true">!</i><span>' + esc(T(pair[1], { name: failing[0].tag })) +
                ' <button type="button" class="g-lnk" data-act="pick" data-id="' + esc(failing[0].id) + '" data-fid="warn-' + pair[0] + '">' + esc(T('show', { name: failing[0].tag })) + '</button></span></p>';
        });
        var stopped = m.services.filter(function (s) { return s.status !== 'running' && !isPrivate(s) && !isAccount(s) && !isNetwork(s); });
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
            // Undo is only offered while this is still the last change that was made here.
            var last = lastChange(), undo = state.notice.undo && last && last.id === state.notice.undo && !last.stale;
            html += '<p class="' + (state.notice.bad ? 'g-warn' : 'g-note') + '" role="status" data-g="notice"><i aria-hidden="true">' + (state.notice.bad ? '!' : '✓') + '</i><span>' + esc(notice) +
                (undo ? ' <button type="button" class="g-lnk" data-act="acc-undo" data-change="' + esc(last.id) + '" data-fid="note-undo"' + (state.busy ? ' disabled' : '') + '>' + esc(T('undo')) + '</button>' : '') +
                '</span></p>';
        }
        el.lead.innerHTML = html;

        el.live.className = 'g-live' + (state.online ? '' : ' off');
        el.liveText.textContent = state.online ? T('live') : T('live_off');
    }

    // ---------- the picture ----------
    var RH = 54, GG = 14, GT = 12, GHEAD = 62, HEAD = 26;
    // With more rows than this the rows are drawn tighter.
    var ROOMY_ROWS = 16;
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
        // Doors fed from the account's own devices come last, level with their source.
        var ordered = m.doors.filter(function (d) { return !fromDevices(d); }).concat(m.doors.filter(fromDevices));
        ordered.forEach(function (door) {
            var mine = door.services.map(function (id) { return state.byId[id]; }).filter(function (s) { return s && matches(s, q); });
            if (!mine.length) return;
            var d = { door: door, rows: mine, checks: doorChecks(door), str: [], dev: fromDevices(door) };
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

    // The second source on the left: the account's own devices.
    function devicesBlock(w) {
        var rows = '', h = 50, shown = w.status === 'ok' ? w.devices.slice(0, 3) : [];
        shown.forEach(function (device) {
            rows += '<div class="g-dv"><span>' + esc(deviceName(device)) + '</span><small>' + esc(device.last_seen ? ago(device.last_seen, true) : '') + '</small></div>';
            h += 24;
        });
        if (w.status === 'ok' && w.count > shown.length) {
            rows += '<div class="g-dv"><small>' + esc(T('list_more', { n: w.count - shown.length })) + '</small></div>';
            h += 24;
        }
        rows += '<button type="button" class="g-lnk" data-act="devices" data-fid="devices" aria-expanded="' + (state.pane === 'devices') + '">' + esc(T('dev_open')) + '</button>';
        h += 36;
        return {
            h: h,
            html: '<div class="g-wh dev"><i aria-hidden="true"></i><span><b>' + esc(T('dev_title')) + '</b><small>' + esc(devicesLine(w)) + '</small></span></div>' + rows
        };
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
                esc(T('empty_body_a')) + ' <code>' + esc(labelName) + '</code> ' + esc(T('empty_body_b')) + '</p>' +
                (warp() && warp().status !== 'unconfigured'
                    ? '<p><button type="button" class="g-btn quiet" data-act="devices" data-fid="devices">' + esc(T('empty_devices')) + '</button></p>' : '') +
                '</div>';
            return;
        }
        var wide = W >= FLOW_MIN;
        var G = wide ? geometry(W) : null;
        var dense = wide && m.services.filter(function (s) { return matches(s, q); }).length > ROOMY_ROWS;
        RH = dense ? 44 : 54;
        el.flow.className = 'g-flow' + (dense ? ' dense' : '');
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

        // where the paths start: the internet, and below it the account's own devices
        var w = warp(), dev = w && w.status !== 'unconfigured' ? devicesBlock(w) : null;
        var fed = L.doors.filter(function (d) { return d.inH > 0; });
        var fedDev = dev ? fed.filter(function (d) { return d.dev; }) : [];
        var fedNet = dev ? fed.filter(function (d) { return !d.dev; }) : fed;
        var sumOf = function (list) { return list.reduce(function (a, d) { return a + d.inH; }, 0) + 2 * Math.max(0, list.length - 1); };
        var middleOf = function (list, fallback) { return list.length ? list.reduce(function (a, d) { return a + d.cy; }, 0) / list.length : fallback; };
        var fan = function (list, cy) {
            var oy = cy - sumOf(list) / 2;
            list.forEach(function (d) { d.str.forEach(function (t) { t.sy = oy; oy += t.h + 2; }); });
        };
        var total = sumOf(fedNet);
        var srcCy = middleOf(fedNet, 190);
        fan(fedNet, srcCy);

        // who knocks
        var avail = Math.max(L.gateEnd - 52 - (dev ? dev.h + 20 : 0), dev ? 200 : 300);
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
        // The devices stand below the internet, level with the lanes they feed where there is room.
        var devTop = 0, devCy = 0;
        if (dev) {
            devTop = Math.max(whoTop + whoH + 20, Math.min(middleOf(fedDev, L.gateEnd) - 25, L.gateEnd - dev.h));
            devCy = devTop + 25;
            fan(fedDev, devCy);
        }
        var anyDev = L.doors.some(function (d) { return d.dev; });
        var keysRoom = W < (anyDev ? 1400 : 1180) ? 78 : 52;
        var flowH = Math.max(L.gateEnd, whoTop + whoH, dev ? devTop + dev.h : 0) + keysRoom;

        h.push('<span class="g-cap" style="left:28px">' + esc(T('cap_outside')) + '</span>');
        var beyond = m.services.some(function (s) { return isAccount(s) || isNetwork(s); });
        h.push('<span class="g-cap" style="left:' + G.XC + 'px">' + esc(T(beyond ? 'cap_inside_all' : 'cap_inside')) + '</span>');
        if (counting()) h.push('<span class="g-cap" style="right:28px">' + esc(T('cap_count')) + '</span>');

        // Written in reading order, left to right, so the Tab key follows the picture.
        var line = counting() ? (si.total ? TN('internet_line', si.total) : T('internet_none')) : T('internet_plain');
        h.push('<div class="g-who" style="top:' + px(whoTop) + ';width:' + G.whoW + 'px">' +
            '<div class="g-wh"><i aria-hidden="true"></i><span><b>' + esc(T('internet')) + '</b><small>' + esc(line) + '</small></span></div>' + who + '</div>');
        if (dev) h.push('<div class="g-who dev" style="top:' + px(devTop) + ';width:' + G.whoW + 'px">' + dev.html + '</div>');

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

            // one path per container: from the internet or the devices, through its lane, to the container
            d.str.forEach(function (t) {
                var s = t.s, row = rowBy[s.id];
                var ys = t.sy + t.h / 2, yd = t.ly + t.h / 2;
                var start = 'M' + G.XS + ',' + num(ys) + ' ' + curve(G.XS, ys, G.GL, yd);
                var path, len, tip;
                if (t.ok) {
                    path = start + ' L' + G.GR + ',' + num(yd) + ' ' + curve(G.GR, yd, G.XC, row.cy);
                    len = arc(G.GL - G.XS, yd - ys) + G.GW + arc(G.XC - G.GR, row.cy - yd);
                    tip = !t.hollow ? TN('tip_in', t.n, { door: name, name: s.tag })
                        : T(isNetwork(s) ? 'tip_network' : door.kind === 'devices' ? 'tip_private' : door.kind === 'auth' ? 'tip_path'
                            : door.kind === 'open' || door.kind === 'public' ? 'tip_open' : door.kind === 'networks' ? 'tip_networks'
                            : door.kind === 'closed' ? 'tip_closed' : 'tip_unread', { door: name, name: s.tag });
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
                svg.push('<g class="g-path' + (d.dev && dev ? ' dev' : '') + (s.id === state.sel && !state.pane ? ' hot' : '') + '" data-act="pick" data-id="' + esc(s.id) + '" data-tip="' + esc(tip) + '">' +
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
        if (fedNet.length) {
            var nodeH = Math.max(total, 6);
            h.push('<span class="g-node" aria-hidden="true" style="left:' + (G.XS - 8) + 'px;top:' + px(srcCy - nodeH / 2) + ';height:' + px(nodeH) + '"></span>');
        }
        if (fedDev.length) {
            var devNodeH = Math.max(sumOf(fedDev), 6);
            h.push('<span class="g-node dev" aria-hidden="true" style="left:' + (G.XS - 8) + 'px;top:' + px(devCy - devNodeH / 2) + ';height:' + px(devNodeH) + '"></span>');
        }

        L.rows.forEach(function (r) { h.push(rowHtml(r.s, 'left:' + (G.XC - 12) + 'px;top:' + px(r.y))); });

        var keys = '';
        if (counting()) keys += '<span><i class="s" aria-hidden="true"></i>' + esc(T('key_counted')) + '</span>';
        keys += '<span><i class="h" aria-hidden="true"></i>' + esc(T('key_hollow')) + '</span>';
        if (anyDev && dev) keys += '<span><i class="v" aria-hidden="true"></i>' + esc(T('key_devices')) + '</span>';
        keys += '<span><i class="f" aria-hidden="true"></i>' + esc(T('key_check')) + '</span>';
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
        h.push('</section>');
        var w = warp();
        if (w && w.status !== 'unconfigured') {
            h.push('<section class="g-lwho g-ldev"><h3>' + esc(T('dev_title')) + '</h3><div class="g-msg">' + esc(devicesLine(w)) + '</div>' +
                '<button type="button" class="g-btn quiet" data-act="devices" data-fid="devices" aria-expanded="' + (state.pane === 'devices') + '">' + esc(T('dev_open')) + '</button></section>');
        }
        h.push('</div>');
        el.flow.style.height = '';
        el.flow.innerHTML = h.join('');
    }

    function renderAside() {
        var u = state.model.unshared, a = acct(), lines = [];
        if (u && u.total && state.model.services.length) {
            var names = joinNames(u.names), more = u.total - u.names.length;
            var text = more > 0 ? T('unshared_more', { names: u.names.join(', '), n: more }) : TN('unshared', u.total, { names: names });
            var w = warp(), share = w && w['private'].available
                ? ' <button type="button" class="g-lnk" data-act="devices" data-fid="aside-devices">' + esc(T('unshared_share')) + '</button>' : '';
            lines.push('<div><span class="g-ctn quiet" aria-hidden="true">' + u.total + '</span><span>' + esc(text) + share + '</span></div>');
        }
        if (a && a.status === 'ok' && a.tunnels.length) {
            var up = a.tunnels.filter(function (t) { return t.state === 'healthy' || t.state === 'degraded'; }).length;
            var bits = [TN('aside_tunnels', a.tunnels.length, { up: up })];
            if (a.outside.length) bits.push(TN('aside_outside', a.outside.length));
            lines.push('<div><span class="g-ctn quiet" aria-hidden="true">' + a.tunnels.length + '</span><span>' + esc(bits.join(' ')) +
                ' <button type="button" class="g-lnk" data-act="account" data-fid="aside-account" aria-expanded="' + (state.pane === 'account') + '">' + esc(T('aside_account_btn')) + '</button></span></div>');
        }
        el.aside.hidden = !lines.length;
        el.aside.innerHTML = lines.join('');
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
        if (state.pane === 'devices' && warp()) {
            el.dock.hidden = false;
            el.dock.innerHTML = devicesPane();
            return;
        }
        if (state.pane === 'account' && acct()) {
            el.dock.hidden = false;
            el.dock.innerHTML = accountPane();
            return;
        }
        if (!s) { el.dock.hidden = true; el.dock.innerHTML = ''; return; }
        var d = state.doors[s.door], current = currentOption(d);
        if (isPrivate(s)) {
            el.dock.hidden = false;
            el.dock.innerHTML = privateSide(s) + doorSide(d);
            return;
        }
        if (isNetwork(s)) {
            el.dock.hidden = false;
            el.dock.innerHTML = networkSide(s) + doorSide(d);
            return;
        }
        if (isAccount(s)) {
            el.dock.hidden = false;
            el.dock.innerHTML = accountSide(s, d) + doorSide(d, rulesHtml(s));
            return;
        }
        var locked = state.busy || s.status !== 'running';
        var h = '<div class="g-dl"><div class="g-dh">' + tagHtml(s) + '<h2>' + esc(s.tag) + '</h2>';
        if (s.status !== 'running') h += '<p class="g-status off"><i aria-hidden="true"></i>' + esc(T('dock_stopped')) + '</p>';
        else if (s.source === 'manual') h += '<p class="g-status manual"><i aria-hidden="true"></i>' + esc(T('dock_manual', { target: s.target })) + '</p>';
        else h += '<p class="g-status"><i aria-hidden="true"></i>' + esc(s.machine ? T('dock_running_on', { machine: s.machine, target: s.target }) : T('dock_running', { target: s.target })) + '</p>';
        h += '</div><p class="g-adr">' + esc(s.address) +
            (s.url ? '<a class="g-lnk" href="' + esc(s.url) + '" target="_blank" rel="noopener noreferrer" data-fid="open">' + esc(T('open_link')) + '</a>' : '') + '</p>';

        h += '<h3>' + esc(T('dock_who_can', { name: s.tag })) + '</h3><div class="g-seg" role="group" aria-label="' + esc(T('dock_who_can', { name: s.tag })) + '">';
        if (current === null) {
            h += '<button type="button" class="on" disabled aria-pressed="true"><i class="' + (fromDevices(d) ? 'dev' : d.kind === 'auth' ? 'auth' : d.kind === 'public' ? 'open' : '') + '" aria-hidden="true"></i><span>' + esc(doorName(d)) + '</span></button>';
        }
        m.options.forEach(function (o) {
            var on = current !== null && o.id === current;
            var name = o.id ? o.name : noDoorName(s, d);
            var off = (locked && !on) || (on && state.busy) || (o.empty && !on);
            var mark = !o.id ? (name === T('door_open') ? 'open' : '') : o.device ? 'dev' : o.kind === 'auth' ? 'auth' : 'open';
            h += '<button type="button" class="' + (on ? 'on' : '') + '" data-act="door" data-group="' + esc(o.id) + '" data-fid="opt:' + esc(o.id) + '" aria-pressed="' + on + '"' +
                (off ? ' disabled' : '') + ' title="' + esc(o.empty ? T('option_empty') : o['new'] ? T('option_devices_new') : name) + '">' +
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
        if (fromDevices(d)) say.push({ text: T('say_devices') });
        if (d.group_ids.length > 1 && d.kind !== 'broken') say.push({ text: T('say_multi') });
        if (d.missing_groups.length) say.push({ text: T('say_missing', { names: d.missing_groups.join(', ') }), bad: true });
        if (d.kind === 'broken') say.push({ text: T('say_broken') });
        if (s.status !== 'running') say.push({ text: T('say_stopped') });
        else if (s.access_override && s.source !== 'manual') say.push({ text: T('say_override') });
        say.forEach(function (line) { h += '<p class="g-say' + (line.bad ? ' bad' : '') + '">' + esc(line.text) + '</p>'; });
        h += '</div>';
        el.dock.hidden = false;
        el.dock.innerHTML = h + doorSide(d);
    }

    // What a door asks: the clicked door's checks, or those of the chosen container's door.
    function doorSide(d, more) {
        var h = '';
        var fd = state.chk && state.doors[state.chk.door] ? state.doors[state.chk.door] : d;
        // The rules of the chosen address belong under its own door, not under another one that was clicked.
        if (fd.id !== d.id) more = '';
        var c = fd.checks || {}, steps = '', asks = 0;
        var mark = function (key, base) { return base + (state.chk && state.chk.door === fd.id && state.chk.key === key ? ' on' : ''); };
        if (c.where) {
            asks++;
            var nets = c.where.networks || [], lands = c.where.countries || [];
            var chips = function (list, show) {
                return '<div class="g-chips">' + list.map(function (v) { return '<span class="g-chip" title="' + esc(v) + '">' + esc(show ? show(v) : v) + '</span>'; }).join('') + '</div>';
            };
            steps += '<li class="' + mark('where', nets.length > 2 ? 'wide' : '') + '"><span class="g-q">' + esc(T('q_where')) + '</span>' +
                (lands.length ? '<strong>' + esc(T(c.where.mode === 'only' ? 'step_where_only' : 'step_where_block')) + '</strong>' + chips(lands, country) : '') +
                (nets.length ? '<strong>' + esc(T(lands.length ? 'step_where_networks_too' : 'step_where_networks')) + '</strong>' + chips(nets) : '') + '</li>';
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
        // Where everyone who signs in passes and a device check follows, the device check is the list.
        if (c.list && !(c.device && c.list.everyone)) {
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
        if (c.device) {
            asks++;
            var kind = { gateway: 'gateway', enrolled: 'enrolled', warp: 'warp', other: 'other' }[c.device.kind] || 'unknown';
            var checkSay = kind === 'other' && (c.device.names || []).length
                ? T('dev_check_named_say', { names: c.device.names.join(', ') }) : T('dev_check_' + kind + '_say');
            steps += '<li class="' + mark('list', 'wide') + '"><span class="g-q">' + esc(T('q_device')) + '</span><strong>' +
                esc(T('dev_check_' + (kind === 'unknown' ? 'other' : kind))) + '</strong><p>' + esc(checkSay) + '</p>' + deviceChips() + '</li>';
        }

        var also = [];
        if (fd.ip_bypass && fd.ip_bypass.length) also.push(T('also_ip', { ips: fd.ip_bypass.join(', ') }));
        if (fd.other_rules && fd.other_rules.length) also.push(T('also_other', { types: fd.other_rules.join(', ') }));
        if (fd.extra_policies) also.push(T('also_policies'));
        if (fd.varies) also.push(T('also_varies'));
        if (fd.kind === 'auth' && sessionText(fd.session)) also.push(T('also_session', { time: sessionText(fd.session) }));
        var behind = fd.services.map(function (id) { return state.byId[id] ? state.byId[id].tag : null; })
            .filter(function (name, i, all) { return name && all.indexOf(name) === i; });
        if (behind.length) also.unshift(TN('behind', behind.length, { names: joinNames(behind) }));

        if (asks || more || fd.id !== d.id || fd.kind === 'auth' || fd.kind === 'public') {
            var title = fd.kind === 'closed' ? T('door_closed_title', { name: doorName(fd) })
                : asks ? TN('door_asks', asks, { name: doorName(fd) }) : T('door_asks_nothing', { name: doorName(fd) });
            h += '<div class="g-dr"><h3>' + esc(title) + '</h3>';
            if (asks) h += '<ol class="g-steps">' + steps + '</ol>';
            also.forEach(function (text) { h += '<p class="g-also">' + esc(text) + '</p>'; });
            if (madeAtCloudflare(fd)) {
                if (fd.kind !== 'custom') h += '<p class="g-also">' + esc(T(more ? 'door_cf_made_here' : 'door_cf_made')) + '</p>';
            } else if (fd.kind === 'auth' || fd.kind === 'public') {
                h += '<div class="g-doorbar">';
                if (fd.editable) h += '<button type="button" class="g-btn quiet" data-act="edit" data-door="' + esc(fd.id) + '" data-fid="edit-door">' + esc(T('edit_door')) + '</button>';
                else if (fd.system) h += '<span class="g-also">' + esc(T('door_builtin')) + '</span>';
                else h += '<a class="g-lnk" href="' + esc(urls.policies) + '" data-fid="edit-door">' + esc(T('edit_in_policies')) + '</a>';
                h += '</div>';
            }
            h += (more || '') + '</div>';
        }
        return h;
    }

    // ---------- an address that was made at Cloudflare ----------
    // One side of a rule in words: who it names, what it requires, who it leaves out.
    function termText(term) {
        var v = term.v;
        if (term.t === 'email') return v;
        if (term.t === 'domain') return T('list_domain', { domain: v });
        if (term.t === 'everyone') return T('term_everyone');
        if (term.t === 'pin') return T('term_pin');
        if (term.t === 'method') return v ? T('term_method', { v: v }) : T('term_method_any');
        if (term.t === 'country') return T('term_from', { v: country(v) });
        if (term.t === 'network') return T('term_from', { v: v });
        if (term.t === 'device') return v ? T('term_device', { v: v }) : T('term_device_unnamed');
        if (term.t === 'token') return v ? T('term_token', { v: v }) : T('term_token_unnamed');
        if (term.t === 'any_token') return T('term_any_token');
        return T('term_other', { v: v });
    }
    function rulesHtml(s) {
        var rules = s.rules || [];
        if (!rules.length) return '';
        var known = { allow: 1, bypass: 1, deny: 1, non_identity: 1 };
        var e = state.edit && state.edit.service === s.id ? state.edit : null;
        var h = '<h3 class="g-rh">' + esc(TN('rules_title', rules.length, { name: s.app ? s.app.name : s.address })) + '</h3><ol class="g-rules">';
        rules.forEach(function (rule) {
            var open = e && e.rule === rule.i;
            var any = function (terms) { return terms.map(termText).join(' ' + T('rule_or') + ' '); };
            var all = function (terms) { return terms.map(termText).join(' ' + T('rule_and') + ' '); };
            var line = rule.include.length ? any(rule.include) : T('rule_nobody');
            if (rule.require.length) line += ', ' + T('rule_require') + ' ' + all(rule.require);
            if (rule.exclude.length) line += ', ' + T('rule_exclude') + ' ' + any(rule.exclude);
            h += '<li class="' + (known[rule.decision] ? rule.decision : 'other') + '"><b>' + esc(T('rule_' + (known[rule.decision] ? rule.decision : 'other'))) + '</b>' +
                '<span>' + esc(line) + '</span>' +
                (rule.name ? '<small>' + esc(rule.name) + (rule.shared ? ' · ' + esc(T('rule_shared')) : '') + '</small>' : '') +
                (rule.kept ? '<small data-g="kept">' + esc(T('rule_kept', { group: rule.kept })) + '</small>' : '') +
                (open ? editorHtml(s, rule, e)
                    : rule.people ? '<button type="button" class="g-lnk g-edit" data-act="acc-edit" data-rule="' + rule.i + '" data-fid="edit:' + rule.i + '"' +
                        (state.busy ? ' disabled' : '') + '>' + esc(T('ed_open')) + '</button>' : '') +
                '</li>';
        });
        return h + '</ol>';
    }
    // Who else a change of this rule reaches: said in the editor, and once more before it is sent.
    function reachNotes(s, rule) {
        var notes = [], c = control(s);
        if (rule.shared && rule.used > 1) notes.push(T('ed_shared', { n: rule.used }));
        else if (!rule.shared && s.app && s.app.wildcard) notes.push(T('ed_wild', { address: s.app.address }));
        else if (!rule.shared && c.shares.length) notes.push(TN('ed_shares', c.shares.length, { names: joinNames(c.shares) }));
        return notes;
    }
    // The list of one rule, open for changes. Nothing is sent before "Save the list".
    function editorHtml(s, rule, e) {
        var d = state.doors[s.door], off = state.busy ? ' disabled' : '';
        var people = rule.include.filter(isPerson).map(whoOf);
        var others = rule.include.filter(function (term) { return !isPerson(term); });
        var h = '<div class="g-ed" role="group" aria-label="' + esc(rule.name ? T('ed_title', { name: rule.name }) : T('ed_title_unnamed')) + '"><div class="g-chips">';
        people.forEach(function (who) {
            var gone = e.remove.indexOf(who) !== -1;
            h += '<span class="g-chip g-pc' + (gone ? ' gone' : '') + '" title="' + esc(who) + '"><span>' + esc(whoText(who)) + '</span>' +
                (gone ? '<small>' + esc(T('ed_gone')) + '</small>' : '') +
                '<button type="button" data-act="' + (gone ? 'acc-keep' : 'acc-drop') + '" data-who="' + esc(who) + '" data-fid="pc:' + esc(who) + '"' + off +
                ' aria-label="' + esc(T(gone ? 'ed_keep' : 'ed_drop', { who: whoText(who) })) + '">' + (gone ? '↺' : '×') + '</button></span>';
        });
        e.add.forEach(function (who) {
            h += '<span class="g-chip g-pc new" title="' + esc(who) + '"><span>' + esc(whoText(who)) + '</span><small>' + esc(T('ed_new')) + '</small>' +
                '<button type="button" data-act="acc-unadd" data-who="' + esc(who) + '" data-fid="pc:' + esc(who) + '"' + off +
                ' aria-label="' + esc(T('ed_unadd', { who: whoText(who) })) + '">×</button></span>';
        });
        h += '</div>';
        if (others.length) h += '<p class="g-also">' + esc(T('ed_others', { terms: others.map(termText).join(' ' + T('rule_or') + ' ') })) + '</p>';
        h += '<div class="g-edin"><input type="text" data-g="who" data-fid="ed-who" value="' + esc(e.text) + '" inputmode="email" autocomplete="off" autocapitalize="none"' +
            ' autocorrect="off" spellcheck="false" maxlength="600" placeholder="' + esc(T('ed_input')) + '" aria-label="' + esc(T('ed_input_label')) + '"' + off + '>' +
            '<button type="button" class="g-btn quiet" data-act="acc-plus" data-fid="ed-plus"' + off + '>' + esc(T('ed_add')) + '</button></div>';
        if (e.bad) h += '<p class="g-say bad" role="alert">' + esc(e.bad) + '</p>';
        if (rule.twins > 0) {
            var pick = function (value, text) {
                return '<label><input type="radio" name="g-scope" value="' + value + '" data-fid="scope:' + value + '"' + (e.scope === value ? ' checked' : '') + off + '>' +
                    '<span>' + esc(text) + '</span></label>';
            };
            h += '<fieldset class="g-scope"><legend>' + esc(T('ed_scope')) + '</legend>' + pick('address', T('ed_scope_address')) +
                pick('door', TN('ed_scope_door', rule.twins, { door: doorName(d) })) +
                (rule.twins_out > 0 ? '<p class="g-also" data-g="reach">' + esc(TN('ed_out', rule.twins_out)) + '</p>' : '') + '</fieldset>';
        }
        reachNotes(s, rule).forEach(function (text) { h += '<p class="g-also">' + esc(text) + '</p>'; });
        // A rule has to name someone: the last one stays.
        var left = people.length - e.remove.length + e.add.length + others.length;
        if (!left) h += '<p class="g-say bad">' + esc(T('ed_last')) + '</p>';
        var changed = e.add.length || e.remove.length || e.text.trim();
        return h + '<div class="g-doorbar"><button type="button" class="g-btn" data-act="acc-save" data-fid="ed-save"' + (state.busy || !changed || !left ? ' disabled' : '') + '>' +
            esc(T('ed_save')) + '</button><button type="button" class="g-btn quiet" data-act="acc-cancel" data-fid="ed-cancel"' + off + '>' + esc(T('ed_cancel')) + '</button></div></div>';
    }
    function tunnelFact(v) {
        if (v.kind === 'worker') return T('fact_worker', { name: v.name });
        if (v.kind === 'origin') return T('fact_origin', { target: v.name });
        if (v.state === 'deleted') return v.name ? T('fact_tunnel_gone_named', { name: v.name }) : T('fact_tunnel_gone');
        var up = v.state === 'healthy' || v.state === 'degraded';
        var bits = [v.name];
        if (up) {
            bits.push(TN('tun_conns', v.connections) + (v.colos && v.colos.length ? ' (' + v.colos.join(', ').toUpperCase() + ')' : ''));
        } else {
            bits.push(T('tun_state_' + ({ down: 1, inactive: 1 }[v.state] ? v.state : 'down')));
            if (v.state !== 'inactive' && v.last_seen && ago(v.last_seen, true)) bits.push(T('tun_last', { time: ago(v.last_seen, true) }));
        }
        if (v.versions && v.versions.length) bits.push('cloudflared ' + v.versions.join(', '));
        return bits.join(' · ');
    }
    function accountSide(s, d) {
        var v = s.via || {}, ok = s.status === 'running';
        var status = s.state === 'down' ? T('acc_down', { tunnel: v.name })
            : s.state === 'gone' ? T('acc_gone')
            : s.state === 'no_rule' ? T('acc_no_rule', { tunnel: v.name })
            : s.state === 'worker' ? T('acc_worker', { name: v.name })
            : s.state === 'origin' ? T('acc_origin', { target: s.target })
            : T('acc_ok', { tunnel: v.name });
        var h = '<div class="g-dl"><div class="g-dh">' + tagHtml(s) + '<h2>' + esc(s.tag) + '</h2>' +
            '<p class="g-status' + (ok ? '' : ' off') + '"><i aria-hidden="true"></i>' + esc(status) + '</p></div>';
        h += '<p class="g-adr">' + esc(s.address) +
            (s.url ? '<a class="g-lnk" href="' + esc(s.url) + '" target="_blank" rel="noopener noreferrer" data-fid="open">' + esc(T('open_link')) + '</a>' : '') + '</p>';

        var facts = [];
        if (s.target && s.state !== 'worker' && s.state !== 'origin') facts.push([T('fact_leads'), targetText(s.target)]);
        if (v.kind) facts.push([T(v.kind === 'tunnel' ? 'fact_tunnel' : 'fact_via'), tunnelFact(v)]);
        facts.push([T('fact_app'), s.app ? s.app.name + (s.app.wildcard ? ' (' + s.app.address + ')' : '') : T('fact_app_none')]);
        h += '<dl class="g-facts">' + facts.map(function (f) { return '<div><dt>' + esc(f[0]) + '</dt><dd>' + esc(f[1]) + '</dd></div>'; }).join('') + '</dl>';

        var c = control(s), targets = c.mode ? targetDoors(s) : [], linkedOnly = false;
        var title = T('dock_who_can', { name: s.tag });
        h += '<h3>' + esc(title) + '</h3><div class="g-seg" role="group" aria-label="' + esc(title) + '">' +
            '<button type="button" class="on" disabled aria-pressed="true"><i class="' + doorMark(d) + '" aria-hidden="true"></i><span>' + esc(doorName(d)) + '</span></button>';
        targets.forEach(function (t) {
            // An application whose rules are links to shared ones only takes a door that is made of shared rules.
            var linked = c.form === 'reusable' && t.copy !== 'reusable';
            if (linked) linkedOnly = true;
            h += '<button type="button" data-act="acc-door" data-door="' + esc(t.id) + '" data-fid="to:' + esc(t.id) + '" aria-pressed="false"' +
                (state.busy || linked ? ' disabled' : '') + ' title="' + esc(linked ? T('ctl_shared_only') : describeDoor(t)) + '">' +
                '<i class="' + doorMark(t) + '" aria-hidden="true"></i><span>' + esc(doorName(t)) + '</span></button>';
        });
        h += '</div>';

        var say = [];
        if (state.busy) say.push({ text: T('ctl_asking') });
        if (s.state === 'down') say.push({ text: T('say_cf_down'), bad: true });
        else if (s.state === 'gone') say.push({ text: T('say_cf_gone'), bad: true });
        else if (s.state === 'no_rule') say.push({ text: T('say_cf_no_rule'), bad: true });
        if (s.partial) say.push({ text: T('say_partial') });
        if (d.kind === 'open') say.push({ text: T('say_open') });
        else if (d.kind === 'public') say.push({ text: T('say_public') });
        else if (d.kind === 'networks') say.push({ text: T('say_networks') });
        else if (d.kind === 'closed') say.push({ text: T('say_closed') });
        else if (d.kind === 'custom') say.push({ text: T('say_unread'), bad: true });
        if (fromDevices(d)) say.push({ text: T('say_devices') });
        if (s.app && s.app.wildcard) say.push({ text: T('say_cf_wildcard', { address: s.app.address }) });
        (s.machines || []).forEach(function (key) {
            if (!key.known) say.push({ text: T('say_key_unknown'), bad: true });
            else if (key.expired) say.push({ text: T('say_key_expired', { name: key.name, time: ago(key.expires_at, true) }), bad: true });
            else say.push({ text: T('say_key', { name: key.name }) });
        });
        if (s.any_token) say.push({ text: T('say_key_any') });
        if (s.guarded && d.kind !== 'open') say.push({ text: T('say_guarded') });
        if (d.kind === 'auth' && sessionText(s.session)) say.push({ text: T('also_session', { time: sessionText(s.session) }) });
        if (!c.mode) say.push({ text: fixedText(c.why, s) });
        else if (!targets.length) say.push({ text: T('ctl_alone') });
        else if (c.mode === 'new') say.push({ text: T('ctl_new', { host: s.hostname }) });
        else {
            say.push({ text: T('ctl_own', { app: s.app ? s.app.name : s.address }) });
            if (c.shares.length) say.push({ text: TN('ctl_shares', c.shares.length, { names: joinNames(c.shares) }) });
            if (linkedOnly) say.push({ text: T('ctl_shared_only') });
        }
        say.forEach(function (line) { h += '<p class="g-say' + (line.bad ? ' bad' : '') + '">' + esc(line.text) + '</p>'; });
        var last = lastChange();
        if (last && last.service === s.id) h += changeHtml(last, 'undo-here');

        if (s.paths && s.paths.length) {
            h += '<h3>' + esc(T('paths_title')) + '</h3><ul class="g-reach">' + s.paths.map(function (part) {
                var child = state.byId[part.id];
                if (!child) return '';
                return '<li><button type="button" data-act="pick" data-id="' + esc(part.id) + '" data-fid="path:' + esc(part.id) + '">' +
                    '<span><b>' + esc(part.path) + '</b><small>' + esc(doorName(state.doors[part.door])) +
                    (child.app ? ' · ' + esc(child.app.name) : '') + '</small></span></button></li>';
            }).join('') + '</ul>';
        }
        return h + '</div>';
    }

    // ---------- a private network the devices are carried to ----------
    function networkSide(s) {
        var r = s.route, w = warp(), on = s.status === 'running';
        var h = '<div class="g-dl"><div class="g-dh">' + tagHtml(s) + '<h2>' + esc(s.tag) + '</h2>' +
            '<p class="g-status' + (on ? ' dev' : ' off') + '"><i aria-hidden="true"></i>' +
            esc(T(on ? 'net_status_on' : r.routing_off ? 'net_status_routing_off' : 'net_status_off', { via: r.via })) + '</p></div>';
        h += '<p class="g-adr"><code>' + esc(r.network) + '</code></p>';
        var title = T('dock_who_can', { name: s.tag });
        h += '<h3>' + esc(title) + '</h3><div class="g-seg" role="group" aria-label="' + esc(title) + '">' +
            '<button type="button" class="on" disabled aria-pressed="true"><i class="dev" aria-hidden="true"></i><span>' + esc(T('opt_devices')) + '</span></button></div>';
        var say = [{ text: T('say_network') }];
        say.push({ text: T(r.via_kind === 'warp_connector' ? 'say_network_connector' : 'say_network_tunnel', { via: r.via }) });
        if (!on) say.push({ text: T(r.routing_off ? 'say_network_routing_off' : 'say_network_down', { via: r.via }), bad: true });
        say.push({ text: T('say_cf') });
        say.forEach(function (line) { h += '<p class="g-say' + (line.bad ? ' bad' : '') + '">' + esc(line.text) + '</p>'; });
        if (w) h += needsHtml(w, false, r);
        return h + '</div>';
    }

    // ---------- the whole account: tunnels, and what looks wrong ----------
    function accountPane() {
        var a = acct(), m = state.model, back = state.byId[state.sel];
        var up = a.tunnels.filter(function (t) { return t.state === 'healthy' || t.state === 'degraded'; }).length;
        var h = '<div class="g-dl"><div class="g-dh"><span class="g-ctn quiet" aria-hidden="true">' + a.tunnels.length + '</span>' +
            '<h2 tabindex="-1" data-fid="pane-title">' + esc(T('acc_title')) + '</h2>' +
            '<p class="g-status' + (up === a.tunnels.length ? '' : ' off') + '"><i aria-hidden="true"></i>' + esc(TN('acc_line', a.tunnels.length, { up: up })) + '</p></div>';
        h += '<p class="g-say">' + esc(T('acc_about')) + '</p>';

        var last = lastChange();
        if (last) h += '<h3>' + esc(T('chg_title')) + '</h3>' + changeHtml(last, 'undo-pane');

        var found = findings();
        h += '<h3>' + esc(T('acc_look_title')) + '</h3>';
        if (!found.length) h += '<p class="g-also first">' + esc(T('acc_look_none')) + '</p>';
        else {
            h += '<ul class="g-finds">' + found.map(function (f, i) {
                return '<li><i aria-hidden="true">!</i><span>' + esc(f.text) +
                    (f.id && state.byId[f.id] ? ' <button type="button" class="g-lnk" data-act="pick" data-id="' + esc(f.id) + '" data-fid="find:' + i + '">' + esc(T('show', { name: f.tag })) + '</button>' : '') +
                    '</span></li>';
            }).join('') + '</ul>';
        }
        if (a.outside.length) {
            h += '<h3>' + esc(T('acc_outside_title')) + '</h3><p class="g-also first">' + esc(T('acc_outside_say')) + '</p>' +
                '<ul class="g-devs">' + a.outside.map(function (o) {
                    return '<li><b>' + esc(o.name) + '</b><small>' + esc(o.to) + '</small></li>';
                }).join('') + '</ul>';
        }
        var left = leftovers();
        if (left.length) {
            h += '<h3>' + esc(T('acc_left_title')) + '</h3><ul class="g-finds quiet">' + left.map(function (text) {
                return '<li><i aria-hidden="true">·</i><span>' + esc(text) + '</span></li>';
            }).join('') + '</ul>';
        }
        var unread = Object.keys(a.parts || {}).filter(function (part) { return a.parts[part] !== 'ok' && part !== 'deleted'; });
        if (unread.length) {
            var known = { tunnels: 1, connectors: 1, zones: 1, dns: 1, workers: 1, apps: 1, tokens: 1, idps: 1, routes: 1, profiles: 1 };
            h += '<h3>' + esc(T('acc_unread_title')) + '</h3><p class="g-say first">' + esc(T('acc_unread', {
                parts: joinNames(unread.map(function (part) { return known[part] ? T('part_' + part) : part; }))
            })) + '</p>';
        }
        if (a.truncated) h += '<p class="g-also">' + esc(T('acc_truncated')) + '</p>';
        if (back) {
            h += '<div class="g-doorbar"><button type="button" class="g-btn quiet" data-act="pick" data-id="' + esc(back.id) + '" data-fid="pane-back">' + esc(T('dev_back', { name: back.tag })) + '</button></div>';
        }
        h += '</div><div class="g-dr"><h3>' + esc(T('acc_tunnels_title')) + '</h3>';
        if (!a.tunnels.length) h += '<p class="g-also first">' + esc(T('acc_tunnels_none')) + '</p>';
        else {
            h += '<ul class="g-tuns">' + a.tunnels.map(function (t) {
                var good = t.state === 'healthy' || t.state === 'degraded';
                var facts = [T('tun_state_' + ({ healthy: 1, degraded: 1, down: 1, inactive: 1 }[t.state] ? t.state : 'down'))];
                if (t.kind === 'warp_connector') facts.push(T('tun_connector'));
                if (t.addresses) facts.push(TN('tun_addresses', t.addresses));
                if (t.routes) facts.push(TN('tun_routes', t.routes));
                if (!t.addresses && !t.routes) facts.push(T('tun_nothing'));
                if (t.versions.length) facts.push(t.versions.join(', '));
                if (!good && t.state !== 'inactive' && t.last_seen && ago(t.last_seen, true)) facts.push(T('tun_last', { time: ago(t.last_seen, true) }));
                return '<li class="' + (good ? 'up' : t.state === 'inactive' ? 'idle' : 'down') + '"><i aria-hidden="true"></i><b>' + esc(t.name) + '</b><small>' + esc(facts.join(' · ')) + '</small></li>';
            }).join('') + '</ul>';
        }
        return h + '</div>';
    }

    function deviceChips() {
        var w = warp();
        if (!w || w.status !== 'ok' || !w.devices.length) return '';
        var shown = w.devices.slice(0, 8);
        return '<div class="g-chips">' + shown.map(function (device) {
            var facts = [deviceName(device), DEVICE_KINDS[device.kind] || '', device.user, device.last_seen ? ago(device.last_seen) : ''].filter(Boolean).join(' · ');
            return '<span class="g-chip dev" title="' + esc(facts) + '"><i aria-hidden="true"></i>' + esc(deviceName(device)) + '</span>';
        }).join('') + (w.count > shown.length ? '<span class="g-chip">' + esc(T('list_more', { n: w.count - shown.length })) + '</span>' : '') + '</div>';
    }

    // What has to be in place before a device reaches anything private, and how much of it can be seen from here.
    function needsHtml(w, named, route) {
        var items = [], team = w.team ? ' ' + T('need_team', { team: w.team }) : '';
        if (w.status === 'ok') {
            items.push({ state: w.count ? 'ok' : 'todo', title: T('need_client'), text: (w.count ? TN('need_client_ok', w.count) : T('need_client_none')) + team });
        } else {
            items.push({ state: 'unknown', title: T('need_client'), text: T(w.status === 'forbidden' ? 'need_client_unknown' : 'need_client_error') + team });
        }
        var p = w.proxy;
        items.push({
            state: !p ? 'unknown' : p.tcp ? 'ok' : 'todo', title: T('need_proxy'),
            text: !p ? T('need_unknown') : !p.tcp ? T('need_proxy_off') : p.udp ? T('need_proxy_ok') : T('need_proxy_tcp')
        });
        var sp = route ? null : w.split;
        (route ? route.profiles : []).forEach(function (pr) {
            var name = pr.name || T('profile_default');
            var item = { title: pr['default'] && pr.name ? T('profile_is_default', { name: name }) : name };
            if (pr.shadowed) { item.state = 'unknown'; item.text = T('profile_shadowed'); }
            else if (pr.state === 'ok') { item.state = 'ok'; item.text = T('profile_ok', { subnet: route.network }); }
            else if (pr.state === 'off') { item.state = 'todo'; item.text = T('profile_off'); }
            else if (pr.state !== 'change') { item.state = 'unknown'; item.text = T('profile_unknown'); }
            else if (pr.mode === 'include') { item.state = 'todo'; item.text = T('profile_include', { subnet: route.network }); item.add = pr.add; }
            else { item.state = 'todo'; item.text = T('profile_exclude', { subnet: route.network }); item.remove = pr.remove; item.add = pr.add; }
            items.push(item);
        });
        if (sp && sp.subnet) {
            var item = { title: T('need_split'), state: sp.state === 'ok' ? 'ok' : sp.state === 'change' ? 'todo' : 'unknown' };
            if (sp.state === 'ok') item.text = T('need_split_ok', { subnet: sp.subnet });
            else if (sp.state !== 'change') item.text = T('need_split_unknown', { subnet: sp.subnet });
            else if (sp.mode === 'include') item.text = T('need_split_include', { subnet: sp.subnet });
            else { item.text = T('need_split_exclude', { subnet: sp.subnet }); item.remove = sp.remove; item.add = sp.add; }
            items.push(item);
        }
        // A private name is answered from a range of Cloudflare's own, and that has to be carried too.
        if (named) {
            var nm = w.names, names = { title: T('need_names'), state: !nm ? 'unknown' : nm.state === 'ok' ? 'ok' : nm.state === 'change' ? 'todo' : 'unknown' };
            if (!nm) names.text = T('need_names_unknown');
            else if (nm.state === 'ok') names.text = T('need_names_ok', { subnet: nm.subnet });
            else if (nm.state !== 'change') names.text = T('need_names_unread', { subnet: nm.subnet });
            else if (nm.mode === 'include') names.text = T('need_names_include', { subnet: nm.subnet });
            else { names.text = T('need_names_exclude', { subnet: nm.subnet }); names.remove = nm.remove; names.add = nm.add; }
            items.push(names);
        }
        var MARK = { ok: '✓', todo: '!', unknown: '?' };
        var ranges = function (label, list) {
            if (!list || !list.length) return '';
            return '<p class="g-cidr"><span>' + esc(label) + '</span>' + list.map(function (range) { return '<code>' + esc(range) + '</code>'; }).join('') + '</p>';
        };
        return '<h3>' + esc(T(route ? 'net_needs_title' : 'need_title')) + '</h3><ul class="g-needs">' + items.map(function (item) {
            return '<li class="' + item.state + '"><i aria-hidden="true">' + MARK[item.state] + '</i><div><b>' + esc(item.title) + '</b>' +
                '<p><span class="g-sr">' + esc(T('need_state_' + item.state)) + ' </span>' + esc(item.text) + '</p>' +
                ranges(T('need_remove'), item.remove) + ranges(T('need_add'), item.add) + '</div></li>';
        }).join('') + '</ul>';
    }

    // The chosen container is shared privately: its address, and the one choice there is.
    function privateSide(s) {
        var p = s['private'], w = warp(), on = p.state === 'active', closing = p.state === 'closing';
        var h = '<div class="g-dl"><div class="g-dh">' + tagHtml(s) + '<h2>' + esc(s.tag) + '</h2>' +
            '<p class="g-status' + (on ? ' dev' : ' off') + '"><i aria-hidden="true"></i>' +
            esc(T(on ? 'priv_status_on' : closing ? 'priv_status_closing' : p.state === 'waiting' ? 'priv_status_waiting' : 'priv_status_error')) + '</p></div>';
        var named = withPort(p.host, p.ports), numbered = withPort(p.ip, p.ports);
        if (named) h += '<p class="g-adr"><code>' + esc(named) + '</code></p>';
        if (numbered) h += '<p class="g-adr' + (named ? ' alt' : '') + '">' + (named ? '<span>' + esc(T('priv_or')) + '</span>' : '') + '<code>' + esc(numbered) + '</code></p>';
        if (p.ports.length !== 1) h += '<p class="g-also">' + esc(p.ports.length ? T('priv_ports', { ports: p.ports.join(', ') }) : T('priv_port_any')) + '</p>';

        var title = T('dock_who_can', { name: s.tag });
        // While sharing is being stopped, "nobody" is the choice that stands; choosing the devices shares it again.
        var seg = function (act, pressed, mark, label) {
            return '<button type="button"' + (pressed ? ' class="on" disabled' : ' data-act="' + act + '" data-name="' + esc(p.name) + '" data-fid="' + act + '"' + (state.busy ? ' disabled' : '')) +
                ' aria-pressed="' + pressed + '"><i class="' + mark + '" aria-hidden="true"></i><span>' + esc(label) + '</span></button>';
        };
        h += '<h3>' + esc(title) + '</h3><div class="g-seg" role="group" aria-label="' + esc(title) + '">' +
            seg('share', !closing, 'dev', T('opt_devices')) + seg('unshare', closing, '', T('opt_nobody')) + '</div>';

        var say = [];
        if (state.busy) say.push({ text: T('asking_private') });
        if (closing) say.push({ text: T('say_private_closing', { name: s.tag }), bad: true });
        else say.push({ text: T('say_private') });
        if (p.state === 'waiting') say.push({ text: T('say_private_waiting') });
        else if (!on && !closing) say.push({ text: T('say_private_error_' + ({ forbidden: 1, route_taken: 1 }[p.error] ? p.error : 'cloudflare')), bad: true });
        if (on && p.name_state !== 'ok') {
            say.push({ text: T('say_private_name_' + ({ off: 1, forbidden: 1, taken: 1, unavailable: 1 }[p.name_state] ? p.name_state : 'refused')) });
        }
        say.forEach(function (line) { h += '<p class="g-say' + (line.bad ? ' bad' : '') + '">' + esc(line.text) + '</p>'; });
        if (w && !closing) h += needsHtml(w, p.name_state === 'ok');
        return h + '</div>';
    }

    // The panel about the devices themselves: which there are, what they reach, what could be shared with them.
    function devicesPane() {
        var w = warp(), m = state.model, back = state.byId[state.sel];
        var h = '<div class="g-dl"><div class="g-dh"><span class="g-ctn dev" aria-hidden="true">' + esc(w.status === 'ok' ? String(w.count) : '?') + '</span>' +
            '<h2 tabindex="-1" data-fid="pane-title">' + esc(T('dev_title')) + '</h2>' +
            '<p class="g-status' + (w.status === 'ok' && w.count ? ' dev' : ' manual') + '"><i aria-hidden="true"></i>' + esc(devicesLine(w)) + '</p></div>';
        h += '<p class="g-say">' + esc(T('dev_about')) + '</p>';
        if (w.status === 'ok' && w.devices.length) {
            h += '<ul class="g-devs">' + w.devices.map(function (device) {
                var facts = [DEVICE_KINDS[device.kind] || '', device.user, device.last_seen ? ago(device.last_seen) : ''].filter(Boolean).join(' · ');
                return '<li><b>' + esc(deviceName(device)) + '</b><small>' + esc(facts) + '</small></li>';
            }).join('') + '</ul>';
            if (w.count > w.devices.length || w.truncated) h += '<p class="g-also">' + esc(T('dev_more_note')) + '</p>';
        } else if (w.status === 'forbidden') {
            h += '<p class="g-say">' + esc(T('dev_forbidden_say')) + '</p>';
        }
        if (w.enrol) {
            var may = listEntries(w.enrol);
            h += '<p class="g-also">' + esc(w.enrol.everyone ? T('dev_enrol_everyone') : may.length ? T('dev_enrol', { who: joinNames(may) }) : T('dev_enrol_nobody')) + '</p>';
        }
        h += needsHtml(w, m.services.some(function (s) { return isPrivate(s) && s['private'].name_state === 'ok'; }));
        if (back) {
            h += '<div class="g-doorbar"><button type="button" class="g-btn quiet" data-act="pick" data-id="' + esc(back.id) + '" data-fid="pane-back">' + esc(T('dev_back', { name: back.tag })) + '</button></div>';
        }
        h += '</div><div class="g-dr">';

        var only = m.services.filter(function (s) { return !isPrivate(s) && !isNetwork(s) && fromDevices(state.doors[s.door]); });
        var reached = only.concat(m.services.filter(function (s) { return isPrivate(s) || isNetwork(s); }));
        h += '<h3>' + esc(T('dev_reach_title')) + '</h3>';
        if (!reached.length) {
            h += '<p class="g-also first">' + esc(T('dev_reach_none')) + '</p>';
        } else {
            h += '<ul class="g-reach">' + reached.map(function (s) {
                var line = (isPrivate(s) || isNetwork(s)) ? rowLine(s) : T('dev_reach_door', { door: doorName(state.doors[s.door]) });
                return '<li><button type="button" data-act="pick" data-id="' + esc(s.id) + '" data-fid="reach:' + esc(s.id) + '">' + tagHtml(s) +
                    '<span><b>' + esc(isPrivate(s) ? privateAddress(s) : s.address) + '</b><small>' + esc(line) + '</small></span></button></li>';
            }).join('') + '</ul>';
        }

        var pr = w['private'];
        h += '<h3>' + esc(T('dev_share_title')) + '</h3>';
        if (!pr.available) {
            h += '<p class="g-say first">' + esc(T('dev_share_off_' + ({ external: 1, no_tunnel: 1, no_docker: 1 }[pr.reason] ? pr.reason : 'unconfigured'))) + '</p>';
            return h + '</div>';
        }
        h += '<p class="g-also first">' + esc(T('dev_share_how')) + '</p>';
        var q = state.q.trim().toLowerCase();
        var can = w.containers.filter(function (c) { return c.reachable && (!q || c.name.toLowerCase().indexOf(q) !== -1); });
        var cannot = w.containers.filter(function (c) { return !c.reachable; });
        if (!can.length) {
            h += '<p class="g-say">' + esc(q ? T('find_none', { q: state.q.trim() }) : T('dev_share_none', { network: pr.network })) + '</p>';
        } else {
            var shown = state.allShare || q ? can : can.slice(0, 6);
            h += '<ul class="g-share">' + shown.map(function (c) {
                var facts = [];
                if (c.ports.length) facts.push(TN('dev_share_ports', c.ports.length, { ports: c.ports.join(', ') }));
                if (c.published) facts.push(T('dev_share_published'));
                return '<li><span class="g-ctn quiet' + (c.name.length > 8 ? ' long' : '') + '" title="' + esc(c.name) + '">' + esc(c.name) + '</span><small>' + esc(facts.join(' · ')) + '</small>' +
                    '<button type="button" class="g-btn quiet" data-act="share" data-name="' + esc(c.name) + '" data-fid="share:' + esc(c.name) + '"' + (state.busy ? ' disabled' : '') +
                    ' aria-label="' + esc(T('dev_share_aria', { name: c.name })) + '">' + esc(T('dev_share_btn')) + '</button></li>';
            }).join('') + '</ul>';
            if (shown.length < can.length) {
                h += '<button type="button" class="g-lnk" data-act="share-all" data-fid="share-all">' + esc(T('dev_share_all', { n: can.length })) + '</button>';
            }
        }
        if (cannot.length) {
            h += '<p class="g-also">' + esc(TN('dev_share_cannot', cannot.length, {
                names: joinNames(cannot.slice(0, 6).map(function (c) { return c.name; })), network: pr.network
            })) + '</p>';
        }
        return h + '</div>';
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
        var caret = fid && active.tagName === 'INPUT' && active.type === 'text' ? [active.selectionStart, active.selectionEnd] : null;
        render();
        if (!fid) return;
        var all = root.querySelectorAll('[data-fid]');
        for (var i = 0; i < all.length; i++) {
            if (all[i].getAttribute('data-fid') === fid) {
                all[i].focus({ preventScroll: true });
                if (caret && all[i].setSelectionRange) { try { all[i].setSelectionRange(caret[0], caret[1]); } catch (e) { /* the caret goes to the end */ } }
                break;
            }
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
        if (state.busy) return;
        // A change made while an answer is on its way is not in that answer: ask once more after it.
        if (state.fetching) { state.again = true; return; }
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
                keepFocus(function () { renderLead(); renderDock(); });
            })
            .then(function () {
                state.fetching = false;
                state.lastFetch = Date.now();
                if (state.again) { state.again = false; fetchLive(); }
            });
    }

    function changeDoor(service, option) {
        var lines = [option.id ? T('confirm_to_door', { address: service.address, door: option.name })
            : service.zone_default ? T('confirm_to_zone', { address: service.address, zone: service.zone })
            : T('confirm_to_open', { address: service.address })];
        if (option.device) lines.push(T('confirm_devices'));
        if (option['new']) lines.push(T('confirm_devices_new'));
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
                    var known = { cloudflare: 1, stopped: 1, empty_group: 1, session: 1, expired: 1, not_found: 1, unknown_group: 1, network: 1,
                        check_forbidden: 1, persistence: 1 };
                    var code = result && known[result.error] ? result.error : 'generic';
                    state.busy = false;
                    state.notice = { text: T('err_' + code), bad: true };
                    keepFocus(function () { renderLead(); renderDock(); });
                    fetchLive();
                });
        });
    }

    // ---------- changing what was made at Cloudflare ----------
    // Why the door of an address is not changed from here.
    function fixedText(why, s) {
        var fixed = { unread: 1, wildcard: 1, path: 1, kind: 1, settings: 1, mixed: 1, blocks: 1, over_kind: 1, over_settings: 1, over_blocks: 1 };
        return T('ctl_fixed_' + (fixed[why] ? why : 'other'), { address: s && s.app ? s.app.address : '' });
    }
    function refusalText(result, undoing, s) {
        var code = result.error || '', text;
        var known = { changed: 1, same: 1, door_fixed: 1, door_gone: 1, nothing: 1, no_list: 1, busy: 1, not_ready: 1, bad_person: 1, too_many: 1,
            forbidden: 1, cloudflare: 1, unreadable: 1, not_found: 1, network: 1, methods: 1, kept: 1, unanswered: 1, fault: 1 };
        if (code === 'session' || code === 'expired') text = T('err_' + code);
        else if (code === 'fixed') text = fixedText(result.why, s);
        else if (code === 'shared_only') text = T('ctl_shared_only');
        else if (code === 'last_one') text = T('ed_last');
        else if (undoing && (code === 'nothing' || code === 'changed')) text = T('err_undo_' + code);
        else text = T('err_ctl_' + (known[code] ? code : 'generic'));
        // Cloudflare stopped part of the way: say how far it got, and whether the next step is known not to be made.
        if (result.partial) {
            text = T(undoing ? 'err_undo_partial' : 'err_ctl_partial', { done: result.done, of: result.of });
            if (code === 'unanswered') text += ' ' + T('err_ctl_unanswered_step');
        }
        return text;
    }
    // Send one change and show how it went. done(result) gives the notice for a change that was made.
    function sendChange(url, body, done, undoing, s) {
        state.busy = true;
        state.notice = null;
        keepFocus(function () { renderLead(); renderDock(); });
        fetch(url, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRFToken': csrf },
            body: JSON.stringify(body)
        })
            .then(function (response) {
                var type = response.headers.get('content-type') || '';
                // Not an answer of the gate's own: the page token ran out, DockFlare failed, or the session ended.
                if (type.indexOf('json') === -1) return { success: false, error: response.status === 400 ? 'expired' : response.status >= 500 ? 'fault' : 'session' };
                return response.json();
            })
            .catch(function () { return { success: false, error: 'network' }; })
            .then(function (result) {
                result = result || {};
                state.busy = false;
                if (result.success) {
                    // The page stays as it is until the picture holds the change: then both are drawn together.
                    state.notice = done(result);
                } else {
                    // After these, something may stand at Cloudflare that this page did not draw: a list that
                    // is open is closed, and what is said here is not replaced when the picture comes.
                    var unsure = !!(result.partial || { network: 1, unanswered: 1, fault: 1 }[result.error]);
                    if (unsure) state.edit = null;
                    state.notice = { text: refusalText(result, undoing, s), bad: true, keep: unsure, undo: result.partial && !undoing ? result.change : null };
                    keepFocus(function () { renderLead(); renderDock(); });
                }
                fetchLive();
            });
    }
    function moveAddress(s, target) {
        var c = control(s), d = state.doors[s.door], app = s.app ? s.app.name : s.address;
        var lines = [T('confirm_to_door', { address: s.address, door: doorName(target) }) + (doorWho(target) ? ' ' + doorWho(target) : '')];
        if (c.mode === 'new') {
            lines.push(T('ctl_confirm_new', { host: s.hostname }) + (s.app && s.app.wildcard ? ' ' + T('ctl_confirm_new_wild', { address: s.app.address }) : ''));
        } else {
            lines.push(T(c.form === 'reusable' ? 'ctl_confirm_link' : 'ctl_confirm_own', { app: app }) +
                (c.shares.length ? ' ' + TN('ctl_shares', c.shares.length, { names: joinNames(c.shares) }) : ''));
        }
        if (d && (d.kind === 'open' || d.kind === 'public') && target.kind !== 'public') lines.push(T('ctl_session_note'));
        else if (d && d.kind === 'auth') lines.push(T('ctl_session_note'));
        lines.push(T('ctl_confirm_undo'));
        window.dfConfirm(lines.join('\n\n'), T('confirm_title', { name: s.tag })).then(function (yes) {
            if (!yes) return;
            state.edit = null;
            sendChange(urls.accDoor, { service: s.id, door: target.id, stamp: c.stamp }, function (result) {
                var more = [];
                if (result.made) more.push(T('chg_made'));
                if ((result.side || []).length) more.push(T('ctl_side', { names: result.side.join(', ') }));
                if (!result.verified) return { text: [T('ctl_unverified', { address: s.address })].concat(more).join(' '), bad: true, undo: result.change };
                return { moved: s.id, more: more.join(' '), undo: result.change };
            }, false, s);
        });
    }
    function editedRule() {
        var e = state.edit, s = e ? state.byId[e.service] : null, rule = s ? (s.rules || [])[e.rule] : null;
        return rule && rule.people ? { e: e, s: s, rule: rule } : null;
    }
    function openList(s, index, email) {
        var rule = (s.rules || [])[index];
        if (!rule || !rule.people || state.busy) return;
        state.edit = { service: s.id, rule: rule.i, stamp: control(s).stamp, add: [], remove: [], scope: 'address', text: '', bad: '' };
        var who = readPerson(email);
        if (who && rule.include.filter(isPerson).map(whoOf).indexOf(who) === -1) state.edit.add.push(who);
        state.notice = null;
    }
    // Take what stands in the box onto the list. Several can be given at once, with commas or spaces between.
    function addPeople() {
        var now = editedRule();
        if (!now) return false;
        var e = now.e, box = el.dock.querySelector('[data-g="who"]');
        if (box) e.text = box.value;
        var have = now.rule.include.filter(isPerson).map(whoOf), rest = [];
        e.bad = '';
        e.text.split(/[\s,;]+/).filter(Boolean).forEach(function (text) {
            var who = readPerson(text), at = who ? e.remove.indexOf(who) : -1;
            if (!who) rest.push(text);
            else if (at !== -1) e.remove.splice(at, 1);
            else if (have.indexOf(who) !== -1 || e.add.indexOf(who) !== -1) e.bad = T('ed_twice', { who: whoText(who) });
            else if (e.add.length + e.remove.length >= 20) { rest.push(text); e.bad = T('err_ctl_too_many'); }
            else e.add.push(who);
        });
        if (rest.length && !e.bad) e.bad = T('ed_bad', { text: rest[0] });
        e.text = rest.join(' ');
        return !e.bad;
    }
    function saveList() {
        var now = editedRule();
        if (!now || state.busy) return;
        var e = now.e, s = now.s, rule = now.rule;
        // What still stands in the box counts: nobody is left out because "Add" was not pressed.
        if (!addPeople() || (!e.add.length && !e.remove.length)) { keepFocus(renderDock); return; }
        var wide = rule.twins > 0 && e.scope === 'door', lines = [];
        if (e.add.length) lines.push(TN('ed_confirm_add', e.add.length, { who: joinNames(e.add.map(whoText)) }));
        if (e.remove.length) lines.push(TN('ed_confirm_remove', e.remove.length, { who: joinNames(e.remove.map(whoText)) }));
        if (wide) lines.push(TN('ed_confirm_door', rule.twins, { door: doorName(state.doors[s.door]) }) +
            (rule.twins_out > 0 ? ' ' + TN('ed_out', rule.twins_out) : ''));
        lines = lines.concat(reachNotes(s, rule));
        if (e.remove.length) lines.push(T('ctl_session_note'));
        lines.push(T('ctl_confirm_undo'));
        window.dfConfirm(lines.join('\n\n'), T('ed_confirm_title', { name: s.tag })).then(function (yes) {
            if (!yes || state.edit !== e) return;
            sendChange(urls.accList, { service: s.id, stamp: control(s).stamp, rule: rule.i, add: e.add, remove: e.remove, scope: wide ? 'door' : 'address' }, function (result) {
                state.edit = null;
                var text = T(result.verified ? 'ed_done' : 'ed_unverified', { name: s.tag });
                if (result.rules > 1) text += ' ' + T('chg_rules', { n: result.rules });
                return { text: text, bad: !result.verified, undo: result.change };
            }, false, s);
        });
    }
    function undoChange(id) {
        var last = lastChange();
        if (!last || last.id !== id || last.stale || state.busy) return;
        var lines = [changeText(last), T(last.made ? 'undo_confirm_made' : 'undo_confirm')];
        // Nothing tells whether it was changed by hand since: say so before it is put back.
        if (last.unchecked) lines.push(T('undo_confirm_unchecked'));
        window.dfConfirm(lines.join('\n\n'), T('undo_confirm_title')).then(function (yes) {
            if (!yes) return;
            state.edit = null;
            sendChange(urls.accUndo, { change: id }, function (result) {
                return { text: T(result.verified ? 'undo_done' : 'undo_unverified', { address: result.address || last.address }), bad: !result.verified };
            }, true);
        });
    }

    // Share a container with the account's own devices, or stop sharing it.
    function setPrivate(name, share) {
        var text = share ? T('confirm_share', { name: name }) + '\n\n' + T('confirm_share_how') : T('confirm_unshare', { name: name });
        window.dfConfirm(text, T(share ? 'confirm_share_title' : 'confirm_unshare_title', { name: name })).then(function (yes) {
            if (!yes) return;
            state.busy = true;
            state.notice = null;
            keepFocus(function () { renderLead(); renderDock(); });
            fetch(urls.priv, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRFToken': csrf },
                body: JSON.stringify({ container: name, share: share })
            })
                .then(function (response) {
                    var type = response.headers.get('content-type') || '';
                    if (type.indexOf('json') === -1) return { success: false, error: response.status === 400 ? 'expired' : 'session' };
                    return response.json();
                })
                .catch(function () { return { success: false, error: 'network' }; })
                .then(function (result) {
                    state.busy = false;
                    if (result && result.success) {
                        state.notice = { text: T(share ? 'shared_private' : 'unshared_private', { name: name }) };
                        if (share) state.want = 'private:' + name;
                        else if (state.sel === 'private:' + name) { state.sel = null; state.pane = 'devices'; }
                    } else {
                        var own = { external: 1, no_tunnel: 1, no_docker: 1, unconfigured: 1, not_running: 1, not_on_network: 1, not_allowed: 1,
                            forbidden: 1, route_taken: 1, cloudflare: 1, closing: 1, network: 1 };
                        var shared = { session: 1, expired: 1, persistence: 1 };
                        var code = result ? result.error : '';
                        state.notice = { text: shared[code] ? T('err_' + code) : T('err_private_' + (own[code] ? code : 'generic'), { name: name }), bad: true,
                            about: code === 'closing' ? 'private:' + name : null };
                    }
                    keepFocus(function () { renderLead(); renderDock(); });
                    fetchLive();
                });
        });
    }

    function openDevices() {
        state.pane = 'devices';
        state.chk = null;
        state.notice = null;
        renderAll();
        var title = el.dock.querySelector('[data-fid="pane-title"]');
        if (title) title.focus({ preventScroll: true });
        if (el.dock.scrollIntoView) el.dock.scrollIntoView({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' });
    }

    function openAccount() {
        state.pane = 'account';
        state.chk = null;
        state.notice = null;
        renderAll();
        var title = el.dock.querySelector('[data-fid="pane-title"]');
        if (title) title.focus({ preventScroll: true });
        if (el.dock.scrollIntoView) el.dock.scrollIntoView({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' });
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
            state.pane = null;
            state.chk = null;
            state.notice = null;
            keepFocus(renderAll);
        } else if (act === 'devices') {
            openDevices();
        } else if (act === 'account') {
            openAccount();
        } else if (act === 'share' || act === 'unshare') {
            if (!state.busy) setPrivate(target.getAttribute('data-name'), act === 'share');
        } else if (act === 'share-all') {
            state.allShare = true;
            keepFocus(renderDock);
        } else if (act === 'check') {
            state.pane = null;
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
            var behind = state.doors[target.getAttribute('data-door')], stopped = state.byId[target.getAttribute('data-service')];
            if (!madeAtCloudflare(behind)) { openDoorEditor(behind, target.getAttribute('data-email')); return; }
            // A door made at Cloudflare: the person goes on the list of the address, once that is saved.
            var lists = stopped ? (stopped.rules || []).filter(function (rule) { return rule.people; }) : [];
            if (lists.length !== 1 || state.busy) return;
            select(stopped.id);
            state.pane = null;
            state.chk = null;
            openList(stopped, lists[0].i, target.getAttribute('data-email'));
            renderAll();
            var box = el.dock.querySelector('[data-fid="ed-save"]');
            if (box) box.focus({ preventScroll: true });
            if (el.dock.scrollIntoView) el.dock.scrollIntoView({ block: 'nearest', behavior: reduceMotion ? 'auto' : 'smooth' });
        } else if (act === 'acc-door') {
            var from = state.byId[state.sel], to = state.doors[target.getAttribute('data-door')];
            if (from && to && isAccount(from) && !state.busy && to.id !== from.door) moveAddress(from, to);
        } else if (act === 'acc-undo') {
            undoChange(target.getAttribute('data-change'));
        } else if (act === 'acc-edit') {
            var chosen = state.byId[state.sel];
            if (!chosen || !isAccount(chosen)) return;
            openList(chosen, parseInt(target.getAttribute('data-rule'), 10), '');
            renderLead();
            renderDock();
            var who = el.dock.querySelector('[data-g="who"]');
            if (who) who.focus({ preventScroll: true });
        } else if (act === 'acc-cancel') {
            var closing = state.edit;
            state.edit = null;
            renderDock();
            var again = closing ? el.dock.querySelector('[data-fid="edit:' + closing.rule + '"]') : null;
            if (again) again.focus({ preventScroll: true });
        } else if (act === 'acc-drop' || act === 'acc-keep' || act === 'acc-unadd') {
            var open = editedRule(), name = target.getAttribute('data-who');
            if (!open || state.busy) return;
            var list = act === 'acc-unadd' ? open.e.add : open.e.remove, at = list.indexOf(name);
            if (act === 'acc-drop') {
                if (at === -1 && open.e.add.length + open.e.remove.length >= 20) open.e.bad = T('err_ctl_too_many');
                else if (at === -1) list.push(name);
            } else if (at !== -1) list.splice(at, 1);
            if (act !== 'acc-drop' || at !== -1) open.e.bad = '';
            keepFocus(renderDock);
            // A chip that is gone takes the focus with it: put it in the box.
            if (!el.dock.contains(document.activeElement)) {
                var field = el.dock.querySelector('[data-g="who"]');
                if (field) field.focus({ preventScroll: true });
            }
        } else if (act === 'acc-plus') {
            if (!editedRule() || state.busy) return;
            var before = state.edit.text;
            addPeople();
            if (!state.edit.bad && !before && !state.edit.text && !el.dock.querySelector('[data-g="who"]').value.trim()) state.edit.bad = T('ed_empty');
            renderDock();
            var input = el.dock.querySelector('[data-g="who"]');
            if (input) input.focus({ preventScroll: true });
        } else if (act === 'acc-save') {
            saveList();
        } else if (act === 'edit') {
            openDoorEditor(state.doors[target.getAttribute('data-door')], '');
        } else if (act === 'addrule') {
            var modal = document.getElementById('add_manual_rule_modal');
            if (modal && modal.showModal) modal.showModal();
        }
    });

    // The list editor: what is typed is kept, Enter adds it, and the choice of where to change is remembered.
    el.dock.addEventListener('input', function (event) {
        if (!state.edit || !event.target.getAttribute || event.target.getAttribute('data-g') !== 'who') return;
        var had = !!state.edit.text.trim() || !!state.edit.bad;
        state.edit.text = event.target.value;
        state.edit.bad = '';
        // "Save the list" wakes up as soon as something stands in the box.
        if (had !== !!state.edit.text.trim()) keepFocus(renderDock);
    });
    el.dock.addEventListener('keydown', function (event) {
        if (!state.edit || event.key !== 'Enter' || !event.target.getAttribute || event.target.getAttribute('data-g') !== 'who') return;
        event.preventDefault();
        if (state.busy) return;
        state.edit.text = event.target.value;
        if (!state.edit.text.trim()) return;
        addPeople();
        keepFocus(renderDock);
    });
    el.dock.addEventListener('change', function (event) {
        if (state.edit && event.target.name === 'g-scope' && event.target.checked) state.edit.scope = event.target.value === 'door' ? 'door' : 'address';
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
            if (state.pane) renderDock();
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
                if (state.pane) renderDock();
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
