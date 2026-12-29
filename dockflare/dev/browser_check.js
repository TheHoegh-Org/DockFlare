// DockFlare: Automates Cloudflare Tunnel ingress from Docker labels.
// Copyright (C) 2025 ChrispyBacon-Dev <https://github.com/ChrispyBacon-dev/DockFlare>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
// dockflare/dev/browser_check.js
//
// Tries the gate view, the sign-in page and the setup wizard in a real
// browser, against a running preview:
//
//     python dockflare/dev/preview.py                    in one terminal
//     node dockflare/dev/browser_check.js                in another
//     node dockflare/dev/browser_check.js --shots out    also saves a picture of every scenario
//     node dockflare/dev/browser_check.js --url http://127.0.0.1:8000
//
// It needs Playwright with Chromium (npm install playwright, npx playwright
// install chromium). Playwright is not one of DockFlare's dependencies, and
// nothing in this folder is part of the image.
//
// The preview is switched from scenario to scenario while this runs, so do
// not use it for anything else at the same time.
'use strict';

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const args = process.argv.slice(2);
function option(name, fallback) {
    const at = args.indexOf('--' + name);
    return at === -1 ? fallback : args[at + 1];
}
const base = String(option('url', 'http://127.0.0.1:5055')).replace(/\/$/, '');
const shots = option('shots', '');

const SCREENS = [
    { name: 'wide-dark', width: 1440, height: 900, theme: 'dark' },
    { name: 'phone-light', width: 390, height: 844, theme: 'light' },
];
const DASHBOARDS = ['full', 'doors', 'nolog', 'empty', 'big', 'hostile', 'warp', 'nodevices', 'account'];

let failures = 0;
function report(ok, what, detail) {
    if (!ok) failures += 1;
    console.log((ok ? 'ok    ' : 'FAIL  ') + what + (detail ? '  (' + detail + ')' : ''));
}

// A page that notes everything that goes wrong on it. Motion is off unless asked for,
// so that two runs draw the same thing.
async function openPage(browser, screen, motion) {
    const context = await browser.newContext({
        viewport: { width: screen.width, height: screen.height }, reducedMotion: motion ? 'no-preference' : 'reduce',
    });
    await context.addInitScript((theme) => {
        try { localStorage.setItem('theme', theme); } catch (error) { /* the default theme is fine too */ }
    }, screen.theme);
    const page = await context.newPage();
    page.problems = [];
    page.on('pageerror', (error) => page.problems.push('script error: ' + error.message));
    page.on('response', (response) => {
        if (response.url().startsWith(base) && response.status() >= 400) {
            page.problems.push(response.status() + ' ' + response.url().slice(base.length));
        }
    });
    return page;
}

// Load a scenario and wait until the gate has drawn its live data.
async function load(page, scenario) {
    page.problems.length = 0;
    const live = page.waitForResponse((response) => response.url().includes('/ui/gate/overview'), { timeout: 15000 });
    await page.goto(base + '/__sample/load/' + scenario, { waitUntil: 'load' });
    const model = await (await live).json();
    await page.waitForTimeout(400);
    return model;
}

async function checkDashboard(browser, scenario, screen) {
    const page = await openPage(browser, screen);
    const label = scenario + ', ' + screen.name;
    try {
        const model = await load(page, scenario);
        const seen = await page.evaluate(() => ({
            addresses: new Set(Array.from(document.querySelectorAll('#gate .g-pick[data-id]'), (el) => el.dataset.id)).size,
            injected: window.__injected || 0,
            smuggled: document.querySelectorAll('img[src="x"]').length,
            pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
            gateOverflow: Math.round(Math.max.apply(null, Array.from(document.querySelectorAll('#gate, #gate *'),
                (el) => el.getBoundingClientRect().right)) - window.innerWidth),
        }));
        report(page.problems.length === 0, label + ': no errors on the page', page.problems.slice(0, 3).join('; '));
        report(seen.addresses === model.services.length, label + ': every address is drawn',
            seen.addresses + ' of ' + model.services.length);
        report(seen.injected === 0 && seen.smuggled === 0, label + ': names stay text');
        report(seen.gateOverflow <= 0, label + ': the gate fits the screen', seen.gateOverflow > 0 ? seen.gateOverflow + 'px' : '');
        // The rules table below the gate grows with what is in it, so names of eighty
        // characters make the page wider than the screen. That table is not checked here.
        if (scenario !== 'hostile') {
            report(seen.pageOverflow <= 0, label + ': the page fits the screen', seen.pageOverflow > 0 ? seen.pageOverflow + 'px' : '');
        }
        if (shots) {
            await page.screenshot({ path: path.join(shots, scenario + '-' + screen.name + '.png'), fullPage: true });
        }
    } catch (error) {
        report(false, label, error.message.split('\n')[0]);
    }
    await page.context().close();
}

async function pick(page, address) {
    await page.locator('#gate .g-pick[data-id="' + address + '"]').first().click();
    await page.waitForTimeout(200);
}

function chosenDoor(page) {
    return page.evaluate(() => {
        const on = document.querySelector('#gate [data-g="dock"] .g-seg button.on');
        return on ? on.textContent.trim() : '';
    });
}

async function changeDoor(page, groupId) {
    await page.locator('#gate [data-g="dock"] button[data-act="door"][data-group="' + groupId + '"]').click();
    await page.locator('#dockflare-confirm-ok').click();
}

async function changesAsked(page) {
    const all = await (await page.request.get(base + '/__sample/requests')).json();
    return all.filter((request) => request.method !== 'GET')
        .map((request) => request.method + ' ' + request.url.replace(/^.*\/accounts\/[^/]+/, ''));
}

async function checkDoorSwitch(browser) {
    const page = await openPage(browser, SCREENS[0]);
    try {
        await load(page, 'full');
        await pick(page, 'app.example.com');
        report(await chosenDoor(page) === 'Open to everyone', 'door switch: an open address shows as open');

        const reloaded = page.waitForResponse((response) => response.url().includes('/ui/gate/overview'));
        await changeDoor(page, 'family');
        await reloaded;
        await page.waitForTimeout(600);
        report(await chosenDoor(page) === 'Family', 'door switch: the address is behind the chosen door', await chosenDoor(page));
        const asked = await changesAsked(page);
        report(asked.length === 1 && asked[0] === 'POST /access/apps', 'door switch: Cloudflare was asked once', asked.join(', '));

        await page.request.get(base + '/__sample/fail-writes/1');
        await pick(page, 'grafana.example.com');
        await changeDoor(page, 'family');
        const complaint = page.locator('#gate .g-warn', { hasText: 'did not confirm' });
        await complaint.waitFor({ timeout: 10000 });
        report(true, 'door switch: a change Cloudflare refuses is said in words');
        report(await chosenDoor(page) === 'My team', 'door switch: and it changes nothing', await chosenDoor(page));
    } catch (error) {
        report(false, 'door switch', error.message.split('\n')[0]);
    }
    await page.request.get(base + '/__sample/fail-writes/0');
    await page.context().close();
}

// Your own devices: the second way in, the panel about them, and sharing a container privately.
async function checkDevices(browser) {
    const page = await openPage(browser, SCREENS[0]);
    const dock = '#gate [data-g="dock"] ';
    const reloaded = () => page.waitForResponse((response) => response.url().includes('/ui/gate/overview'));
    const confirm = async (button) => {
        const again = reloaded();
        await page.locator(dock + button).click();
        await page.locator('#dockflare-confirm-ok').click();
        await again;
        await page.waitForTimeout(600);
    };
    try {
        const model = await load(page, 'warp');
        // A container has one path, and one more for every reason its visitors were stopped.
        const drawn = await page.evaluate(() => {
            const containers = (selector) => new Set(Array.from(document.querySelectorAll(selector), (el) => el.dataset.id)).size;
            return {
                block: (document.querySelector('#gate .g-who.dev') || { textContent: '' }).textContent,
                teal: containers('#gate .g-path.dev'),
                amber: containers('#gate .g-path:not(.dev)'),
                key: !!document.querySelector('#gate .g-keys i.v'),
            };
        });
        report(/Your devices/.test(drawn.block) && /MacBook/.test(drawn.block) && /hjemme/.test(drawn.block),
            'devices: the gate shows them as a second way in', drawn.block.replace(/\s+/g, ' ').slice(0, 60));
        const fromDevices = model.services.filter((s) => s.kind === 'private' || s.door === 'g:only-my-devices').length;
        report(drawn.teal === fromDevices && drawn.key, 'devices: their paths have a colour of their own, and the legend names it',
            drawn.teal + ' of ' + fromDevices);
        report(drawn.amber === model.services.filter((s) => s.status === 'running').length - fromDevices,
            'devices: paths from the internet keep theirs', String(drawn.amber));

        await pick(page, 'private:postgres');
        const about = await page.locator(dock).innerText();
        report(/postgres\.cloudflare-net:5432/.test(about) && /172\.18\.0\.40:5432/.test(about),
            'devices: a shared container shows its private name and its address');
        report(/Before it works on a device/.test(about) && /172\.16\.0\.0\/12/.test(about) && /100\.64\.0\.0\/10/.test(about),
            'devices: and what the device profile still needs, for addresses and for names');
        report(await chosenDoor(page) === 'Only your devices', 'devices: it is shown as reachable by your devices only', await chosenDoor(page));

        await page.locator('#gate .g-who.dev [data-act="devices"]').click();
        await page.waitForTimeout(300);
        const pane = await page.evaluate(() => ({
            title: (document.querySelector('#gate [data-g="dock"] h2') || { textContent: '' }).textContent,
            focus: document.activeElement === document.querySelector('#gate [data-g="dock"] h2'),
            devices: document.querySelectorAll('#gate .g-devs li').length,
            needs: document.querySelectorAll('#gate .g-needs li').length,
            reach: document.querySelectorAll('#gate .g-reach li').length,
            offered: document.querySelectorAll('#gate .g-share li').length,
            current: document.querySelectorAll('#gate .g-row.cur').length,
        }));
        report(pane.title === 'Your devices' && pane.focus, 'devices: the panel opens and takes the focus', pane.title);
        report(pane.devices === 3 && pane.needs === 4 && pane.reach === 3 && pane.offered === 6 && pane.current === 0,
            'devices: it lists the devices, what they need, what they reach and what could be shared', JSON.stringify(pane));

        // Six are offered at first; the rest come with one click.
        await page.locator(dock + '[data-act="share-all"]').click();
        report(await page.locator('#gate .g-share li').count() === model.warp.containers.filter((c) => c.reachable).length,
            'devices: every container that could be shared can be listed');
        await confirm('button[data-act="share"][data-name="wiki"]');
        let asked = await changesAsked(page);
        report(asked.join(', ') === 'POST /teamnet/routes, POST /zerotrust/routes/hostname',
            'devices: sharing a container asks Cloudflare for an address route and a name route', asked.join(', '));
        const shared = await page.evaluate(() => ({
            row: document.querySelectorAll('#gate .g-pick[data-id="private:wiki"]').length,
            current: (document.querySelector('#gate .g-row.cur .g-pick') || { dataset: {} }).dataset.id || '',
            said: (document.querySelector('#gate [data-g="lead"]') || { textContent: '' }).textContent,
        }));
        report(shared.row === 1 && shared.current === 'private:wiki' && /wiki is now shared privately/.test(shared.said),
            'devices: the container is drawn, chosen and said to be shared', JSON.stringify(shared).slice(0, 120));

        await page.request.get(base + '/__sample/load/warp');   // forgets what Cloudflare was asked
        await load(page, 'warp');
        await pick(page, 'private:postgres');
        await confirm('button[data-act="unshare"]');
        asked = (await changesAsked(page)).sort();
        report(asked.join(', ') === 'DELETE /teamnet/routes/route-ip-30, DELETE /zerotrust/routes/hostname/route-name-30',
            'devices: to stop sharing removes both routes', asked.join(', '));
        report(await page.locator('#gate .g-pick[data-id="private:postgres"]').count() === 0
            && await page.locator(dock + 'h2').innerText() === 'Your devices',
            'devices: the container is gone from the gate, and the panel about the devices is back');

        await page.request.get(base + '/__sample/fail-writes/1');
        await page.locator(dock + 'button[data-act="share"][data-name="admin"]').click();
        await page.locator('#dockflare-confirm-ok').click();
        await page.locator('#gate .g-warn', { hasText: 'did not confirm' }).waitFor({ timeout: 10000 });
        report(await page.locator('#gate .g-pick[data-id="private:admin"]').count() === 0,
            'devices: a share Cloudflare refuses is said in words and shares nothing');
        await pick(page, 'private:portainer');
        await page.locator(dock + 'button[data-act="unshare"]').click();
        await page.locator('#dockflare-confirm-ok').click();
        await page.locator('#gate .g-warn', { hasText: 'keeps trying' }).first().waitFor({ timeout: 10000 });
        await page.waitForTimeout(600);
        report(/Sharing is being stopped/.test(await page.locator(dock).innerText()) && await chosenDoor(page) === 'Nobody: stop sharing',
            'devices: a stop Cloudflare does not confirm stays visible as being closed', await chosenDoor(page));
        await page.request.get(base + '/__sample/fail-writes/0');

        await load(page, 'full');
        await pick(page, 'app.example.com');
        const made = reloaded();
        await changeDoor(page, 'only-my-devices');
        await made;
        await page.waitForTimeout(600);
        asked = await changesAsked(page);
        report(await chosenDoor(page) === 'Only my devices' && asked[0] === 'POST /devices/posture' && asked.includes('POST /access/apps'),
            'devices: the door "Only my devices" is made the first time it is chosen', asked.join(', '));
        report(/Is it one of your devices\?/.test(await page.locator(dock).innerText()),
            'devices: and it shows its device check');
        report(page.problems.filter((problem) => !/^502 /.test(problem)).length === 0, 'devices: no errors on the page',
            page.problems.slice(0, 3).join('; '));
        if (shots) {
            await load(page, 'warp');
            await page.locator('#gate .g-who.dev [data-act="devices"]').click();
            await page.waitForTimeout(300);
            await page.screenshot({ path: path.join(shots, 'warp-devices-panel-' + SCREENS[0].name + '.png'), fullPage: true });
        }
    } catch (error) {
        report(false, 'devices', error.message.split('\n')[0]);
    }
    await page.request.get(base + '/__sample/fail-writes/0');
    await page.context().close();

    const phone = await openPage(browser, SCREENS[1]);
    try {
        await load(phone, 'warp');
        await phone.locator('#gate .g-ldev [data-act="devices"]').click();
        await phone.waitForTimeout(300);
        const wide = await fits(phone);
        report(await phone.locator(dock + 'h2').innerText() === 'Your devices' && !wide,
            'devices: on a phone the panel opens from the list and fits the screen', wide);
        report(phone.problems.length === 0, 'devices: no errors on the phone page', phone.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'devices on a phone', error.message.split('\n')[0]);
    }
    await phone.context().close();
}

// The whole Cloudflare account: what was made outside DockFlare is shown, and only shown.
async function checkAccount(browser) {
    const HOOK_KEY = 'k3y0000example0000not0000real0000';
    const page = await openPage(browser, SCREENS[0]);
    const dock = '#gate [data-g="dock"]';
    const text = (selector) => page.evaluate((sel) => {
        const el = document.querySelector(sel);
        return el ? el.textContent.replace(/\s+/g, ' ').trim() : '';
    }, selector);
    try {
        const model = await load(page, 'account');
        const made = model.services.filter((service) => service.source === 'cloudflare');
        report(made.length === 13, 'account: thirteen entries come from the rest of the account', String(made.length));

        const lead = await text('#gate [data-g="lead"]');
        report(/At Cloudflare: /.test(lead) && /not connected/.test(lead) && /deleted tunnel/.test(lead),
            'account: the lead says what is wrong at Cloudflare', lead.slice(-160));
        const bad = await page.locator('#gate .g-row .g-pick[data-id^="cf:"] ~ .g-ad small.bad').count();
        const stopped = made.filter((service) => service.status !== 'running').length;
        report(bad === stopped, 'account: every entry that leads nowhere says why, in red', bad + ' of ' + stopped);

        // The account pane: tunnels, what needs a look, what goes around Cloudflare, leftovers.
        await page.locator('#gate [data-g="lead"] [data-act="account"]').click();
        await page.waitForTimeout(200);
        const pane = {
            title: await text(dock + ' h2'),
            tunnels: await page.locator(dock + ' .g-tuns li').count(),
            down: await page.locator(dock + ' .g-tuns li.down').count(),
            idle: await page.locator(dock + ' .g-tuns li.idle').count(),
            finds: await page.locator(dock + ' .g-finds:not(.quiet) li').count(),
            leftovers: await page.locator(dock + ' .g-finds.quiet li').count(),
            outside: await page.locator(dock + ' .g-devs li').count(),
        };
        report(pane.title === 'Your Cloudflare account' && pane.tunnels === 5 && pane.down === 1 && pane.idle === 1,
            'account: the pane lists every tunnel and which are down', JSON.stringify(pane));
        report(pane.finds === 5 && pane.leftovers === 3 && pane.outside === 2,
            'account: it lists what needs a look, the leftovers and the names outside Cloudflare', JSON.stringify(pane));
        const idleLine = await text(dock + ' .g-tuns li.idle');
        report(/never connected/.test(idleLine) && !/last seen/.test(idleLine),
            'account: a tunnel that never connected has no "last seen"', idleLine);
        const connector = await page.evaluate((sel) => {
            const item = Array.from(document.querySelectorAll(sel + ' .g-tuns li')).find((li) => /home-connector/.test(li.textContent));
            return item ? item.textContent.replace(/\s+/g, ' ').trim() : '';
        }, dock);
        report(/WARP Connector/.test(connector) && /1 private network/.test(connector) && !/n\/a/.test(connector),
            'account: the WARP Connector is listed with the network it carries', connector);
        report(await fits(page) === '', 'account: the pane fits the screen', await fits(page));

        // From a finding straight to the entry it is about.
        await page.locator(dock + ' .g-finds button[data-id="cf:intranet.example.org"]').click();
        await page.waitForTimeout(200);
        const intranet = await text(dock + ' .g-dl');
        report(/The tunnel office-tunnel is not connected/.test(intranet) && /Nothing answers at this address/.test(intranet),
            'account: a finding opens the entry and says why it does not answer', intranet.slice(0, 140));
        const rules = await page.locator(dock + ' .g-rules li').count();
        const short = await text(dock + ' .g-dr');
        report(rules === 3 && /short version/.test(short) && /on a device that passes/.test(short),
            'account: rules that differ are spelled out one by one', rules + ' rules');

        // An address with a key that ran out, and a part with a door of its own.
        await pick(page, 'cf:books.example.org');
        const books = await text(dock + ' .g-dl');
        report(/Leads to\s*http:\/\/books:8083/.test(books) && /nas-tunnel . 4 connections \(ARN02, CPH01\)/.test(books)
            && /Access application\s*Books/.test(books), 'account: an address shows where it leads, its tunnel and its application',
            books.slice(0, 200));
        report(/The key .old-script. ran out/.test(books), 'account: a key that ran out is called out');
        report(/Made at Cloudflare, outside DockFlare/.test(books), 'account: it says the address was made outside DockFlare');
        // It can be moved behind the other doors that were made at Cloudflare, and nowhere else.
        const ownDoors = await page.locator(dock + ' button[data-act="door"]').count();
        const ownEditor = await page.locator(dock + ' [data-act="edit"]').count();
        const others = model.doors.filter((door) => door.source === 'cloudflare' && door.copy
            && door.id !== made.find((service) => service.id === 'cf:books.example.org').door).length;
        const offered = await page.locator(dock + ' button[data-act="acc-door"]').count();
        report(ownDoors === 0 && ownEditor === 0 && offered === others && others > 0,
            'account: such an address is offered the other doors made at Cloudflare, and none of DockFlare\'s own',
            offered + ' of ' + others + ' doors, ' + ownDoors + ' own doors, ' + ownEditor + ' own editors');
        await page.locator(dock + ' .g-reach button[data-act="pick"]').click();
        await page.waitForTimeout(200);
        const hook = await text(dock);
        const chips = await page.locator(dock + ' .g-steps .g-chip').allTextContents();
        report(/Only from these networks/.test(hook) && chips.join(' ') === '198.51.100.0/24 203.0.113.0/24',
            'account: a part of an address shows its own door, with the networks it lets through', chips.join(' '));
        report(await page.locator(dock + ' a[data-fid="open"]').count() === 0,
            'account: an address with a hidden part has no link to open');
        const everything = await page.evaluate(() => document.documentElement.outerHTML);
        report(!everything.includes(HOOK_KEY) && !everything.includes(HOOK_KEY.slice(0, 12)),
            'account: a key in an address is nowhere on the page');

        // A private network behind the WARP Connector.
        await pick(page, 'net:route-home-0001');
        const home = await text(dock + ' .g-dl');
        const needs = await page.locator(dock + ' .g-needs > li').count();
        report(/192\.168\.10\.0\/24/.test(home) && /Carried through home-connector/.test(home) && /WARP Connector home-connector/.test(home),
            'account: a private network says what carries it', home.slice(0, 160));
        report(needs === 6 && /Laptops/.test(home) && /Never used: an earlier profile/.test(home) && /The default device profile/.test(home),
            'account: every device profile says whether it carries the network', needs + ' lines');
        await page.locator('#gate [data-act="devices"]').first().click();
        await page.waitForTimeout(200);
        const devices = await text(dock);
        report(/Who may enrol a device: everyone @example\.com/.test(devices) && /192\.168\.10\.0\/24/.test(devices),
            'account: the devices pane names who may enrol and lists the network', devices.slice(0, 120));

        // Finding things by the tunnel they go through.
        await page.locator('#gate input[type="search"], #gate [data-g="find"]').first().fill('nas-tunnel');
        await page.waitForTimeout(300);
        const found = await page.locator('#gate .g-pick[data-id]').count();
        const expected = made.filter((service) => service.tunnel === 'nas-tunnel').length;
        report(found === expected && expected > 0, 'account: searching for a tunnel finds what goes through it', found + ' of ' + expected);

        const changes = await changesAsked(page);
        report(changes.length === 0, 'account: nothing at Cloudflare was changed', changes.join(', '));
        report(page.problems.length === 0, 'account: no errors on the page', page.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'account', error.message.split('\n')[0]);
    }
    await page.context().close();

    // The same on a phone: the pane and an entry fit the screen.
    const phone = await openPage(browser, SCREENS[1]);
    try {
        await load(phone, 'account');
        await phone.locator('#gate [data-g="aside"] [data-act="account"]').click();
        await phone.waitForTimeout(200);
        report(await fits(phone) === '', 'account, phone: the pane fits the screen', await fits(phone));
        await pick(phone, 'cf:intranet.example.org');
        report(await fits(phone) === '', 'account, phone: an entry with its rules fits the screen', await fits(phone));
        await pick(phone, 'net:route-home-0001');
        report(await fits(phone) === '', 'account, phone: a private network fits the screen', await fits(phone));
        report(phone.problems.length === 0, 'account, phone: no errors on the page', phone.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'account, phone', error.message.split('\n')[0]);
    }
    await phone.context().close();
}

// What a change of something made at Cloudflare sent: every change, with its body.
async function changesSent(page) {
    return (await page.request.get(base + '/__sample/changes')).json();
}

function sentLines(changes) {
    return changes.map((change) => change.method + ' ' + change.path);
}

// Say yes to the question on the page, and wait until the page shows how the change went.
async function confirmChange(page, route) {
    const answered = page.waitForResponse((response) => response.url().includes(route) && response.request().method() === 'POST',
        { timeout: 15000 });
    await page.locator('#dockflare-confirm-ok').click();
    await answered;
    await page.locator('#gate [data-g="notice"]').waitFor({ timeout: 15000 });
    await page.waitForTimeout(150);
}

// Moving an address that was made at Cloudflare behind another door, changing a list, and taking both back.
async function checkControl(browser) {
    const page = await openPage(browser, SCREENS[0]);
    const dock = '#gate [data-g="dock"]';
    const text = (selector) => page.evaluate((sel) => {
        const el = document.querySelector(sel);
        return el ? el.textContent.replace(/\s+/g, ' ').trim() : '';
    }, selector);
    const notice = () => text('#gate [data-g="notice"]');
    const asked = () => text('dialog[open]');
    const doorButton = (name) => page.locator(dock + ' button[data-act="acc-door"]', { hasText: name });
    const overview = async () => (await page.request.get(base + '/ui/gate/overview')).json();
    const address = (model, id) => model.services.find((service) => service.id === id);
    const people = (model, id) => address(model, id).rules.map((rule) => rule.include.map((term) => term.v).join('+')).join(' | ');
    try {
        // --- looking changes nothing ---------------------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        report(await chosenDoor(page) === 'Owner', 'control: an address made at Cloudflare shows its door', await chosenDoor(page));
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        report(await page.evaluate(() => document.activeElement.getAttribute('data-g')) === 'who',
            'control: opening a list puts the cursor in its box');
        await page.locator(dock + ' [data-g="who"]').fill('anna@example.com');
        await page.keyboard.press('Enter');
        await page.locator(dock + ' [data-act="acc-cancel"]').click();
        await doorButton('Readers').click();
        report(/notes\.example\.org uses the door .Readers./.test(await asked()) && /anna@example\.com and jonas@example\.org get through it/.test(await asked())
            && /Access application .Notes./.test(await asked()) && /Undo takes it back/.test(await asked()),
            'control: before a move the page says what changes, who gets through and that it can be undone', (await asked()).slice(0, 200));
        await page.locator('#dockflare-confirm-cancel').click();
        await page.waitForTimeout(200);
        report((await changesSent(page)).length === 0 && await chosenDoor(page) === 'Owner',
            'control: looking, typing and saying no change nothing at Cloudflare', sentLines(await changesSent(page)).join(', '));

        // --- an address with an application of its own moves behind another door --------------
        await doorButton('Readers').click();
        await confirmChange(page, '/ui/gate/account/door');
        let sent = await changesSent(page);
        report(sent.length === 1 && sent[0].method === 'PUT' && sent[0].path === '/access/apps/acc-notes/policies/pol-02-owner'
            && JSON.stringify(sent[0].body.include) === JSON.stringify([{ email: { email: 'anna@example.com' } }, { email: { email: 'jonas@example.org' } }]),
            'control: a move rewrites the rule of the application in place, in one request', sentLines(sent).join(', '));
        report(await chosenDoor(page) === 'Readers' && /notes now uses the door .Readers.\. ?Undo/.test(await notice()),
            'control: the page shows the new door and offers Undo', await notice());
        let model = await overview();
        report(address(model, 'cf:notes.example.org').door === address(model, 'cf:books.example.org').door,
            'control: the picture puts the address behind the same door as the one it was copied from');
        report(page.problems.length === 0, 'control: no errors on the page after a move', page.problems.slice(0, 3).join('; '));

        // --- the last change is kept, and can be taken back from the account pane ---------------
        await page.locator('#gate [data-g="lead"] [data-act="account"]').click();
        await page.waitForTimeout(200);
        report(/The last change made here/.test(await text(dock)) && /notes\.example\.org was moved behind the door .Readers./.test(await text(dock + ' .g-chg')),
            'control: the account pane names the last change', await text(dock + ' .g-chg'));
        await page.locator(dock + ' [data-act="acc-undo"]').click();
        report(/Take the last change back\?/.test(await asked()) && /puts back what stood at Cloudflare before/.test(await asked()),
            'control: Undo asks first', (await asked()).slice(0, 160));
        await confirmChange(page, '/ui/gate/account/undo');
        model = await overview();
        report(/Taken back\. notes\.example\.org is as it was before/.test(await notice()) && people(model, 'cf:notes.example.org') === 'mig@example.com'
            && address(model, 'cf:notes.example.org').door === address(model, 'cf:shop.example.org').door && !model.account.change,
            'control: Undo puts the old rule back, and then there is nothing left to undo', await notice());
        report(await page.locator('#gate [data-act="acc-undo"]').count() === 0, 'control: Undo is gone once it was used');

        // --- a list: one address, or everything behind the door ------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        await page.locator(dock + ' [data-act="acc-drop"]').click();
        report(await page.locator(dock + ' [data-act="acc-save"]').isDisabled() && /A rule has to name someone/.test(await text(dock + ' .g-ed')),
            'control: the last person on a list cannot be taken off', (await text(dock + ' .g-ed')).slice(0, 160));
        await page.locator(dock + ' [data-act="acc-keep"]').click();
        await page.locator(dock + ' [data-g="who"]').fill('not-an-address');
        await page.locator(dock + ' [data-act="acc-plus"]').click();
        const refusedEntry = await text(dock + ' .g-ed .g-say.bad');
        await page.locator(dock + ' [data-g="who"]').fill('MIG@example.com');
        await page.keyboard.press('Enter');
        report(/not an e-mail address/.test(refusedEntry) && /is on the list already/.test(await text(dock + ' .g-ed .g-say.bad')),
            'control: an entry that is no address, or is on the list already, is not taken', refusedEntry);
        // What stands in the box when "Save the list" is pressed counts too.
        await page.locator(dock + ' [data-g="who"]').fill('anna@example.com @example.net');
        await page.locator(dock + ' input[name="g-scope"][value="door"]').check();
        await page.locator(dock + ' [data-act="acc-save"]').click();
        report(/anna@example\.com and everyone @example\.net get in from now on/.test(await asked())
            && /the other rule behind the door .Owner. that reads the same/.test(await asked()),
            'control: before a list changes the page says who gets in and how far the change reaches', (await asked()).slice(0, 200));
        await confirmChange(page, '/ui/gate/account/list');
        sent = await changesSent(page);
        model = await overview();
        report(sentLines(sent).join(', ') === 'PUT /access/apps/acc-notes/policies/pol-02-owner, PUT /access/apps/acc-shop/policies/pol-01-owner'
            && JSON.stringify(sent[0].body.include) === JSON.stringify([{ email: { email: 'mig@example.com' } }, { email: { email: 'anna@example.com' } },
                { email_domain: { domain: 'example.net' } }]),
            'control: for a whole door, every rule that reads the same is rewritten', sentLines(sent).join(', '));
        report(address(model, 'cf:notes.example.org').door === address(model, 'cf:files.example.org').door
            && people(model, 'cf:shop.example.org') === 'mig@example.com+anna@example.com+example.net'
            && /The list for notes is changed at Cloudflare\. 2 rules were changed\. ?Undo/.test(await notice()),
            'control: the door stays whole and its list is longer', await notice());
        report(await page.locator(dock + ' .g-ed').count() === 0 && await page.locator(dock + ' .g-steps .g-chip').count() === 3,
            'control: the editor closes and the door shows the three entries');
        await page.locator('#gate [data-g="notice"] [data-act="acc-undo"]').click();
        await confirmChange(page, '/ui/gate/account/undo');
        model = await overview();
        report(people(model, 'cf:notes.example.org') === 'mig@example.com' && people(model, 'cf:shop.example.org') === 'mig@example.com',
            'control: Undo takes a list change back in every rule it touched', people(model, 'cf:shop.example.org'));

        // --- somebody who was stopped is let in from the list of sign-ins ---------------------------
        await load(page, 'account');
        await page.locator('#gate [data-act="add"][data-email="ukendt@example.net"]').first().click();
        await page.waitForTimeout(200);
        report(/ukendt@example\.net ?new/.test(await text(dock + ' .g-ed')) && (await changesSent(page)).length === 0
            && /^books/i.test(await text(dock + ' h2')),
            'control: "Let in from now on" opens the list of that address with the person on it, and sends nothing yet', await text(dock + ' .g-ed'));
        await page.locator(dock + ' [data-act="acc-save"]').click();
        await confirmChange(page, '/ui/gate/account/list');
        report(people(await overview(), 'cf:books.example.org').split(' | ')[0] === 'anna@example.com+jonas@example.org+ukendt@example.net',
            'control: saving puts the person on the list', people(await overview(), 'cf:books.example.org'));

        // --- an address without an application of its own gets one ------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:photos.example.org');
        report(/has no Access application of its own, so picking a door makes one/.test(await text(dock + ' .g-dl')),
            'control: an address under a rule for the whole domain says that a move makes an application for it');
        await doorButton('Readers').click();
        report(/DockFlare makes one at Cloudflare/.test(await asked()) && /the one for \*\.example\.org and its keys for machines\. That one keeps deciding for the other names/.test(await asked()),
            'control: the question says that an application is made and the old one stays', (await asked()).slice(0, 200));
        await confirmChange(page, '/ui/gate/account/door');
        sent = await changesSent(page);
        model = await overview();
        report(sent.length === 1 && sent[0].method === 'POST' && sent[0].path === '/access/apps' && sent[0].body.domain === 'photos.example.org'
            && sent[0].body.type === 'self_hosted' && sent[0].body.policies.length === 1 && sent[0].body.policies[0].decision === 'allow',
            'control: one application is made, for that name only, with a copy of the rules', sentLines(sent).join(', '));
        report(address(model, 'cf:photos.example.org').door === address(model, 'cf:books.example.org').door
            && address(model, 'cf:lab.example.org').door !== address(model, 'cf:photos.example.org').door
            && /An Access application was made for it at Cloudflare/.test(await notice()),
            'control: only that name moves, and the page says an application was made', await notice());
        await page.locator('#gate [data-g="notice"] [data-act="acc-undo"]').click();
        report(/removes the Access application it made/.test(await asked()), 'control: Undo says it removes the application it made');
        await confirmChange(page, '/ui/gate/account/undo');
        sent = await changesSent(page);
        model = await overview();
        report(sent.length === 2 && sent[1].method === 'DELETE' && /^\/access\/apps\/[^/]+$/.test(sent[1].path)
            && address(model, 'cf:photos.example.org').door === address(model, 'cf:lab.example.org').door,
            'control: Undo removes that application again and nothing else', sentLines(sent).join(', '));

        // --- an application whose rules are links to shared ones -----------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:album.example.org');
        const linked = await page.locator(dock + ' button[data-act="acc-door"]').evaluateAll((buttons) => buttons.map((button) => ({
            name: button.textContent.trim(), off: button.disabled, why: button.title,
        })));
        const open = linked.filter((button) => !button.off);
        report(open.length === 1 && open[0].name === 'Door for all of example.org'
            && linked.filter((button) => button.off).every((button) => /only moves behind a door that is made of shared rules/.test(button.why)),
            'control: an application made of shared rules is only offered doors made of shared rules', JSON.stringify(linked.map((b) => b.name + (b.off ? ' (off)' : ''))));
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        report(await page.locator(dock + ' .g-scope').count() === 0 && !/applications use it/.test(await text(dock + ' .g-ed')),
            'control: a shared rule that one application uses needs no warning');
        await page.locator(dock + ' [data-act="acc-cancel"]').click();
        await doorButton('Door for all of example.org').click();
        await confirmChange(page, '/ui/gate/account/door');
        sent = await changesSent(page);
        report(sent.length === 1 && sent[0].method === 'PUT' && sent[0].path === '/access/apps/acc-album'
            && JSON.stringify(sent[0].body.policies) === JSON.stringify(['pol-owner-only']) && sent[0].body.name === 'Album',
            'control: such an application is pointed at the other shared rule, with all its settings sent along', sentLines(sent).join(', '));
        await pick(page, 'cf:lab.example.org');
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        report(/This is a shared rule\. 3 applications use it, and the change applies to all of them/.test(await text(dock + ' .g-ed')),
            'control: the list of a shared rule says how many applications it changes', (await text(dock + ' .g-ed')).slice(-200));

        // --- what cannot be changed says why ----------------------------------------------------------------
        await load(page, 'account');
        await page.route('**/ui/gate/overview**', async (route) => {
            const response = await route.fetch();
            const body = await response.json();
            body.services.forEach((service) => {
                if (service.id === 'cf:books.example.org') Object.assign(service.control, { mode: '', why: 'blocks' });
                if (service.id === 'cf:status.example.org') Object.assign(service.control, { mode: '', why: 'settings', lists: false });
            });
            await route.fulfill({ response, json: body });
        });
        await page.reload({ waitUntil: 'load' });
        await page.waitForTimeout(600);
        await pick(page, 'cf:books.example.org');
        report(await page.locator(dock + ' button[data-act="acc-door"]').count() === 0 && /One of its rules blocks people/.test(await text(dock + ' .g-dl'))
            && await page.locator(dock + ' [data-act="acc-edit"]').count() === 1,
            'control: an address with a blocking rule keeps its door, and says why', (await text(dock + ' .g-dl')).slice(-200));
        await pick(page, 'cf:status.example.org');
        report(await page.locator(dock + ' button[data-act="acc-door"]').count() === 0 && /has settings DockFlare does not know/.test(await text(dock + ' .g-dl')),
            'control: an application with settings DockFlare does not know is left alone, and says why');
        await page.unroute('**/ui/gate/overview**');

        // --- changed at Cloudflare since the page drew it ---------------------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await page.route('**/ui/gate/overview**', (route) => route.abort());
        const other = await openPage(browser, SCREENS[0]);
        await load(other, 'account');
        await page.unroute('**/ui/gate/overview**');
        await page.route('**/ui/gate/overview**', (route) => route.abort());
        await pick(other, 'cf:notes.example.org');
        await other.locator(dock + ' button[data-act="acc-door"]', { hasText: 'Readers' }).click();
        await confirmChange(other, '/ui/gate/account/door');
        await other.context().close();
        page.problems.length = 0;
        await doorButton('Household').click();
        await page.unroute('**/ui/gate/overview**');
        await confirmChange(page, '/ui/gate/account/door');
        sent = await changesSent(page);
        report(/It has changed at Cloudflare since this page drew it, so nothing was sent/.test(await notice()) && sent.length === 1,
            'control: a page that is out of date changes nothing', await notice());
        await page.waitForTimeout(600);
        report(await chosenDoor(page) === 'Readers', 'control: and then it shows what stands at Cloudflare now', await chosenDoor(page));
        page.problems.length = 0;

        // --- Cloudflare says no, or stops part of the way ------------------------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await page.request.get(base + '/__sample/read-only/1');
        await doorButton('Readers').click();
        await confirmChange(page, '/ui/gate/account/door');
        report(/Cloudflare refused the change/.test(await notice()) && /Access: Apps and Policies/.test(await notice())
            && await chosenDoor(page) === 'Owner' && await page.locator('#gate [data-act="acc-undo"]').count() === 0,
            'control: a token that may only read is named as the reason, and nothing is changed', await notice());
        await page.request.get(base + '/__sample/read-only/0');
        await page.request.get(base + '/__sample/writes-left/2');
        await doorButton('The rules for Intranet').click();
        await confirmChange(page, '/ui/gate/account/door');
        report(/Cloudflare stopped after 2 of 4 steps/.test(await notice()) && await page.locator('#gate [data-g="notice"] [data-act="acc-undo"]').count() === 1,
            'control: a change that stops part of the way says how far it got and offers Undo', await notice());
        await page.request.get(base + '/__sample/writes-left/off');
        await page.locator('#gate [data-g="notice"] [data-act="acc-undo"]').click();
        await confirmChange(page, '/ui/gate/account/undo');
        model = await overview();
        report(/Taken back/.test(await notice()) && people(model, 'cf:notes.example.org') === 'mig@example.com'
            && address(model, 'cf:notes.example.org').door === address(model, 'cf:shop.example.org').door,
            'control: Undo takes the part that was made back', await notice());
        page.problems.length = 0;

        // --- while a change is on its way ------------------------------------------------------------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await page.route('**/ui/gate/account/door', async (route) => {
            await new Promise((resolve) => setTimeout(resolve, 700));
            await route.continue();
        });
        await doorButton('Readers').click();
        await page.locator('#dockflare-confirm-ok').click();
        await page.waitForTimeout(250);
        const waiting = {
            off: await page.locator(dock + ' button[data-act="acc-door"]:not([disabled])').count(),
            edit: await page.locator(dock + ' [data-act="acc-edit"]:not([disabled])').count(),
            says: /Sending the change to Cloudflare/.test(await text(dock + ' .g-dl')),
        };
        report(waiting.off === 0 && waiting.edit === 0 && waiting.says, 'control: while a change is on its way the buttons are off', JSON.stringify(waiting));
        await page.locator('#gate [data-g="notice"]').waitFor({ timeout: 15000 });
        await page.unroute('**/ui/gate/account/door');
        report(await chosenDoor(page) === 'Readers' && await page.locator(dock + ' button[data-act="acc-door"]:not([disabled])').count() > 0,
            'control: and they come back when it is done');
        report(page.problems.length === 0, 'control: no errors on the page', page.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'control', error.message.split('\n')[0]);
    }
    await page.request.get(base + '/__sample/read-only/0').catch(() => null);
    await page.request.get(base + '/__sample/writes-left/off').catch(() => null);
    await page.context().close();

    // The keyboard alone, and a phone.
    const keys = await openPage(browser, SCREENS[0]);
    try {
        await load(keys, 'account');
        await pick(keys, 'cf:notes.example.org');
        await keys.locator(dock + ' [data-act="acc-edit"]').focus();
        await keys.keyboard.press('Enter');
        await keys.keyboard.type('anna@example.com');
        await keys.keyboard.press('Enter');
        const typed = await keys.evaluate(() => ({
            chips: Array.from(document.querySelectorAll('#gate .g-ed .g-pc'), (chip) => chip.textContent.trim()).join(' / '),
            focus: document.activeElement.getAttribute('data-g'),
            box: document.activeElement.value,
        }));
        report(/anna@example\.com/.test(typed.chips) && typed.focus === 'who' && typed.box === '',
            'control, keyboard: Enter opens a list and adds what was typed, and the cursor stays in the box', JSON.stringify(typed));
        let reached = false;
        for (let step = 0; step < 12 && !reached; step += 1) {
            await keys.keyboard.press('Tab');
            reached = await keys.evaluate(() => document.activeElement.getAttribute('data-act') === 'acc-save');
        }
        await keys.keyboard.press('Enter');
        await keys.waitForTimeout(200);
        report(reached && /anna@example\.com gets in from now on/.test(await keys.evaluate(() => (document.querySelector('dialog[open]') || { textContent: '' }).textContent)),
            'control, keyboard: Tab reaches "Save the list", and Enter asks before anything is sent');
        report((await changesSent(keys)).length === 0, 'control, keyboard: nothing is sent before the answer');
        report(keys.problems.length === 0, 'control, keyboard: no errors on the page', keys.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'control, keyboard', error.message.split('\n')[0]);
    }
    await keys.context().close();

    const phone = await openPage(browser, SCREENS[1]);
    try {
        await load(phone, 'account');
        await pick(phone, 'cf:shop.example.org');
        report(await fits(phone) === '', 'control, phone: the doors of an address fit the screen', await fits(phone));
        await phone.locator(dock + ' [data-act="acc-edit"]').click();
        await phone.locator(dock + ' [data-g="who"]').fill('someone-with-a-rather-long-name@a-long-subdomain.example.org');
        await phone.keyboard.press('Enter');
        await phone.waitForTimeout(200);
        report(await fits(phone) === '', 'control, phone: an open list fits the screen', await fits(phone));
        const small = await phone.evaluate(() => Array.from(document.querySelectorAll('#gate .g-ed button, #gate .g-ed input[type="text"], #gate [data-act="acc-door"], #gate .g-edit'))
            .map((control) => {
                const box = control.getBoundingClientRect();
                const around = getComputedStyle(control, '::after');
                const grow = around.content !== 'none' && around.position === 'absolute' ? -2 * parseFloat(around.top || '0') : 0;
                return { what: control.getAttribute('data-act') || control.getAttribute('data-g'), height: Math.round(box.height + (grow > 0 ? grow : 0)) };
            }).filter((control) => control.height < 40));
        report(small.length === 0, 'control, phone: every button of the editor is big enough for a finger', JSON.stringify(small));
        report(phone.problems.length === 0, 'control, phone: no errors on the page', phone.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'control, phone', error.message.split('\n')[0]);
    }
    await phone.context().close();
}

// What an independent review of these changes found, as far as it shows on the page.
async function checkCareful(browser) {
    const page = await openPage(browser, SCREENS[0]);
    const dock = '#gate [data-g="dock"]';
    const text = (selector) => page.evaluate((sel) => {
        const el = document.querySelector(sel);
        return el ? el.textContent.replace(/\s+/g, ' ').trim() : '';
    }, selector);
    const notice = () => text('#gate [data-g="notice"]');
    const asked = () => text('dialog[open]');
    const doorButton = (name) => page.locator(dock + ' button[data-act="acc-door"]', { hasText: name });
    const posts = [];
    page.on('request', (request) => {
        if (request.method() === 'POST' && request.url().includes('/ui/gate/account/')) posts.push(request.url().split('/ui/gate/account/')[1]);
    });
    // Change what the page is told, to see how it draws things the sample account does not hold.
    const patched = async (change) => {
        await page.unroute('**/ui/gate/overview**').catch(() => null);
        await page.route('**/ui/gate/overview**', async (route) => {
            const response = await route.fetch();
            const body = await response.json();
            change(body);
            await route.fulfill({ response, json: body });
        });
        await page.reload({ waitUntil: 'load' });
        await page.waitForTimeout(700);
    };
    try {
        // --- a question that was closed with Escape is not sent with the next one ---------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await doorButton('Readers').click();
        report(/notes\.example\.org uses the door .Readers./.test(await asked()), 'careful: the question about a move opens');
        await page.keyboard.press('Escape');
        await page.waitForTimeout(250);
        report(await page.locator('dialog[open]').count() === 0 && posts.length === 0, 'careful: Escape closes the question and sends nothing',
            posts.join(', '));
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        await page.locator(dock + ' [data-g="who"]').fill('kim@example.org');
        await page.locator(dock + ' [data-act="acc-save"]').click();
        report(/kim@example\.org gets in from now on/.test(await asked()), 'careful: the next question is about the list', (await asked()).slice(0, 120));
        await confirmChange(page, '/ui/gate/account/list');
        await page.waitForTimeout(400);
        let sent = await changesSent(page);
        report(posts.join(',') === 'list' && sent.length === 1 && /\/policies\//.test(sent[0].path),
            'careful: saying yes to it sends the list and not the move that was closed before', posts.join(', ') + ' | ' + sentLines(sent).join(', '));
        // The same with the other way to close a dialog without an answer.
        posts.length = 0;
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await doorButton('Readers').click();
        await page.evaluate(() => document.querySelector('dialog[open]').close());
        await page.waitForTimeout(250);
        await doorButton('Household').click();
        report(/uses the door .Household./.test(await asked()), 'careful: a second question shows its own text', (await asked()).slice(0, 90));
        await confirmChange(page, '/ui/gate/account/door');
        report(posts.length === 1 && await chosenDoor(page) === 'Household', 'careful: and only that one is sent', posts.join(', '));
        page.problems.length = 0;

        // --- a list change that stops part of the way keeps saying so --------------------------------
        posts.length = 0;
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        await page.locator(dock + ' [data-g="who"]').fill('kim@example.org');
        await page.locator(dock + ' input[name="g-scope"][value="door"]').check();
        await page.request.get(base + '/__sample/writes-left/1');
        await page.locator(dock + ' [data-act="acc-save"]').click();
        await confirmChange(page, '/ui/gate/account/list');
        await page.waitForTimeout(900);
        report(/Cloudflare stopped after 1 of 2 steps/.test(await notice()) && !/nothing was sent/.test(await notice())
            && await page.locator('#gate [data-g="notice"] [data-act="acc-undo"]').count() === 1 && await page.locator(dock + ' .g-ed').count() === 0,
            'careful: a list change that stopped part of the way says so, closes the list and offers Undo', await notice());
        await page.request.get(base + '/__sample/writes-left/off');
        await page.locator('#gate [data-g="notice"] [data-act="acc-undo"]').click();
        await confirmChange(page, '/ui/gate/account/undo');
        report(/Taken back/.test(await notice()), 'careful: and Undo takes that part back', await notice());
        page.problems.length = 0;

        // --- an answer that is not the gate's own is not read as "sign in again" ----------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        await page.locator(dock + ' [data-g="who"]').fill('kim@example.org');
        await page.route('**/ui/gate/account/list', (route) => route.fulfill({ status: 500, contentType: 'text/html', body: '<h1>Internal Server Error</h1>' }));
        await page.locator(dock + ' [data-act="acc-save"]').click();
        await confirmChange(page, '/ui/gate/account/list');
        await page.unroute('**/ui/gate/account/list');
        await page.waitForTimeout(500);
        report(/a fault of its own, so it is not known whether the change was made/.test(await notice()) && await page.locator(dock + ' .g-ed').count() === 0,
            'careful: when DockFlare itself fails, the page says that it does not know how far the change got', await notice());
        page.problems.length = 0;

        // --- a name under a wildcard: what the new application takes over ------------------------------
        await load(page, 'account');
        await pick(page, 'cf:photos.example.org');
        await doorButton('Readers').click();
        report(/DockFlare makes one at Cloudflare/.test(await asked()) && /It gets the settings of the one for \*\.example\.org and its keys for machines/.test(await asked()),
            'careful: before an application is made, the page says what it takes over from the wildcard one', (await asked()).slice(0, 260));
        await page.locator('#dockflare-confirm-cancel').click();

        // --- what the sample account does not hold: told to the page by hand --------------------------
        await load(page, 'account');
        await patched((body) => {
            body.services.forEach((service) => {
                if (service.id === 'cf:notes.example.org') service.rules[0].twins_out = 2;
                if (service.id === 'cf:album.example.org') Object.assign(service.rules[0], { kept: 'Family', people: false });
                if (service.id === 'cf:photos.example.org') Object.assign(service.control, { mode: '', why: 'over_settings' });
            });
        });
        await pick(page, 'cf:notes.example.org');
        await page.locator(dock + ' [data-act="acc-edit"]').click();
        report(/A shared rule is among them\. 2 applications that do not stand behind this door use it too/.test(await text(dock + ' .g-scope')),
            'careful: the whole door says where a shared rule behind it reaches further', (await text(dock + ' .g-scope')).slice(-170));
        await page.locator(dock + ' [data-g="who"]').fill('kim@example.org');
        await page.locator(dock + ' input[name="g-scope"][value="door"]').check();
        await page.locator(dock + ' [data-act="acc-save"]').click();
        report(/2 applications that do not stand behind this door use it too/.test(await asked()), 'careful: and the question says it once more',
            (await asked()).slice(0, 300));
        await page.locator('#dockflare-confirm-cancel').click();
        await pick(page, 'cf:album.example.org');
        report(/DockFlare keeps this rule for its own Access Group .Family./.test(await text(dock + ' .g-rules'))
            && await page.locator(dock + ' [data-act="acc-edit"]').count() === 0,
            'careful: a rule DockFlare keeps for its own Access Group says where it is changed', (await text(dock + ' .g-rules')).slice(-170));
        await pick(page, 'cf:photos.example.org');
        report(await page.locator(dock + ' button[data-act="acc-door"]').count() === 0
            && /The Access application for \*\.example\.org decides for it, and that one has settings DockFlare does not know/.test(await text(dock + ' .g-dl')),
            'careful: no application is made after a wildcard one with settings DockFlare does not know', (await text(dock + ' .g-dl')).slice(-220));
        await page.unroute('**/ui/gate/overview**');

        // --- a change that can no longer be taken back, and one nobody could check -------------------
        await load(page, 'account');
        await pick(page, 'cf:notes.example.org');
        await doorButton('Readers').click();
        await confirmChange(page, '/ui/gate/account/door');
        await patched((body) => { if (body.account && body.account.change) body.account.change.stale = true; });
        await pick(page, 'cf:notes.example.org');
        report(/It has been changed at Cloudflare since, so it can no longer be taken back from here/.test(await text(dock + ' .g-chg'))
            && await page.locator('#gate [data-act="acc-undo"]').count() === 0,
            'careful: a change that was changed again at Cloudflare is shown without Undo', await text(dock + ' .g-chg'));
        await patched((body) => { if (body.account && body.account.change) body.account.change.unchecked = true; });
        await pick(page, 'cf:notes.example.org');
        await page.locator(dock + ' [data-act="acc-undo"]').first().click();
        report(/DockFlare could not read Cloudflare after this change/.test(await asked()),
            'careful: where nothing tells whether it changed since, Undo says so before it puts the old back', (await asked()).slice(0, 260));
        await page.locator('#dockflare-confirm-cancel').click();
        await page.unroute('**/ui/gate/overview**');
        report(page.problems.length === 0, 'careful: no errors on the page', page.problems.slice(0, 3).join('; '));
    } catch (error) {
        report(false, 'careful', error.message.split('\n')[0]);
    }
    await page.request.get(base + '/__sample/writes-left/off').catch(() => null);
    await page.context().close();
}

async function checkKeyboard(browser) {
    const page = await openPage(browser, SCREENS[0]);
    try {
        const model = await load(page, 'full');
        const rows = () => page.evaluate(() => document.querySelectorAll('#gate .g-row').length);

        await page.keyboard.press('Control+k');
        await page.keyboard.type('graf');
        await page.waitForTimeout(300);
        report(await rows() === 1, 'keyboard: Ctrl+K and typing finds one address', String(await rows()));
        await page.keyboard.press('Escape');
        await page.waitForTimeout(300);
        report(await rows() === model.services.length, 'keyboard: Escape shows all addresses again');

        // Tab walks the picture from left to right: who is knocking, the checks, then the addresses.
        let reached = false;
        let steps = 0;
        while (!reached && steps < 80) {
            await page.keyboard.press('Tab');
            steps += 1;
            reached = await page.evaluate(() => !!document.activeElement && document.activeElement.matches('#gate .g-pick'));
        }
        report(reached, 'keyboard: Tab reaches an address', steps + ' steps');
        const address = await page.evaluate(() => document.activeElement.dataset.id || '');
        await page.keyboard.press('Enter');
        await page.waitForTimeout(300);
        const state = await page.evaluate(() => ({
            current: (document.querySelector('#gate .g-row.cur .g-pick') || { dataset: {} }).dataset.id || '',
            focus: document.activeElement.dataset.id || '',
            ring: getComputedStyle(document.activeElement).outlineStyle,
        }));
        report(state.current === address && state.focus === address, 'keyboard: Enter chooses the address and keeps the focus');
        report(state.ring !== 'none', 'keyboard: the focused address is marked');
    } catch (error) {
        report(false, 'keyboard', error.message.split('\n')[0]);
    }
    await page.context().close();
}

// The pages in front of the dashboard share its type, and their main button its colour.
async function looksLikeTheRest(page, mainButton) {
    return page.evaluate((selector) => {
        // Colours come back in more than one notation, so they are compared as painted.
        const painted = (color) => {
            const canvas = document.createElement('canvas');
            canvas.width = canvas.height = 1;
            const context = canvas.getContext('2d');
            context.fillStyle = color;
            context.fillRect(0, 0, 1, 1);
            return Array.from(context.getImageData(0, 0, 1, 1).data);
        };
        const probe = document.createElement('i');
        probe.style.background = 'var(--df-ink)';
        document.body.appendChild(probe);
        const ink = painted(getComputedStyle(probe).backgroundColor);
        probe.remove();
        const button = document.querySelector(selector);
        if (!button || !/IBM Plex Sans/.test(getComputedStyle(document.body).fontFamily)) return false;
        return painted(getComputedStyle(button).backgroundColor).every((value, at) => Math.abs(value - ink[at]) <= 3);
    }, mainButton);
}

async function fits(page) {
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    return overflow <= 0 ? '' : overflow + 'px too wide';
}

async function checkSignIn(browser) {
    for (const screen of SCREENS) {
        const page = await openPage(browser, screen);
        const name = 'sign-in, ' + screen.name;
        try {
            await page.goto(base + '/__sample/load/login', { waitUntil: 'load' });
            report(new URL(page.url()).pathname === '/login', name + ': nothing is shown before signing in', page.url());
            report(await looksLikeTheRest(page, '.df-btn-primary'), name + ': the page has the same look as the rest');
            const wide = await fits(page);
            report(!wide, name + ': the page fits the screen', wide);
            if (shots) await page.screenshot({ path: path.join(shots, 'login-' + screen.name + '.png'), fullPage: true });
            // DockFlare allows six attempts a minute, so only one screen signs in.
            if (screen === SCREENS[0]) {
                await page.fill('input[name="username"]', 'admin');
                await page.fill('input[name="password"]', 'not the password');
                await Promise.all([page.waitForNavigation(), page.click('button[type="submit"]')]);
                const refused = new URL(page.url()).pathname === '/login' && await page.locator('.df-flash-error').count() === 1;
                report(refused, name + ': a wrong password stays out and says so', page.url());
                await page.fill('input[name="password"]', 'preview');
                await Promise.all([page.waitForNavigation(), page.click('button[type="submit"]')]);
                report(await page.locator('#gate').count() === 1, name + ': the right password opens the dashboard', page.url());
            }
            report(page.problems.length === 0, name + ': no errors on the pages', page.problems.slice(0, 3).join('; '));
        } catch (error) {
            report(false, name, error.message.split('\n')[0]);
        }
        await page.context().close();
    }
}

// The sign-in page draws an animation beside the form, unless the visitor asked for less motion.
async function checkSignInMotion(browser) {
    const page = await openPage(browser, SCREENS[0], true);
    try {
        await page.goto(base + '/__sample/load/login', { waitUntil: 'load' });
        await page.waitForTimeout(2500);
        const drawn = await page.evaluate(() => {
            const canvas = document.getElementById('df-portal-canvas');
            const pixels = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data;
            for (let at = 3; at < pixels.length; at += 4) if (pixels[at] > 40) return true;
            return false;
        });
        report(drawn && page.problems.length === 0, 'sign-in: the animation runs without errors', page.problems.slice(0, 2).join('; ') || (drawn ? '' : 'nothing was drawn'));
    } catch (error) {
        report(false, 'sign-in: the animation', error.message.split('\n')[0]);
    }
    await page.context().close();
}

// Walks the wizard up to its last page and stops there: the last button would
// write the configuration and start DockFlare's background work.
async function checkSetup(browser) {
    for (const screen of SCREENS) {
        const page = await openPage(browser, screen);
        const name = 'setup, ' + screen.name;
        const step = async (expected, label) => {
            const pathname = new URL(page.url()).pathname;
            const wide = await fits(page);
            report(pathname === expected && !wide, name + ': ' + label, pathname === expected ? wide : 'at ' + pathname);
            if (shots) await page.screenshot({ path: path.join(shots, 'setup-' + expected.split('/').pop() + '-' + screen.name + '.png'), fullPage: true });
        };
        const next = () => Promise.all([page.waitForNavigation(), page.click('form button[type="submit"], form input[type="submit"]')]);
        try {
            await page.goto(base + '/__sample/load/setup', { waitUntil: 'load' });
            await step('/setup/step1', 'a fresh install starts with the wizard');
            report(await looksLikeTheRest(page, 'form .btn-primary'), name + ': the wizard has the same look as the rest');
            await page.fill('input[name="username"]', 'admin');
            await page.fill('input[name="password"]', 'a password for the preview');
            await page.fill('input[name="confirm_password"]', 'a password for the preview');
            await next();
            await step('/setup/step2', 'step 2 asks for the Cloudflare details');
            await page.fill('input[name="cf_api_token"]', 'sample-token');
            await page.fill('input[name="cf_account_id"]', 'sample-account');
            await next();
            await step('/setup/step3', 'step 3 follows once Cloudflare accepts the details');
            await next();
            await step('/setup/step4', 'step 4 sums up what was entered');
            const summary = await page.locator('table').innerText();
            report(/dockflare-tunnel/.test(summary) && /sample-account/.test(summary), name + ': the summary shows the choices', summary.replace(/\s+/g, ' ').slice(0, 80));
            report(!/sample-token|a password for the preview/.test(await page.content()), name + ': the summary keeps the token and the password to itself');
            await page.goto(base + '/setup/restore', { waitUntil: 'load' });
            await step('/setup/restore', 'the restore page opens');
            report(page.problems.length === 0, name + ': no errors on the pages', page.problems.slice(0, 3).join('; '));
        } catch (error) {
            report(false, name, error.message.split('\n')[0]);
        }
        await page.context().close();
    }
}

(async () => {
    if (shots) fs.mkdirSync(shots, { recursive: true });
    const browser = await chromium.launch();
    try {
        const probe = await browser.newPage();
        try {
            await probe.goto(base + '/__sample/requests', { timeout: 5000 });
        } catch (error) {
            console.error('No preview answers on ' + base + '. Start it with: python dockflare/dev/preview.py');
            process.exitCode = 2;
            return;
        } finally {
            await probe.close();
        }
        for (const scenario of DASHBOARDS) {
            for (const screen of SCREENS) await checkDashboard(browser, scenario, screen);
        }
        await checkDoorSwitch(browser);
        await checkDevices(browser);
        await checkAccount(browser);
        await checkControl(browser);
        await checkCareful(browser);
        await checkKeyboard(browser);
        await checkSignIn(browser);
        await checkSignInMotion(browser);
        await checkSetup(browser);
        // Leave the preview the way a person expects to find it.
        await (await browser.newPage()).goto(base + '/__sample/load/full');
    } finally {
        await browser.close();
    }
    console.log(failures ? '\n' + failures + ' check(s) failed.' : '\nAll checks passed.');
    if (failures) process.exitCode = 1;
})();
