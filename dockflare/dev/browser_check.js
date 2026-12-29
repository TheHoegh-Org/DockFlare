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
const DASHBOARDS = ['full', 'doors', 'nolog', 'empty', 'big', 'hostile'];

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
        .map((request) => request.method + ' ' + request.url.replace(/^.*\/access\//, '/access/'));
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
