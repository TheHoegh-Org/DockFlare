# Trying DockFlare's web UI without Docker or Cloudflare

Everything in this folder is for development. None of it is part of the image: the Dockerfile copies `dockflare/app` only.

The tests and the preview run DockFlare's real web application on sample data. Docker and Cloudflare are replaced by stand-ins inside the same process (`sample.py`). Nothing leaves the machine, every button can be pressed, and the files DockFlare writes go to a temporary folder that is removed again.

## Setup

Python 3.13, as in the image:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r dockflare/requirements.txt
```

All commands below are run from the root of the repository.

## Tests

```bash
python -m unittest discover -s dockflare/dev -p "test_*.py"
```

| File | What it covers |
| --- | --- |
| `test_gate.py` | The model behind the gate view (`app/core/gate_overview.py`) and the reader of Cloudflare's sign-in log (`app/core/access_log.py`), on small hand-made inputs. |
| `test_gate_routes.py` | The same through DockFlare's own routes: what the dashboard is sent, which requests a door switch sends to Cloudflare, and what is left behind when Cloudflare refuses. Also that the dashboard, the sign-in page and the other pages render. |
| `test_gate_devices.py` | Your own devices (`app/core/warp_status.py`, `private_access.py`, `device_door.py`): what is read about the devices and their profile, which routes sharing a container writes and removes at Cloudflare, that a route follows its container when it stops, starts or gets a new address, that stopping is never undone, and the door "Only my devices". |
| `test_gate_account.py` | The rest of the Cloudflare account (`app/core/account_inventory.py`, `account_gate.py`): that reading the account changes nothing, where every name leads, which Access application decides for it, the kinds of door made at Cloudflare, service tokens, private networks and the device profiles that carry them, what is noted as wrong or left over, what happens when the token may not read a part, and that a key in an address never reaches the page. |
| `test_gate_control.py` | Changing what was made at Cloudflare (`app/core/account_control.py`): which addresses can be moved and which lists changed, the exact requests of a move for every kind of application, that settings and service-token rules are sent back untouched, every refusal, that nothing is sent when the application changed since the page drew it, what happens when Cloudflare stops part of the way or does not answer, that sign-in methods and rules change in an order that never opens wider than either door, and that Undo puts back what stood there. |

## Preview

```bash
python dockflare/dev/preview.py                    # http://127.0.0.1:5055
python dockflare/dev/preview.py doors --port 8000
```

It listens on this machine only.

| Scenario | What it shows |
| --- | --- |
| `full` | Seven addresses behind the common kinds of door, with a day of sign-ins. |
| `doors` | One address for every kind of door and every remark the gate can show. |
| `nolog` | Like `full`, but the API token may not read the sign-in log. |
| `empty` | Nothing is published yet. |
| `big` | Like `full`, with fourteen more addresses. |
| `hostile` | Like `full`, with names and addresses that try to inject markup. |
| `warp` | Like `full`, with three enrolled devices, two containers shared privately and one address behind the door "Only my devices". The device profile still leaves Docker's network outside the client. |
| `nodevices` | Like `warp`, but the API token may not read devices or their settings. |
| `account` | Like `warp`, with a Cloudflare account full of things that were made outside DockFlare (`sample_account.py`): tunnels on other machines of which one is down and one deleted, an Access application for a whole domain, a webhook path with a key in it, service tokens of which one ran out, names that do not go through Cloudflare, and a home network behind a WARP Connector with four device profiles. Its Access applications come in every form the gate changes: rules of their own, links to shared policies, several names in one application, and names that only a wildcard application decides for. |
| `login` | Like `full`, with the sign-in page in front. Sign in with `admin` and `preview`. |
| `setup` | A fresh install: the setup wizard. |

While the preview runs, these addresses help with trying things out:

| Address | What it does |
| --- | --- |
| `/__sample/load/<scenario>` | Switches scenario without a restart. |
| `/__sample/requests` | Lists what Cloudflare would have been asked so far. |
| `/__sample/changes` | Lists the changes it would have been asked for, each with what was sent. |
| `/__sample/fail-writes/1` | Makes every change at Cloudflare fail. `0` turns it off again. |
| `/__sample/read-only/1` | Lets Cloudflare refuse every change, like a token that may only read. `0` turns it off again. |
| `/__sample/writes-left/2` | Lets Cloudflare take two more changes and fail the ones after, to see a change stop part of the way. `off` turns it off again. |

The wizard's last button works: it writes the configuration to the temporary folder and leads on to the sign-in page. It also starts DockFlare's background work, which the stand-ins are not made for, so the terminal fills with errors from the Docker listener. Restart the preview when you are done with the wizard.

## Browser check

`browser_check.js` opens a running preview in Chromium and tries what the tests above cannot see: that every scenario draws on a wide and on a phone-sized screen without script errors, that names stay text, that nothing is wider than the screen, that a door can be switched and a refused switch is explained, that a container can be shared with your devices and un-shared again, that the rest of the account is drawn with its tunnels, rules and private networks and that looking at it changes nothing, that an address made at Cloudflare can be moved behind another door, a list changed and both taken back, what the page says when Cloudflare refuses or stops part of the way, that the gate can be used from the keyboard, that the sign-in page and its animation work, and that the setup wizard works up to its last page.

It needs Playwright, which is not one of DockFlare's dependencies:

```bash
npm install --no-save playwright
npx playwright install chromium

python dockflare/dev/preview.py &
node dockflare/dev/browser_check.js                 # add --shots <folder> to keep a picture of every page
```

The check switches the preview from scenario to scenario, so do not use that preview for anything else while it runs.

## What this does not show

The stand-in for Cloudflare answers the way DockFlare's code expects it to. That is not proof of how Cloudflare itself answers. A change to what DockFlare asks of Cloudflare still has to be tried against a real account.

That goes for the devices side in particular. Its requests were written from Cloudflare's API reference: the device list, the device settings, the Split Tunnel lists, device posture checks, and the routes under `teamnet/routes` and `zerotrust/routes/hostname`. Its Docker half was tried against a real Docker daemon (the fields of a container listing, the name `<container>.<network>` in Docker's DNS, and the events that wake the sync). What only reads has since been run against one live account, with every other kind of request blocked: the device list, the device settings, the Split Tunnel lists, device posture checks, and the reader of the whole account (`app/core/account_inventory.py`). Every one of those requests was answered. Nothing that writes has been run against a live account: not the routes of private sharing, not the device check, not a door switch, and not the changes of what was made at Cloudflare (`app/core/account_control.py`).

Those last ones touch Access applications that DockFlare did not make, so they were prepared with more care than a stand-in gives. The saved, read-only answers of that live account were run through the same code without sending anything: every possible move of every address behind every door was worked out, the requests were checked against what Cloudflare's API reference lets a request hold, and every list was changed on paper. The same answers were then loaded into the stand-in, and the code carried out every one of those moves and changes there and took it back again, also when the stand-in stopped after any number of requests, and when it carried out every request without answering. Each time the stand-in held afterwards what it held before. That shows the requests are well-formed for the applications of one account and that the steps and their undo fit together. It does not show how Cloudflare answers them. One request deserves a word of its own. Where a move has to change what the sign-in page of an application offers, the application is sent with all its settings and without `policies`. The API reference marks that field as optional and does not say what leaving it out does. The stand-in keeps the rules then. Should Cloudflare drop them, `account_control.py` notices right after the request, puts them back with what they held, and goes on with the new ids. Taking such a change back sends the same kind of request and is watched the same way. Try the first change on an address that does not matter, and look at the application in Zero Trust afterwards.

Only Docker and Cloudflare have stand-ins. There is no Redis, so the stream that pushes changes to open pages is off and the browser's console says so; the gate still asks again by itself once a minute. E-mail is not set up, so the e-mail page looks as it does on an install without e-mail and its figures do not load.
