# DockFlare: Automates Cloudflare Tunnel ingress from Docker labels.
# Copyright (C) 2025 ChrispyBacon-Dev <https://github.com/ChrispyBacon-dev/DockFlare>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# dockflare/dev/preview.py
"""Look at DockFlare's web interface without Docker and without Cloudflare.

    python dockflare/dev/preview.py              the full sample, on http://127.0.0.1:5055
    python dockflare/dev/preview.py doors        another scenario
    python dockflare/dev/preview.py --port 8000

The interface is the real one; what it shows comes from sample.py. Nothing
is sent to Docker or Cloudflare, so every button can be tried. It listens on
this machine only and, except in the "login" scenario, asks for no sign-in.

While it runs, these addresses help with trying things out:
    /__sample/load/<scenario>    switch scenario without a restart
    /__sample/requests           what Cloudflare would have been asked so far
    /__sample/changes            the changes it would have been asked for, each with what was sent
    /__sample/fail-writes/1      make every change at Cloudflare fail (0 to stop)
    /__sample/read-only/1        let Cloudflare refuse every change, like a token that may only read (0 to stop)
    /__sample/writes-left/2      let Cloudflare take two more changes and fail the ones after (off to stop)
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sample  # noqa: E402  pylint: disable=wrong-import-position


def add_sample_routes(world):
    """Answer the /__sample/ addresses, in every scenario.

    They are answered before DockFlare looks at the request, because in the
    "login" and "setup" scenarios DockFlare sends every other address to its
    sign-in page or its wizard.
    """
    from flask import jsonify, redirect, request
    from flask_login import logout_user

    def sample_routes():
        parts = request.path.strip("/").split("/")
        if parts[0] != "__sample":
            return None
        action, value = (parts[1:3] + ["", ""])[:2]
        if action == "load" and value in sample.SCENARIOS:
            logout_user()
            world.load(value)
            return redirect("/")
        if action == "requests":
            return jsonify([{"method": method, "url": url, "params": params}
                            for method, url, params in world.cloudflare.seen[-200:]])
        if action == "changes":
            return jsonify([{"method": method, "path": path, "body": body}
                            for method, path, body in world.cloudflare.sent[-200:]])
        if action == "fail-writes" and value in ("0", "1"):
            world.cloudflare.fail_writes = value == "1"
            return jsonify({"fail_writes": world.cloudflare.fail_writes})
        if action == "read-only" and value in ("0", "1"):
            world.cloudflare.read_only = value == "1"
            return jsonify({"read_only": world.cloudflare.read_only})
        if action == "writes-left" and (value == "off" or value.isdigit()):
            world.cloudflare.writes_left = None if value == "off" else int(value)
            return jsonify({"writes_left": world.cloudflare.writes_left})
        return jsonify({"error": "unknown sample address", "scenarios": sorted(sample.SCENARIOS)}), 404

    world.app.before_request_funcs.setdefault(None, []).insert(0, sample_routes)


def main(argv=None):
    scenarios = "\n".join("  %-10s %s" % (name, text) for name, text in sample.SCENARIOS.items())
    parser = argparse.ArgumentParser(
        description="Run DockFlare's web interface on sample data. Nothing is sent to Docker or Cloudflare.",
        epilog="scenarios:\n" + scenarios, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scenario", nargs="?", default="full", choices=list(sample.SCENARIOS), metavar="scenario",
                        help="what to show (default: full)")
    parser.add_argument("--port", type=int, default=5055, help="port to listen on (default: 5055)")
    args = parser.parse_args(argv)

    world = sample.install().load(args.scenario)
    add_sample_routes(world)

    print("DockFlare preview, scenario \"%s\": http://127.0.0.1:%d" % (args.scenario, args.port))
    if args.scenario == "login":
        print("Sign in with %s / %s" % (sample.LOGIN_USERNAME, sample.LOGIN_PASSWORD))
    print("Sample data only. Stop with Ctrl+C.", flush=True)

    from waitress import serve
    serve(world.app, host="127.0.0.1", port=args.port, threads=16)


if __name__ == "__main__":
    main()
