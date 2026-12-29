"""An invented Cloudflare account, for the "account" scenario of the sample world.

It holds what people set up at Cloudflare by hand, outside DockFlare: tunnels
on other machines, the names that point at them, Access applications in
front, a WARP Connector that carries a home network, service tokens and device
profiles. There is one of everything the gate has a remark for.

Nothing here is real. Names are example.org, addresses come from the ranges
kept for documentation, and the "key" in a path is made up.
"""
import datetime

NAS = "22222222-0000-4000-8000-000000000002"
OFFICE = "33333333-0000-4000-8000-000000000003"
SPARE = "44444444-0000-4000-8000-000000000004"
OLD_LAB = "55555555-0000-4000-8000-000000000005"
CONNECTOR = "66666666-0000-4000-8000-000000000006"

HOME_NETWORK = "192.168.10.0/24"
HOME_ROUTE = "route-home-0001"
# A key that someone put in an address. The gate must never show it, anywhere.
HOOK_KEY = "k3y0000example0000not0000real0000"

TOKEN_BACKUP = {"id": "tok-backup-0001", "client_id": "aaaa1111bbbb2222cccc3333dddd4444.access", "name": "backup-job"}
TOKEN_OLD = {"id": "tok-old-0002", "client_id": "eeee5555ffff6666aaaa7777bbbb8888.access", "name": "old-script"}

# Parts of the account a token can be refused, and the address each is read from.
PARTS = ("tunnels", "connectors", "dns", "workers", "apps", "tokens", "idps", "routes", "profiles")


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000000Z")


def _connections(now, colos, version, connector, per_colo=2):
    return [{"id": "conn-%s-%d" % (colo, number), "uuid": "conn-%s-%d" % (colo, number), "colo_name": colo,
             "client_id": connector, "client_version": version, "origin_ip": "198.51.100.7",
             "opened_at": _iso(now - datetime.timedelta(hours=30)), "is_pending_reconnect": False}
            for colo in colos for number in range(per_colo)]


def tunnel_row(tunnel_id, name, now, status="healthy", colos=("cph01", "arn02"), version="2026.3.0",
               kind="cfd_tunnel", idle_days=None, deleted_days=None):
    """One tunnel, shaped like an entry of Cloudflare's tunnel list."""
    up = status in ("healthy", "degraded")
    created = now - datetime.timedelta(days=400)
    stopped = now - datetime.timedelta(days=idle_days) if idle_days is not None else None
    return {
        "id": tunnel_id, "name": name, "status": status, "tun_type": kind, "account_tag": "sample",
        "created_at": _iso(created), "remote_config": True, "metadata": {},
        "deleted_at": _iso(now - datetime.timedelta(days=deleted_days)) if deleted_days is not None else None,
        "conns_active_at": _iso(now - datetime.timedelta(hours=30)) if up else None,
        # A tunnel that never connected carries the day it was made here.
        "conns_inactive_at": None if up else _iso(stopped or created),
        "connections": _connections(now, colos, version, "connector-" + tunnel_id[:8]) if up else [],
    }


def own_tunnel_config(rules, private_routing=False):
    """What DockFlare keeps at Cloudflare for its own tunnel: one public hostname per managed rule."""
    ingress = []
    for item in rules.values():
        if item.get("status") == "pending_deletion" and not item.get("hostname"):
            continue
        row = {"hostname": item["hostname"], "service": item["service"], "originRequest": {}}
        if item.get("path"):
            row["path"] = item["path"]
        ingress.append(row)
    ingress.append({"service": "http_status:404"})
    return {"config": {"ingress": ingress, "warp-routing": {"enabled": bool(private_routing)}}}


def own_dns(rules, tunnel_id):
    """The DNS records DockFlare made for its managed rules, by zone id."""
    by_zone, seen = {}, set()
    for item in rules.values():
        name = str(item["hostname"]).lower()
        if name in seen:
            continue
        seen.add(name)
        by_zone.setdefault(item["zone_id"], []).append(
            {"id": "dns-own-%03d" % len(seen), "type": "CNAME", "name": name,
             "content": tunnel_id + ".cfargotunnel.com", "proxied": True, "ttl": 1})
    return by_zone


def default_profile(exclude, include):
    """The default device profile, with its Split Tunnels the way the profile itself lists them."""
    return {"policy_id": None, "default": True, "enabled": True, "gateway_unique_id": "sample",
            "service_mode_v2": {"mode": "warp"}, "fallback_domains": [],
            "exclude": [] if include else [{"address": item, "description": ""} for item in exclude],
            "include": [{"address": item, "description": ""} for item in include]}


def build(now, zone, idp_google, idp_pin, device_check, split_exclude):
    """Everything the invented account holds besides DockFlare's own things.

    zone is the id of example.org. Returns a dict: tunnels, deleted, connectors,
    configs (by tunnel id), dns and worker_routes (by zone id), worker_domains,
    apps, policies (the reusable rules) and routes (by id), tokens, idps,
    profiles and sign_ins.
    """
    def cname(number, name, tunnel_id):
        return {"id": "dns-acc-%03d" % number, "type": "CNAME", "name": name,
                "content": tunnel_id + ".cfargotunnel.com", "proxied": True, "ttl": 1}

    def address(number, name, to, proxied):
        return {"id": "dns-acc-%03d" % number, "type": "A", "name": name, "content": to, "proxied": proxied, "ttl": 1}

    def app(app_id, name, domains, policies, kind="self_hosted", session="24h", idps=(), **settings):
        """One Access application, with the settings Cloudflare lists for every one of them."""
        domains = [domains] if isinstance(domains, str) else list(domains)
        domains = [domain for domain in domains if domain]
        row = {"id": app_id, "type": kind, "name": name, "domain": domains[0] if domains else "",
               "self_hosted_domains": domains,
               "destinations": [{"type": "public", "uri": domain} for domain in domains],
               "session_duration": session, "allowed_idps": list(idps), "auto_redirect_to_identity": False,
               "app_launcher_visible": True, "enable_binding_cookie": False, "http_only_cookie_attribute": True,
               "options_preflight_bypass": False, "tags": [], "policies": policies}
        row.update(settings)
        for place, rule in enumerate(policies, 1):
            if isinstance(rule, dict):
                rule["precedence"] = place
        return row

    made = []

    def policy(name, decision, include, require=(), exclude=()):
        """A rule of one application's own."""
        made.append(name)
        return {"id": "pol-%02d-%s" % (len(made), name.lower().replace(" ", "-")), "name": name, "decision": decision,
                "include": list(include), "require": list(require), "exclude": list(exclude)}

    def email(value):
        return {"email": {"email": value}}

    hook = "books.example.org/hooks/%s/incoming" % HOOK_KEY
    # Rules that are kept once and can be used by several applications.
    reusable = {
        "pol-owner-only": {"id": "pol-owner-only", "name": "Owner only", "decision": "allow",
                           "include": [email("mig@example.com")], "require": [], "exclude": [],
                           "session_duration": "24h"},
        "pol-household": {"id": "pol-household", "name": "Household", "decision": "allow",
                          "include": [email("mig@example.com"), email("anna@example.com")], "require": [],
                          "exclude": []},
    }
    apps = [
        # No address of its own: this one decides for every name on example.org without an application.
        app("acc-wild", "Everything on example.org", "*.example.org", ["pol-owner-only"]),
        # Two applications that ask the same in rules of their own: one door. The first has two addresses.
        app("acc-shop", "Shop and files", ["shop.example.org", "files.example.org"],
            [policy("Owner", "allow", [email("mig@example.com")])], idps=[idp_google],
            custom_deny_url="https://example.org/no-entry", tags=["home"]),
        app("acc-notes", "Notes", "notes.example.org",
            [policy("Owner", "allow", [email("mig@example.com")])], idps=[idp_google]),
        # An application whose only rule is a link to a shared one.
        app("acc-album", "Album", "album.example.org", ["pol-household"]),
        app("acc-books", "Books", "books.example.org", [
            policy("Readers", "allow", [email("anna@example.com"), email("jonas@example.org")]),
            policy("Import script", "non_identity", [{"service_token": {"token_id": TOKEN_OLD["id"]}}]),
        ], idps=[idp_google]),
        # A part of an address that lets its sender in without sign-in, from two networks only.
        app("acc-hook", "Books: incoming webhook", hook,
            [policy("Webhook sender networks", "bypass",
                    [{"ip": {"ip": "203.0.113.0/24"}}, {"ip": {"ip": "198.51.100.0/24"}}])], session="0s"),
        # Three rules that do not ask the same.
        app("acc-intranet", "Intranet", "intranet.example.org", [
            policy("Owner on an own device", "allow", [email("mig@example.com")],
                   require=[{"device_posture": {"integration_uid": device_check}}]),
            policy("Staff from the office", "allow", [{"email_domain": {"domain": "example.com"}}],
                   require=[{"ip": {"ip": "203.0.113.7/32"}}]),
            policy("Partner with a code", "allow", [email("kim@partner.example")],
                   require=[{"login_method": {"id": idp_pin}}]),
        ], session="8h"),
        app("acc-status", "Status page", "status.example.org",
            [policy("Everyone", "bypass", [{"everyone": {}}])]),
        # Only a program with a key gets in here.
        app("acc-backup", "Backup API", "backup.example.org",
            [policy("Backup job", "non_identity", [{"service_token": {"token_id": TOKEN_BACKUP["id"]}}])]),
        # Made for a name that does not go through Cloudflare, so it is never asked.
        app("acc-mail", "Webmail", "mail.example.org",
            [policy("Staff", "allow", [{"email_domain": {"domain": "example.com"}}])]),
        # Made for a name that is gone.
        app("acc-ghost", "Old wiki", "retired.example.org", ["pol-owner-only"]),
        # Who may enrol a device in the team.
        app("acc-warp", "Warp Login App", "", [policy("Staff", "allow", [{"email_domain": {"domain": "example.com"}}])],
            kind="warp"),
    ]

    def profile(profile_id, name, precedence, match, exclude=(), include=()):
        return {"policy_id": profile_id, "name": name, "default": False, "enabled": True, "precedence": precedence,
                "match": match, "service_mode_v2": {"mode": "warp"}, "description": "",
                "exclude": [{"address": item, "description": ""} for item in exclude],
                "include": [{"address": item, "description": ""} for item in include]}

    phones = 'os.name in {"ios" "android"}'
    sign_ins = [
        # (minutes ago, application, address, who, let in, sign-in method)
        (12, "acc-books", "books.example.org", "anna@example.com", True, "google"),
        (47, "acc-backup", "backup.example.org", TOKEN_BACKUP["client_id"], True, "nonidentity"),
        (95, "acc-books", "books.example.org", "ukendt@example.net", False, "google"),
        (130, "acc-wild", "photos.example.org", "mig@example.com", True, "onetimepin"),
        (300, "acc-books", "books.example.org", "jonas@example.org", True, "google"),
    ]
    return {
        "tunnels": [
            tunnel_row(NAS, "nas-tunnel", now),
            tunnel_row(OFFICE, "office-tunnel", now, status="down", idle_days=6),
            tunnel_row(SPARE, "spare-tunnel", now, status="inactive"),
        ],
        "deleted": [tunnel_row(OLD_LAB, "old-lab", now, status="down", idle_days=90, deleted_days=60)],
        "connectors": [tunnel_row(CONNECTOR, "home-connector", now, colos=("cph01",), version="n/a",
                                  kind="warp_connector")],
        "configs": {
            NAS: {"config": {"ingress": [
                {"hostname": "photos.example.org", "service": "http://photos:2342", "originRequest": {}},
                {"hostname": "notes.example.org", "service": "http://notes:8080", "originRequest": {}},
                {"hostname": "books.example.org", "service": "http://books:8083", "originRequest": {}},
                {"hostname": "album.example.org", "service": "http://album:8088", "originRequest": {}},
                {"hostname": "backup.example.org", "service": "https://backup:8443",
                 "originRequest": {"access": {"required": True, "teamName": "sample", "audTag": ["sample"]}}},
                # Only one folder of this name leads anywhere.
                {"hostname": "files.example.org", "path": "^/public/.*", "service": "http://files:8080", "originRequest": {}},
                # A rule for a name that is no longer in DNS.
                {"hostname": "wiki-old.example.org", "service": "http://wiki:3000", "originRequest": {}},
                {"service": "http_status:404"},
            ], "warp-routing": {"enabled": False}}},
            OFFICE: {"config": {"ingress": [
                {"hostname": "intranet.example.org", "service": "http://10.0.0.5:80", "originRequest": {}},
                # A rule for a name that points somewhere else.
                {"hostname": "mail.example.org", "service": "http://10.0.0.8:80", "originRequest": {}},
                {"service": "http_status:404"},
            ]}},
            # A tunnel run from a file on its own machine keeps nothing at Cloudflare.
            SPARE: None,
        },
        "dns": {zone: [
            cname(1, "photos.example.org", NAS),
            cname(2, "notes.example.org", NAS),
            cname(3, "books.example.org", NAS),
            cname(4, "backup.example.org", NAS),
            cname(5, "files.example.org", NAS),
            cname(6, "intranet.example.org", OFFICE),
            # The tunnel this one points at was deleted.
            cname(7, "lab.example.org", OLD_LAB),
            # The bare domain points at a tunnel that has no rule for it.
            cname(8, "example.org", NAS),
            address(9, "status.example.org", "192.0.2.1", True),
            address(10, "shop.example.org", "198.51.100.20", True),
            # Not through Cloudflare at all.
            address(11, "mail.example.org", "198.51.100.25", False),
            address(12, "vpn.example.org", "198.51.100.30", False),
            cname(15, "album.example.org", NAS),
            {"id": "dns-acc-013", "type": "TXT", "name": "_dmarc.example.org", "content": "v=DMARC1; p=none", "ttl": 1},
            {"id": "dns-acc-014", "type": "MX", "name": "example.org", "content": "mail.example.org", "priority": 10, "ttl": 1},
        ]},
        "worker_routes": {zone: [{"id": "wr-0001", "pattern": "status.example.org/*", "script": "status-page"}]},
        "worker_domains": [],
        "apps": {item["id"]: item for item in apps},
        "policies": reusable,
        "tokens": [
            dict(TOKEN_BACKUP, expires_at=_iso(now + datetime.timedelta(days=200)),
                 last_seen_at=_iso(now - datetime.timedelta(minutes=47)), created_at="2026-01-01T00:00:00Z",
                 duration="8760h", enabled=True),
            dict(TOKEN_OLD, expires_at=_iso(now - datetime.timedelta(days=12)),
                 last_seen_at=_iso(now - datetime.timedelta(days=40)), created_at="2025-01-01T00:00:00Z",
                 duration="8760h", enabled=True),
        ],
        "idps": [{"id": idp_pin, "name": "One-time PIN", "type": "onetimepin"},
                 {"id": idp_google, "name": "Google", "type": "google"}],
        "routes": {HOME_ROUTE: {
            "id": HOME_ROUTE, "network": HOME_NETWORK, "tunnel_id": CONNECTOR, "tunnel_name": "home-connector",
            "tun_type": "warp_connector", "comment": "", "virtual_network_id": "vnet-default",
            "virtual_network_name": "default", "created_at": "2026-01-01T00:00:00Z", "deleted_at": None}},
        "profiles": [
            # Leaves nothing of the home network outside the client.
            profile("prof-laptops", "Laptops", 100, 'os.name in {"mac" "windows"}',
                    exclude=[item for item in split_exclude if item != "192.168.0.0/16"]),
            # Only carries what it lists, and the home network is not on the list.
            profile("prof-phones", "Phones", 200, phones, include=["10.0.0.0/8"]),
            # Chosen by the same rule as the one above, so it is never used.
            profile("prof-old-phones", "Old phones", 300, phones, exclude=list(split_exclude)),
        ],
        "sign_ins": sign_ins,
    }
