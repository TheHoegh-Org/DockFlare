<p align="center">
  <a href="https://dockflare.app" title="Now you're thinking with tunnels">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="images/logo-files/logo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="images/logo-files/logo-light.svg">
      <img src="images/logo-files/logo-light.svg" width="500px" alt="DockFlare Logo" />
    </picture>
  </a>
</p>

<h1 align="center">Automate Cloudflare Tunnels with Docker Labels</h1>

<p align="center">
  <em>Go from container to publicly-secured URL in seconds. No manual Cloudflare dashboard configuration required.</em>
</p>

<p align="center">
<a href="https://github.com/ChrispyBacon-dev/DockFlare/stargazers">
  <img src="https://img.shields.io/github/stars/ChrispyBacon-dev/DockFlare?style=for-the-badge" alt="Stars">
</a>
  <a href="https://github.com/ChrispyBacon-dev/DockFlare/releases"><img src="https://img.shields.io/badge/Release-v3.1.6-blue.svg?style=for-the-badge" alt="Release"></a>
  <a href="https://hub.docker.com/r/alplat/dockflare"><img src="https://img.shields.io/docker/pulls/alplat/dockflare?style=for-the-badge" alt="Docker Pulls"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Made%20with-Python-1f425f.svg?style=for-the-badge" alt="Python"></a>
  <a href="https://github.com/ChrispyBacon-dev/DockFlare/blob/main/LICENSE.MD"><img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg?style=for-the-badge" alt="License"></a>
  <a href="#"><img src="https://img.shields.io/badge/Swiss_Made-FFFFFF?style=for-the-badge&labelColor=FF0000&logo=data:image/svg%2bxml;base64,PHN2ZyB2ZXJzaW9uPSIxIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjUxMiIgdmlld0JveD0iMCAwIDMyIDMyIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPgogIDxyZWN0IHdpZHRoPSIzMiIgaGVpZHRoPSIzMiIgZmlsbD0idHJhbnNwYXJlbnQiLz4KICA8cGF0aCBkPSJtMTMgNmg2djdoN3Y2aC03djdoLTZ2LTdoLTd2LTZoN3oiIGZpbGw9IiNmZmYiLz4KPC9zdmc+" alt="Swiss Made"></a>
</p>

<p align="center">
  <a href="https://dockflare.app">Website</a> ·
  <a href="https://dockflare.app/docs">Documentation</a> ·
  <a href="https://github.com/ChrispyBacon-dev/DockFlare/issues">Report a Bug</a> ·
  <a href="https://github.com/sponsors/ChrispyBacon-dev">Sponsor</a>
</p>

---

## Introduction

DockFlare is a self-hosted ingress and access-control plane for Cloudflare Tunnel environments. It continuously translates your desired state into Cloudflare configuration by combining Docker labels, manual rules from the web UI, and optional remote agents.

It was built to remove repetitive dashboard work from fast-changing self-hosted environments. Instead of manually updating DNS records, tunnel ingress rules, and Access applications, you define intent once and DockFlare reconciles it.

The result is a set-it-and-forget-it workflow with a fully localized native experience: less operational drift, more reliable service exposure, and one place to manage routing and access decisions.

## Core Capabilities

- **Automatic service discovery** from Docker labels.
- **Gate View Dashboard**: one picture of every published address, the door Cloudflare Access puts in front of it, and the last 24 hours of sign-ins.
- **Your Own Devices (Cloudflare One client / WARP)**: share a container with the phones and computers enrolled in your Zero Trust team without giving it an address on the internet, and put a door in front of a public address that only those devices pass.
- **Sovereign Email Suite**: A fully self-hosted email system using Cloudflare Email Routing as a stateless delivery layer with local data sovereignty.
- **Multi-Domain Email Support**: Manage inbound and outbound email for an unlimited number of domains simultaneously.
- **PWA-Ready Webmail**: Modern, installable Vue 3 webmail client with offline support and desktop/mobile push notifications.
- **Automated Infrastructure Provisioning**: One-click setup for Cloudflare Workers, R2 buckets, and Email Routing.
- **Advanced DNS & DKIM Management**: Automatic zone-aware record placement with authoritative DKIM key handling.
- **Native Multi-Language Support** (13 languages) for the Web UI and Help Center.
- **Manual Ingress Rule Management** for non-Docker workloads.
- **Cloudflare Tunnel Ingress Orchestration**, including advanced origin options.
- **Access Group & Reusable Policy Management** with application assignment.
- **Cloudflare Access Application Lifecycle Management**.
- **Multi-Host Operation** through a master and lightweight agents.
- **Secure Agent Communication** via Cloudflare Zero Trust service tokens.
- **Backup & Restore** of encrypted configuration, runtime state, and email data.

## The Gate View

The dashboard opens with one picture of everything that can be reached: every address published on the internet, the door in front of it, what Cloudflare Access let in or stopped during the last 24 hours, and what only your own devices reach.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/gate_view_dark.png">
    <source media="(prefers-color-scheme: light)" srcset="images/gate_view_light.png">
    <img src="images/gate_view_light.png" alt="The DockFlare dashboard: eight addresses drawn behind the doors Cloudflare Access puts in front of them, with the sign-ins of the last 24 hours, and two containers that only the owner's devices reach" />
  </picture>
</p>

- **Every address is drawn behind its door.** A door is what a visitor meets at Cloudflare before reaching the container. Its checks are shown as three questions: where are you, who are you, and are you on the list. An address without a door is drawn as open to everyone.
- **Sign-ins come from Cloudflare's Access log.** A path is as wide as the number of sign-ins that were let in, and a stopped sign-in is marked at the check that most likely stopped it. This needs one optional token permission (see [Prerequisites](#prerequisites)); without it the same picture is drawn without numbers.
- **Choose an address to see and change who can reach it.** The door is switched with one click, after a confirmation, and the change is sent to Cloudflare right away. Someone who was stopped for not being on the list can be let in from the list of recent sign-ins.
- **What needs attention is said in words above the picture**: a stopped container whose address still leads in, a door Cloudflare has not confirmed, a door whose Access Group no longer exists or has no rules.
- **It works without a mouse and on a phone.** `Ctrl+K` finds a container or an address, every part can be reached with the keyboard, and on a narrow screen the picture becomes a list.

![Choosing who can reach an address](images/gate_view_door.png)

The table of ingress rules and the live log are still on the page, below the gate.

### Your own devices (Cloudflare One client / WARP)

The gate has a second way in, drawn in its own colour below the internet: the phones and computers that run the Cloudflare One client (WARP) and are signed in to your Zero Trust team. DockFlare uses them in two ways.

- **Share a container privately.** A container you share this way gets no address on the internet. DockFlare adds a route for it to its tunnel at Cloudflare, and only your enrolled devices are carried along it. On a device, the container answers on its Docker address and, when Cloudflare takes the name, on `<container>.<network>` (for example `postgres.cloudflare-net:5432`). When the container stops, the route is withdrawn; when it is back, the route follows it to its new address. To stop sharing is one click.
- **The door "Only my devices".** One more door for an address that is on the internet. Besides a sign-in, it asks whether the visitor's device is enrolled in your team with the client switched on. From any other device the visitor is stopped, whoever they are.

![A container shared privately, with what its door asks and what a device still needs](images/gate_view_private.png)

**Before it works on a device**, three things have to be in place at Cloudflare. The gate checks them and says which are missing, with the exact entries to change:

1. The device runs the Cloudflare One client and is signed in to your team.
2. The Gateway proxy is on, for TCP, and for UDP if private names are to work.
3. The device profile's Split Tunnels let the container's addresses through the client. A new profile leaves every private range outside, `172.16.0.0/12` among them, and that is where Docker's networks are. Private names also need the range Cloudflare answers them from. That range differs between accounts (older ones use `100.80.0.0/16`, which a new profile leaves outside as well), so the gate reads it and says whether anything has to change.

![The panel about your devices: which are enrolled, what they still need, what they reach and what could be shared](images/gate_view_devices.png)

**What to know before you share:**

- A shared container is reachable from every device enrolled in your team, on every port it listens on. To narrow that down, add a Gateway network policy at Cloudflare.
- Only containers on the Docker network of the `cloudflared` container DockFlare runs itself can be shared (`cloudflare-net` by default). With an external `cloudflared`, private sharing is off. DockFlare itself and the tunnel's container are never shared.
- A route follows its container within a second or two of the Docker event. If an event is missed, it can point at the address the container just left for up to about 20 seconds.
- The checks read your default device profile. Custom device profiles are not looked at.
- This part is new. It was built against Cloudflare's API reference and tried on stand-ins for Docker and Cloudflare, and the Docker half on a real Docker daemon. It has not yet been run against a live Cloudflare account.

### The rest of your Cloudflare account

The gate does not stop at what DockFlare made. It reads your whole Cloudflare account and draws the rest next to DockFlare's own: tunnels that run on other machines, the names that point at them, the Access applications in front, and the private networks a WARP Connector or a tunnel carries to your devices.

![An account with tunnels and Access applications that were made by hand, drawn next to DockFlare's own addresses](images/gate_view_account.png)

- **Every name is followed to where it leads:** the tunnel it points at, the public hostname in that tunnel that answers it, and the target. A name whose tunnel is not connected or was deleted, or that the tunnel has no hostname for, is drawn in red with the reason.
- **The door in front** is the Access application that decides for the name, found the way Cloudflare finds it. Addresses that ask the same stand behind one door, and a part of an address with an application of its own is an entry of its own. Choose an address to read every rule in the order Cloudflare tries them.
- **Private networks** routed to a WARP Connector or a tunnel stand behind the door for your devices, with what each device profile's Split Tunnels do with them.
- **Tunnels and what needs a look** lists every tunnel and connector and what looks wrong: addresses that do not answer, service tokens that ran out, names that go around Cloudflare past the Access application made for them, and leftovers.
- **Keys in addresses stay hidden.** A part of a path that looks like a key is replaced by `…` before the address leaves DockFlare.

![The list of tunnels and of what needs a look](images/gate_view_account_tunnels.png)

What was made outside DockFlare can be changed from the gate too, one confirmed step at a time:

- **Move an address behind another door.** Choose the address and pick one of the other doors that exist at Cloudflare. DockFlare rewrites the rules of its Access application in place, or makes an application for a name that had none of its own, with the settings of the wildcard application that decided for it. Rules for service tokens stay.
- **Change a list.** Take people off the list of a rule or add an e-mail address or a whole domain, for one rule or for every rule behind the door that reads the same. Someone who was stopped can be let in from the list of recent sign-ins.
- **Undo** takes the last change back and puts what stood at Cloudflare before in its place.

![An address that was made at Cloudflare: the doors it can be moved behind, and the list of its rule open for a change](images/gate_view_control.png)

Nothing is sent when the application was changed at Cloudflare after the page drew it, and after every change DockFlare reads it again and says whether Cloudflare holds what was meant. Applications with blocking rules, with settings DockFlare does not know, or of another kind than self-hosted are left alone, and the gate says why. Tunnels, DNS names and private networks are shown and not changed here. Gateway policies are not read.

The reading was run against one live account with every request that is not a read blocked. The changes have only been carried out on DockFlare's stand-in for Cloudflare, which was also loaded with a copy of that account's applications. They have not been run against a live account: try the first one on an address that does not matter.

## Architecture Overview

Detailed architecture guide: [https://dockflare.app/architecture](https://dockflare.app/architecture)

| Component | Purpose |
| --- | --- |
| DockFlare Master | Web UI, encrypted config/state, reconciliation, Cloudflare API orchestration |
| DockFlare Mail Manager | Sovereign email backend, SQLite storage, R2 integration, and webhook handling |
| DockFlare Webmail | PWA-ready mail client with push notification support |
| Redis | Shared cache, coordination, and pub/sub signaling |
| DockFlare Agent | Remote host watcher and command executor for distributed deployments |
| cloudflared | Tunnel connector runtime managed per deployment mode |
| Cloudflare API | Source of truth for Tunnel, DNS, Email, and Access resources |

### Reconciliation Flow

1. DockFlare collects desired state from labels, manual rules, and agent-reported containers.
2. It computes deltas against persisted state and Cloudflare state.
3. It applies updates for ingress, DNS, and Access resources.
4. It updates local runtime state and keeps `cloudflared` aligned.

## Getting Started

### One-Liner Install

```bash
bash <(curl -fsSL https://dockflare.app/install.sh)
```

The script will guide you through:
1. Choosing an install directory (default: `~/dockflare/`).
2. Choosing a local UI port (default: `5000`).
3. Optionally configuring a Cloudflare Tunnel for DockFlare itself.
4. Optionally enabling the Email profile (dockflare-mail-manager + dockflare-webmail).

For full setup documentation, use the project docs site:

- [Quick Start Guide](https://dockflare.app/docs)
- [Container Label Reference](https://dockflare.app/docs/container-labels)
- [Advanced DNS and Zone Management](https://dockflare.app/docs/managing-dns-zones)
- [Multi-Server Agent Setup](https://dockflare.app/docs/multi-server-agent)

### Prerequisites

- Docker and Docker Compose.
- A Redis instance (the quick-start stack below includes one).
- A Cloudflare account.
- Cloudflare Account ID.
- Cloudflare Zone ID for your primary domain.
- Cloudflare API token with these permissions:
    * `Account:Cloudflare Tunnel:Write`
    * `Account:Account Settings:Read`
    * `Account:Access: Apps and Policies:Write`
    * `Account:Access: Organizations, Identity Providers, and Groups:Write`
    * `Account:Access: Service Tokens:Write`
    * `Zone:Zone:Read`
    * `Zone:DNS:Write`

    **To see sign-ins in the Gate View, add this optional permission:**
    * `Account:Access: Audit Logs:Read`

    **To see your devices in the Gate View, add these optional permissions.** Sharing a container privately works without them: it uses `Account:Cloudflare Tunnel:Write`, which is in the list above.
    * `Account:Zero Trust:Read`, to list the enrolled devices and to check the Gateway proxy and the Split Tunnels. Use `Account:Zero Trust:Write` instead if DockFlare is to create the device check for the door "Only my devices"; with read access only, create a device check of the type *Gateway* at Cloudflare yourself first.
    * `Account:Cloudflare One Networks:Read`, to read the range private names are answered from.

    **To see the rest of your account in the Gate View**, the permissions above already cover tunnels, DNS records and Access applications. Read access to these adds the rest; without one of them the gate says which part it could not read:
    * `Account:Access: Service Tokens:Read`, to name service tokens and see when they run out.
    * `Account:Zero Trust:Read`, for device profiles and what they do with a private network.
    * `Zone:Workers Routes:Read` and `Account:Workers Scripts:Read`, for names that are answered by a Worker.

    **For optional DockFlare Email features, add these additional permissions:**
    * `Workers Scripts:Write`
    * `Workers KV Storage:Write`
    * `Workers R2 Storage:Write`
    * `Email Routing Addresses:Write`
    * `Email Routing Rules:Write`


![Cloudflare API Permissions](images/cf.png)

<details>
<summary>Quick Start Docker Compose</summary>

Before first launch, create the shared network once:

```bash
docker network create cloudflare-net
```

1. Create `docker-compose.yml`:

```yaml
services:
  docker-socket-proxy:
    image: tecnativa/docker-socket-proxy:v0.4.1
    container_name: docker-socket-proxy
    restart: unless-stopped
    logging:
      driver: "none"
    environment:
      - DOCKER_HOST=unix:///var/run/docker.sock
      - CONTAINERS=1
      - EVENTS=1
      - NETWORKS=1
      - IMAGES=1
      - POST=1
      - PING=1
      - INFO=1
      - EXEC=1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    networks:
      - dockflare-internal

  dockflare-init:
    image: alpine:3.20
    command: ["sh", "-c", "chown -R ${DOCKFLARE_UID:-65532}:${DOCKFLARE_GID:-65532} /app/data"]
    volumes:
      - dockflare_data:/app/data
    networks:
      - dockflare-internal
    restart: "no"

  dockflare:
    image: alplat/dockflare:stable
    container_name: dockflare
    restart: unless-stopped
    ports:
      - "5000:5000" # Optional: comment out once exposed via Cloudflare Tunnel with an Access Policy to restrict access to tunnel-only
    #labels: # -- Cloudflare Tunnel Configuration (via DockFlare) OPTIONAL --
      # Main DockFlare with access policy
      #- dockflare.enable=true
      #- dockflare.hostname=dockflare.TLD  # replace with your domain
      #- dockflare.service=http://dockflare:5000
      #- dockflare.access.group=YOUR-ACCESS-GROUP-ID  # your custom access policy
      # -- OAuth Callback Path (Bypass Access Policy) OPTIONAL --
      # Required if using OAuth authentication with access policies on main interface
      #- dockflare.0.hostname=dockflare.example.tld
      #- dockflare.0.path=/auth/google/callback
      #- dockflare.0.service=http://dockflare:5000
      #- dockflare.0.access.group=public-default-bypass

      # Add additional callback paths for other OAuth providers as needed
      # - dockflare.1.hostname=dockflare.example.com
      # - dockflare.1.path=/auth/github/callback
      # - dockflare.1.service=http://dockflare:5000
      # - dockflare.1.access.group=public-default-bypass
    volumes:
      - dockflare_data:/app/data
    environment:
      - REDIS_URL=redis://redis:6379/0
      - REDIS_DB_INDEX=0
      - DOCKER_HOST=tcp://docker-socket-proxy:2375
    depends_on:
      docker-socket-proxy:
        condition: service_started
      dockflare-init:
        condition: service_completed_successfully
      redis:
        condition: service_started
    networks:
      - cloudflare-net
      - dockflare-internal

  redis:
    image: redis:7-alpine
    container_name: dockflare-redis
    restart: unless-stopped
    command: ["redis-server", "--save", "", "--appendonly", "no"]
    logging:
      driver: "none"
    volumes:
      - dockflare_redis:/data
    networks:
      - dockflare-internal

  dockflare-mail-manager:
    image: alplat/dockflare-mail-manager:stable
    container_name: dockflare-mail-manager
    restart: unless-stopped
    profiles: ["email"]
    environment:
      - DOCKFLARE_MASTER_URL=http://dockflare:5000
      - MAIL_DATA_PATH=/data
    volumes:
      - mail_data:/data
    depends_on:
      dockflare:
        condition: service_started
    networks:
      - cloudflare-net
      - dockflare-internal

  dockflare-webmail:
    image: alplat/dockflare-webmail:stable
    container_name: dockflare-webmail
    restart: unless-stopped
    profiles: ["email"]
    environment:
      - DOCKFLARE_MASTER_URL=https://dockflare.TLD  # replace with your domain
    labels:
      - dockflare.enable=true
      - dockflare.hostname=mail.dockflare.TLD  # replace with your domain
      - dockflare.service=http://dockflare-webmail:80
    depends_on:
      dockflare-mail-manager:
        condition: service_started
    networks:
      - cloudflare-net
      - dockflare-internal

volumes:
  dockflare_data:
  dockflare_redis:
  mail_data:

networks:
  cloudflare-net:
    name: cloudflare-net
    external: true
  dockflare-internal:
    name: dockflare-internal
```

2. Start DockFlare:

```bash
docker compose up -d
```

The Email Suite is an optional, opt-in feature and will not start by default. To include email services, add the `email` profile:

```bash
docker compose --profile email up -d
```

Email setup and provisioning guide: [Email Overview](https://github.com/ChrispyBacon-dev/DockFlare/blob/stable/dockflare/app/templates/docs/en/Email-Overview.md)

3. Open `http://your-server-ip:5000` and complete the setup wizard.

If you are migrating from older environment-based setups, DockFlare can import existing values during onboarding.

</details>

## Configuration Modes

### Docker Label Mode

Use container labels to declare hostname, service target, and access behavior. DockFlare observes lifecycle events and reconciles records and ingress rules automatically.

Detailed label reference: [https://dockflare.app/docs/container-labels](https://dockflare.app/docs/container-labels)

### Manual Rule Mode

Create and edit routes directly in the UI for static hosts, VMs, appliances, or external services. Manual rules support HTTP/HTTPS advanced origin options and are persisted in DockFlare state.

### Hybrid Mode

Use labels for most workloads while managing exceptions in UI. DockFlare merges both sources into one reconciliation model.

### Agent Mode (Multi-Server)

Run a central master with agents on remote Docker hosts. Agents stream host-local container events and execute commands while the master owns policy and Cloudflare configuration decisions.

Multi-agent setup guide: [https://dockflare.app/docs/multi-server-agent](https://dockflare.app/docs/multi-server-agent)

Agent source and standalone deployment files: [`dockflare-agent/`](dockflare-agent/)

## Access Control Model

DockFlare uses Access Groups as the primary abstraction for reusable access intent.

- One Access Group can be attached to multiple services.
- Groups sync to reusable Cloudflare Access policies.
- Services map to Access applications using consistent naming and update logic.
- Public and authenticated patterns are supported through policy decisions.
- Zone-level defaults can be used to protect wildcard domains and reduce accidental exposure.

For one-off services, individual `dockflare.access.*` labels are still supported.

## Example Labels

```yaml
services:
  picoshare:
    image: mtlynch/picoshare
    labels:
      - "dockflare.enable=true"
      - "dockflare.hostname=files.example.com"
      - "dockflare.service=http://picoshare:8080"
      - "dockflare.access.group=nas-family"
```

```yaml
services:
  internal-tool:
    image: nginx:latest
    labels:
      - "dockflare.enable=true"
      - "dockflare.hostname=tool.example.com"
      - "dockflare.service=http://internal-tool:80"
      - "dockflare.access.policy=authenticate"
      - "dockflare.access.email=admin@example.com,@example.com"
```

## Reliability and Drift Management

- DockFlare reconciliation is designed to be idempotent.
- Runtime and configuration state are persisted in encrypted files.
- Manual rule options are preserved and re-applied across restarts.
- Optional unmanaged-ingress-field preservation can keep Cloudflare-side values that DockFlare does not explicitly model.
- Backup and restore enable rapid recovery of full control-plane state.

## Security Model

- Supports web authentication with local credentials and OAuth providers.
- Uses scoped Cloudflare API tokens.
- Encourages Docker socket proxy for least-privilege Docker API exposure.
- Runs containers as non-root (`UID/GID 65532`) in the reference setup.
- Supports agent API key lifecycle controls and enrollment flow.
- Optional Cloudflare Zero Trust service token authentication for all agent traffic, removing the need for a private network or VPN between master and agents.

## Operations and Day-2 Tasks

Common workflows handled in UI:

- Add, edit, and remove manual routes.
- Assign or change Access Groups on services.
- View service status and reconciliation state.
- Rotate or revoke agent API keys.
- Trigger agent tunnel actions.
- Export and restore backups.

## Troubleshooting Pointers

- Verify Cloudflare token scopes first when API calls fail.
- Confirm domain-to-zone mapping when records do not appear.
- Validate service URL format (`http://` or `https://`) for manual rules.
- Check agent heartbeat and enrollment status for remote hosts.
- Confirm Docker socket proxy permissions if container discovery fails.

Additional troubleshooting references:

- [Common Issues](dockflare/app/templates/docs/Common-Issues.md)
- [Container Labels](dockflare/app/templates/docs/Container-Labels.md)
- [Multi-Server Agent](dockflare/app/templates/docs/Multi-Server-Agent.md)

## Development

- Build and run locally:

```bash
docker compose build --no-cache
docker compose up -d
```

- Basic health checks:

```bash
curl http://localhost:5000/ping
curl http://localhost:5000/api/v2/overview
```

- Work on the web UI without Docker or Cloudflare. [`dockflare/dev/`](dockflare/dev/) holds the tests of the Gate View and a preview that runs the real web application on sample data:

```bash
pip install -r dockflare/requirements.txt
python -m unittest discover -s dockflare/dev -p "test_*.py"
python dockflare/dev/preview.py        # http://127.0.0.1:5055
```

## Documentation Map

*(Available in 8 languages directly within the DockFlare UI or online)*

- Product docs: [https://dockflare.app/docs](https://dockflare.app/docs)
- Source docs in repository:
  - [Multi-Server Agent Guide](dockflare/app/templates/docs/Multi-Server-Agent.md)
  - [Using the Web UI](dockflare/app/templates/docs/Using-the-Web-UI.md)
  - [Managing DNS Zones](dockflare/app/templates/docs/Managing-DNS-Zones.md)
  - [Identity Providers](dockflare/app/templates/docs/Identity-Providers.md)

## Changelog

Release notes are maintained in [CHANGELOG.md](CHANGELOG.md).
ailable in 8 languages directly within the DockFlare UI or online)*

- Product docs: [https://dockflare.app/docs](https://dockflare.app/docs)
- Source docs in repository:
  - [Multi-Server Agent Guide](dockflare/app/templates/docs/Multi-Server-Agent.md)
  - [Using the Web UI](dockflare/app/templates/docs/Using-the-Web-UI.md)
  - [Managing DNS Zones](dockflare/app/templates/docs/Managing-DNS-Zones.md)
  - [Identity Providers](dockflare/app/templates/docs/Identity-Providers.md)

## Changelog

Release notes are maintained in [CHANGELOG.md](CHANGELOG.md).
