# Using the Web UI

The DockFlare Web UI is a powerful tool for managing, monitoring, and configuring your services. It provides a user-friendly interface for tasks that go beyond simple Docker label configuration.

## The Dashboard (Main Page)

The first page you see after logging in is the main dashboard. This is your central hub for viewing the state of all your managed services.

### The Gate

The top of the dashboard is one picture of everything that can be reached. It reads from left to right: the internet and your own devices, the gate at Cloudflare, your containers.

*   **Doors:** Every address is drawn behind its door. A door is what a visitor meets at Cloudflare before reaching the container: an Access Group, a zone default policy, or nothing at all. An address without a door is shown as *Open to everyone*.
*   **Three checks:** A door can ask up to three things, always in this order: *Where are you?* (a country rule), *Who are you?* (the sign-in method) and *Are you on the list?* (the e-mail addresses and domains that are allowed). Click a check to see what that door asks.
*   **Sign-ins:** A path is as wide as the number of sign-ins that were let in during the last 24 hours. Stopped sign-ins are marked at the check that most likely stopped them, and *Who is knocking* lists the most recent ones. A hollow path means that nothing is counted there: the door does not ask anyone to sign in, or its rules cannot be read.
*   **Choosing an address:** Click an address to see its container, its door and the people on its list. From there you can open the address, switch it to another door, or edit the door. Switching asks for confirmation and is sent to Cloudflare right away. For a rule that comes from Docker labels this is a UI override, exactly as if you had used "Manage Rule".
*   **Warnings:** What needs attention is written above the picture, each with a button that shows the address in question: a stopped container whose address still leads in, a door that Cloudflare has not confirmed, or a door whose Access Group no longer exists or has no rules.
*   **Search and keyboard:** `Ctrl+K` moves to the search field, and typing narrows the picture to the matching containers and addresses. `Escape` clears the search. Every address, check and button can be reached with `Tab`.
*   **Small screens:** On a narrow screen the picture is replaced by a list with the same content.

**Seeing sign-ins needs one more token permission.** The numbers come from Cloudflare's Access authentication log. If DockFlare's API token may not read it, the gate says so and draws the picture without numbers. Add `Account:Access: Audit Logs:Read` to the token to see them.

**What the gate cannot show.** For an address that follows a zone default policy, or that has an access rule of its own instead of an Access Group, the gate shows that the rule is there but not what it asks. You can still give such an address one of the doors.

### Your Devices and Private Sharing

Below the internet, the gate shows a second way in, in a colour of its own: *Your devices*. These are the phones and computers that run the Cloudflare One client (WARP) and are signed in to your Zero Trust team. Click *Devices and private sharing* to see them, what they still need, what they reach and what you could share with them.

*   **Sharing a container privately:** Under *Share a container privately*, click *Share* next to a container and confirm. The container gets no address on the internet. DockFlare adds a route for the container's Docker address to its tunnel at Cloudflare, and Cloudflare only carries devices along it that are enrolled in your team. DockFlare also asks Cloudflare for a private name, `<container>.<network>` (for example `postgres.cloudflare-net`), so that there is something to type that stays the same when Docker gives the container a new address. If Cloudflare does not take the name, the container is reached by its address and the gate says so.
*   **The route follows the container:** When a shared container stops, DockFlare takes its route away, because Docker may hand the address to another container. When the container runs again, the route comes back for the address it then has. This happens within a second or two of the Docker event; if an event is missed, within about 20 seconds.
*   **Stopping:** Choose the container in the gate and click *Nobody: stop sharing*. DockFlare removes its routes at Cloudflare. If Cloudflare does not confirm that they are gone, the container stays listed as *being closed* and DockFlare keeps trying; it is never shared again by itself.
*   **The door "Only my devices":** A door for an address that is on the internet. Besides a sign-in, it asks whether the visitor's device is enrolled in your team with the client switched on, and stops everyone else. DockFlare creates the device check it needs at Cloudflare the first time you choose the door. The door is built in and cannot be edited.
*   **Before it works on a device:** The gate lists what has to be in place at Cloudflare and marks each point as in place, to do or not checked: the Cloudflare One client is on and signed in to your team; the Gateway proxy is on (TCP for addresses, UDP as well for private names); and the Split Tunnels of your default device profile let the container's addresses, and the range private names are answered from, go through the client. Where something has to change, the gate shows the exact entries to remove and to add. DockFlare does not change your device profile itself.

**What to know before you share.** A shared container is reachable from every device enrolled in your team, on every port the container listens on, not only the ports shown. To narrow that down, add a Gateway network policy at Cloudflare. Only containers on the Docker network of the `cloudflared` container DockFlare runs itself can be shared; a container on another network has to be connected to that network first. With an external `cloudflared`, private sharing is off. DockFlare's own container and the tunnel's container cannot be shared. The checks look at your default device profile only, not at custom profiles.

**Token permissions.** Sharing itself uses `Account:Cloudflare Tunnel:Write`, which DockFlare needs anyway. To list your devices and to check the Gateway proxy and the Split Tunnels, add `Account:Zero Trust:Read`. To let DockFlare create the device check for "Only my devices", make that `Account:Zero Trust:Write`; with read access only, first create a device check of the type *Gateway* at Cloudflare yourself and then choose the door. To read the range private names are answered from, add `Account:Cloudflare One Networks:Read`. Without these the gate still works and says what it could not check.

### The Rest of Your Cloudflare Account

The gate does not stop at what DockFlare made. It reads your whole Cloudflare account and draws the rest next to DockFlare's own: tunnels that run on other machines, the names that point at them, the Access applications in front, and the private networks a WARP Connector or a tunnel carries to your devices. Reading changes nothing. What was made at Cloudflare outside DockFlare stays as it is until you change it here yourself: such an address can be moved behind another door, and the list of a rule can be changed.

*   **Every name is followed to where it leads.** For each DNS name the gate looks up the tunnel it points at and the public hostname in that tunnel that answers it, and shows the target. A name whose tunnel is not connected, whose tunnel was deleted, or that points at a tunnel with no public hostname for it is drawn in red with the reason. Names answered by a Worker, or sent through Cloudflare's proxy to an address, are shown too.
*   **The door in front.** The Access application that decides for a name is found the way Cloudflare finds it: an application for the exact name before a wildcard one, and a longer path before a shorter one. A wildcard such as `*.example.com` stands for one level only and never for the bare domain. Addresses that ask the same stand behind one door. A door can be *Open by rule* (a Bypass rule for everyone), *Chosen networks only* (a Bypass rule for certain networks or countries: nobody signs in, everyone else is stopped) or *Closed to people* (only a service token gets in).
*   **A part of an address with a door of its own** is drawn as an entry of its own, for example a webhook path that is open to its sender's networks while the rest of the address asks for a sign-in.
*   **The rules, one by one.** Choose an address to see where it leads, which tunnel carries it and from which Cloudflare locations, and every rule of its Access application in the order Cloudflare tries them. Where the rules behind a door do not all ask the same, the door shows the short version and says so.
*   **Service tokens.** An address that lets a program in with a service token names the token. A token that ran out but is still named by a rule is called out. A program that came with a token appears among the sign-ins under the token's name.
*   **Private networks.** A network that is routed to a WARP Connector or a tunnel stands behind the door for your devices. Choose it to see what carries it and, for every device profile, whether the profile's Split Tunnels send the network through the client, with the entries to change where they do not. A profile that is never used, because an earlier one is chosen by the same rule, is marked.
*   **Tunnels and what needs a look.** Below the picture, *Tunnels and what needs a look* opens a list of every tunnel and connector with its state, and of everything that looks wrong: addresses that do not answer, service tokens that ran out, names that go straight to an address so that the Access application made for them is never asked, public hostnames in a tunnel that no name points at, and Access applications for names that are gone.
*   **Keys in addresses stay hidden.** A part of a path that looks like a key, such as the token in a webhook address, is shown as `…` and is not sent to the browser at all.

#### Changing What Was Made at Cloudflare

**Moving an address behind another door.** Choose an address that was made at Cloudflare. Under *Who can reach …?* stand its door and the other doors that exist at Cloudflare. Pick one, read what the question says, and confirm. DockFlare then changes the Access application of that address at Cloudflare:

*   An application with rules of its own gets a copy of the rules of the door you picked. The rule that stands there is rewritten in place, so there is never a moment without a rule. Rules for service tokens stay.
*   An application whose rules are links to shared (reusable) policies is pointed at the shared policies of the door you picked. It only moves behind a door that is made of shared policies.
*   An address without an application of its own, for example one that a wildcard application decides for, gets an application made for that one name. It takes over the settings and the service-token rules of the wildcard application, which keeps deciding for the other names.
*   Where the sign-in methods are part of the door, the methods the application offers are changed with the rules, in an order that never lets in someone neither door lets in. Where no such order exists, DockFlare refuses the move and says so.

Every other address of the same application moves with it, and the question names them.

**Changing a list.** The rules of the chosen address are listed under its door. *Change the list* on a rule that lets people in opens its list: take people off, or add an e-mail address, or `@example.com` for everyone at a domain. Nothing is sent before *Save the list* and the question after it. Where other rules behind the same door read exactly the same, you choose between this rule only and all of them. A shared policy changes for every application that uses it, and the editor says how many those are, also when one is among the rules of a whole door. A policy DockFlare keeps for one of its own Access Groups is changed in the group, under *Access Policies*. The last entry of a rule cannot be taken off. Someone who was stopped for not being on a list can be put on it from the list of recent sign-ins with *Let in from now on*.

**Undo.** The last change can be taken back with *Undo*: in the message after the change, in the panel of the address, and under *Tunnels and what needs a look*. It puts back what stood at Cloudflare before and removes an application DockFlare made for the change. Only the last change is kept. Undo is refused when anything about the application was changed at Cloudflare in the meantime, even its name, because putting the old state back could undo that as well.

**What DockFlare leaves alone.** An address keeps its door, and says why, when its application has a rule that blocks people, has settings DockFlare does not know, mixes shared policies with rules of its own, is not a self-hosted application, or is a wildcard. The same goes for a name under a wildcard application that blocks people, has settings DockFlare does not know, or is of another kind. A part of an address without an application of its own cannot be moved either; move the name itself. The doors to pick from are the ones that exist at Cloudflare. DockFlare's own Access Groups, and no door at all, are not offered for such an address. Tunnels, DNS names and private networks are shown and not changed from here.

**What to know before you rely on it.**

*   Nothing is sent when the application was changed at Cloudflare after the page drew it. The page then shows the new state, and you can try again.
*   After every change DockFlare reads the application again. If the address does not stand behind the door that was meant, or a setting changed that nobody asked for, the message says so.
*   When Cloudflare does not answer, DockFlare looks up whether the change was made. If it cannot find out, the message says that it does not know.
*   Someone who is signed in already may stay in until the session runs out. To end it at once, revoke the sessions at Cloudflare.
*   Changes need `Account:Access: Apps and Policies:Write`, which DockFlare needs for its own rules anyway. With a token that may only read, the gate says so and changes nothing.

**What it does not do yet.** It does not read Gateway policies, so a private network is shown as reachable from every enrolled device even where a Gateway network policy narrows that down.

**Token permissions.** Tunnels, DNS records and Access applications are read with the permissions DockFlare needs anyway (`Account:Cloudflare Tunnel`, `Zone:DNS`, `Account:Access: Apps and Policies`). For the rest, read access is enough: `Account:Access: Service Tokens:Read` to name service tokens and see when they run out, `Account:Zero Trust:Read` for device profiles, `Zone:Workers Routes:Read` and `Account:Workers Scripts:Read` for names answered by a Worker. Each part the token may not read is named in *Tunnels and what needs a look*, and the picture is drawn without it. The account is read again every two minutes while the dashboard is open.

### Rules and Logs

*   **Managed Ingress Rules Table:** Below the gate, this table lists every ingress rule that DockFlare is managing, whether it comes from a Docker container or was created manually.
    *   **Hostname:** The public hostname of the service.
    *   **Service:** The internal destination URL.
    *   **Source:** Indicates if the rule is from `Docker` or was created `Manually` in the UI.
    *   **Status:** Shows if the rule is `active`, `pending_deletion`, or has a `UI Override`.
    *   **Access:** Displays the applied Access Group and mode badge. Expect to see `Public` or `Authenticated` labels, cascaded group names, and quick links to the Cloudflare dashboard when reusable policies sync.
    *   **Manage Rule:** This button allows you to edit any rule.
*   **Real-time Logs:** Below the table, you'll find a real-time log viewer that streams logs from the DockFlare backend, which is invaluable for debugging.

## Managing Rules

The UI gives you full control over your ingress rules.

*   **Add Manual Rule:** The "Add Manual Rule" button lets you create ingress rules for services that are not running in Docker (e.g., a service on another machine in your LAN). The form allows you to specify the hostname, service URL, and optionally apply an Access Group.
*   **Edit any Rule:** The "Manage Rule" button next to every rule opens a modal where you can change its configuration. This is how you can apply a UI override to a rule that was originally created from Docker labels.
*   **Revert to Labels:** If a rule from Docker has a UI override, a "Revert to Labels" button will appear, allowing you to discard your manual changes and let the rule be controlled by its Docker labels again.

## Access Policies Page

This page is the central location for managing your reusable **Access Groups** and securing your DNS zones with wildcard policies.

### Advanced Access Policies

From the Access Groups section, you can:
*   **Create** new Access Groups using the two-tab modal (Authenticated vs Public). Guidance banners update per tab so you understand when DockFlare will emit a Cloudflare `allow` or `bypass` decision.
*   **Edit** existing Access Groups. The modal enforces mode-specific validation (emails required for Authenticated) and keeps Geo/IP settings visible for both modes.
*   **Delete** Access Groups that are no longer in use (system policies like `public-default-bypass` cannot be deleted).
*   **Sync from Cloudflare** to import existing DockFlare reusable policies from your account.
*   Use the action menu beside each entry to open the matching policy directly in the Cloudflare dashboard via the Cloudflare icon shortcut.

**Note:** The `public-default-bypass` system policy is automatically created and managed by DockFlare. All services using "Bypass" access reference this single policy, keeping your Cloudflare dashboard clean.

### Zone Default Policies (*.tld Wildcards)

The second section shows **Zone Default Policies** - a security best practice feature that protects all subdomains:

*   **Protection Status:** Visual badges show which DNS zones have wildcard `*.domain.com` policies (Protected 🛡️) and which don't (Not Protected ⚠️).
*   **Create Zone Policy:** Click "Create Policy" on any unprotected zone to create a wildcard Access Application.
*   **Select Policy:** Choose which Access Group should protect all subdomains of the zone (can be public bypass, authentication, or any custom policy).
*   **Security Safety Net:** Even if you forget to add a policy to a specific service, the zone-level wildcard policy will catch it.

**Best Practice:** Create zone default policies for all your domains. For public-facing domains, use the default bypass policy. For internal/private domains, use an authentication policy. This ensures no subdomain is accidentally exposed.

For more details, see the [Access Policy Best Practices & Examples](Access-Policy-Best-Practices.md) guide.

## Settings Page

The Settings page contains various administrative and configuration options:

*   **Cloudflare Tunnels:** This section lists all the Cloudflare Tunnels found on your account, their status, and their connected `cloudflared` agents. You can also view all CNAME DNS records pointing to any of your tunnels.
*   **Backup & Restore:** Download a full DockFlare backup archive (`.zip`) containing encrypted config, agent keys, and state, or upload a previously exported archive to restore the instance.
*   **Security:**
    *   **Change Password:** Change your password for the Web UI.
    *   **Disable Password Login:** For advanced use cases where you place DockFlare behind another authentication proxy. **⚠️ Warning:** This creates a security risk due to Docker network exposure - any container on the same Docker network can bypass external authentication and access DockFlare's API directly. We strongly recommend using OAuth/OIDC providers instead for single sign-on convenience without sacrificing security. See [Accessing the Web UI](Accessing-the-Web-UI.md#disabling-password-login) for full security implications.
*   **Cloudflare Credentials:** Allows you to update your Cloudflare Account ID and API Token after the initial setup.
*   **Core Configuration:** Lets you change settings like the Tunnel Name and Rule Grace Period.
