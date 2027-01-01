# KVM Edge roadmap

The goal is the most user-friendly way to manage a KVM host's guest networking, with port forwarding and a shared reverse proxy, while downloading, exporting, and uploading as few configuration files as possible.

Phases 0–11 are the history so far. [FEATURE_EXPANSION.md](FEATURE_EXPANSION.md) plans what comes next, from Phase 12; each part is recorded here once it's done.

## Decisions

- **Apply changes directly.** A small root agent will apply configuration on the host, so routine changes need no exported files. The export bundle stays available as an advanced fallback.
- **Python standard library only.** No pip dependencies, so installation stays a checkout or a package.
- **SSH tunnel first.** Documentation recommends the SSH tunnel as the normal way to reach the UI, because it exposes no port. LAN or public access is an opt-in mode (Phase 4). Once an account exists, sign-in is required everywhere, including through the tunnel, and every account has two-factor sign-in (TOTP).
- **Network types:** NAT, isolated, and bridged first (done in Phase 3), then routed (done in Phase 3b). Adopting an existing libvirt NAT network comes after that, because libvirt's own firewall rules complicate it.

## Phase 0: Groundwork (done)

- Split the code into the `kvmedge` package: `model` (validation and change summaries), `renderers`, `store`, `discovery`, and `dns`.
- Validation reports every problem at once, each tied to `{section, id, field}`.
- Every saved revision is kept in `state/revisions/` with its timestamp, and can be restored.
- Older configurations are upgraded automatically, starting with the new `publicAddress` field.

## Phase 1: Usability (done)

- First-run setup proposes the ingress interface and address from the default route, and a network name, bridge, and subnet that don't collide with anything on the host.
- VM-centred cards show each VM's address, libvirt state, port forwards, and websites.
- **Expose a service** offers Website, SSH, Remote Desktop, Minecraft, WireGuard, and custom TCP/UDP (or both), with a free outside port suggested.
- Inputs are tidied automatically (hostnames, MACs, pasted URLs), the next free IP is suggested, and a MAC can be generated.
- Live validation through `POST /api/validate` shows errors beside the field as you type, and non-blocking host warnings: shadowed host ports, an ingress address missing from its interface, overlapping subnets, VMs attached to another network.
- Removing a VM removes its rules after confirmation.
- DNS checks for each website show whether its A record points here, and flag stray AAAA records.
- The Deployments page shows revision history with change summaries and a restore button.

## Phase 2: Apply agent and installer (done)

- `kvm-edge-agent` runs as root on `/run/kvm-edge/agent.sock` (mode 0660, group `kvm-edge`). Its commands are `status`, `plan`, `apply <revision>`, `confirm <revision>`, and `rollback`.
- The agent reads the saved configuration itself, refusing symlinks, FIFOs, and oversized files, and validates it again. Requests carry only a revision number.
- `kvmedge/applier.py` compares the desired state with the live host and makes the least disruptive changes:
  - reservations use `virsh net-update --live --config`;
  - the firewall table is replaced atomically;
  - Caddy is validated before it's reloaded;
  - the network restarts only for structural changes, and the agent reattaches running VMs' tap devices afterwards.
- Rollback converges the host back to a snapshot taken before the apply. This runs on a failed step, on request, when the 60-second confirmation window expires, and when the agent restarts with an unconfirmed change.
- `install.sh` and three units: `kvm-edge-ui` (sandboxed, unprivileged), `kvm-edge-agent`, and `kvm-edge-firewall` (ordered `After=`/`PartOf=`/`ReloadPropagatedFrom=nftables.service`, `Before=` libvirt).
- The Deployments page shows the changes since the applied revision, the host steps (disruptive ones flagged, with the running VMs affected), blockers, and Apply. A countdown bar on every page offers Keep or Roll back.

Changes from the original plan:
- **No `discover` command.** libvirt's read-only socket already gives the unprivileged UI everything it needs.
- **No per-site `bind` for Caddy sites.** Without a bind, they listen like any other site in the same Caddy, which avoids port conflicts with sites the administrator already has.

## Phase 3: Network types (done)

- `network.type` is `nat` (the default, and what older configurations become), `isolated`, or `bridged`.
- **Isolated** is a libvirt network with no `<forward>`, so libvirt itself confines the guests to the host. Reservations and websites work as on NAT. Port forwards are rejected, and KVM Edge's firewall table is removed.
- **Bridged** is `<forward mode='bridge'/>` on an existing host bridge, with no addressing or DHCP. The subnet is the LAN's (any unicast /8 to /30), the gateway field is ignored, the bridge may also be the ingress interface, and each VM's address is the one it uses on the LAN. Port forwards are rejected.
- Discovery reads link types with `ip -d` and lists usable bridges (not libvirt's own, not tap devices), physical members first. Warnings cover a missing bridge, a plain interface used as a bridge, a bridge with no physical member, a VM using one of the host's addresses, and a NAT bridge name already taken by a host interface.
- The applier blocks a bridged plan when the host bridge is missing or isn't a bridge. A type change restarts the network and moves running VMs' taps to the new bridge; rollback moves them back.
- Network settings and first-run setup offer the type as three cards. Fields and wording follow the type, and values typed for NAT/isolated or bridged addressing are kept when switching back and forth.
- When the type or subnet changes so that VMs' addresses no longer fit, the network form asks for their new addresses (suggesting the same host number on private subnets, nothing on a LAN), so the network and VMs change in one save.
- The README documents each type and how to create a host bridge with ifupdown or NetworkManager, with an automatic undo.

Deliberately left out: creating the host bridge from the UI (it can cut off the session and depends on the host's network manager), and macvtap, which hides the host from its guests and so would break websites.

## Phase 3b: Routed networks (done)

- `network.type` can be `routed`. Its subnet may be private or public (any unicast /16 to /30), for a provider's extra block, and the gateway, DHCP reservations, and ingress rules work as on NAT.
- The libvirt XML is the same as NAT's (`<forward mode='open'/>`), so libvirt adds no rules. KVM Edge's table forwards the subnet without masquerading, and switching between NAT and routed only replaces that table, with no network restart.
- `network.inbound` (`open` by default, or `closed`) decides whether outside hosts can start connections to VMs at their own addresses, or only replies and port forwards get in. Port forwards work on routed networks.
- Network settings, first-run setup, and the Overview show the upstream route the router or provider needs (`subnet → ingress address`), updated as you type. The Deployments page shows plan notes, starting with that route reminder whenever an apply touches a routed network's firewall or definition.
- Changing the type re-checks the bridge, subnet, and gateway, so a subnet that's fine for routed but not for NAT is flagged straight away.

Deliberately left out: proxy ARP for single extra addresses on the provider's LAN, and masquerading only internet-bound traffic for routers that don't NAT a routed subnet. NAT covers the second case.

## Phase 4: Live status and remote access (done)

Live status (`kvmedge/health.py`, `GET /api/status`, cached for 20 seconds and polled every minute while the page is visible):
- A VM answers when the neighbour table shows its own MAC at its address after a connection attempt; another MAC there means an address conflict. Shut-off VMs aren't probed.
- TCP port forwards are checked against the VM's port directly; when the VM itself doesn't answer, its ports say so rather than blaming the VM's firewall. UDP is reported as not checkable.
- Websites get a plain HTTP request to the VM (as Caddy sends it), and a verified TLS handshake through Caddy on the host with the hostname as SNI, reporting expiry, trust problems, a missing certificate, or a renewal that's overdue (less than a sixth of the lifetime left). Caddy's service state is checked while websites exist.
- Drift: a new agent command, `drift`, plans the applied revision (upgraded if it predates newer fields) against the host. Any step means something changed outside KVM Edge, which the revision badge, the Overview, and Deployments show.

Sign-in and remote access (`kvmedge/auth.py`, `kvmedge/qr.py`):
- One account in `auth.json` (0600): scrypt password hash, TOTP secret (RFC 6238, one step of drift, no reuse of a step), and SHA-256 hashes of eight single-use recovery codes. Two-factor sign-in is required: the account is created only once its authenticator produces a valid code, a password alone never signs in, and it can be moved to a new phone but not turned off.
- Sessions live only in memory, never on disk, so a restart signs everyone out: HttpOnly, SameSite=Strict, Secure over HTTPS, renewed on every privilege change, 5 minutes for a half-finished two-factor sign-in, 12 hours idle, 7 days at most. Failed sign-ins are throttled per client (5 per 15 minutes, using the address Caddy forwards) and overall (30).
- Without an account, behaviour is unchanged: local Host only, no sign-in. With one, every API request needs a full session, through the tunnel too. Remote Hosts are accepted only when they match remote access in the saved or the applied revision, and only while an account with two-factor sign-in exists. Writes must carry the matching `Origin` (https for remote).
- `access` in the configuration: `off`, `hostname` (Let's Encrypt), or `address` + `port` (Caddy's internal CA). The agent renders a Caddy site that proxies to the UI's port (`--ui-port`, from `/etc/default/kvm-edge`), so remote access goes through the same plan, apply, and confirm-or-roll-back as everything else.
- The QR code for authenticator setup comes from a small standard-library encoder (byte mode, level M, versions 1 to 10), checked module for module against Project Nayuki's reference implementation, including mask choice.
- `app.py --reset-sign-in` removes the account for anyone locked out.

Deliberately left out: more than one account or roles, WebAuthn/passkeys, and HSTS (it would stop browsers from accepting Caddy's own certificate for LAN access).

## Phase 5a: Website options and hairpin NAT (done)

Each website (`routes` entry) gained three options, upgraded to off for older configurations:
- `upstreamHttps`: Caddy connects to the VM over HTTPS with `tls_insecure_skip_verify` and the hostname as SNI, for web servers that only offer HTTPS with a self-signed certificate. Live status probes the VM the same way, and suggests the option when a plain-HTTP probe meets a TLS alert (or the reverse).
- `redirectWww`: the other name (`www.example.com` for `example.com`, and the reverse) gets a Caddy site that redirects permanently. It's claimed like a hostname, so it can't clash with another website or remote access, and it gets its own DNS check.
- `basicAuth`: `null` or `{username, passwordHash}`, rendered as Caddy's `basicauth` (the older name that Debian's Caddy 2.6 accepts; 2.8 and later still do, with a deprecation warning). The browser sends a typed password once; the UI checks the whole draft, then has `caddy hash-password` produce a bcrypt hash over stdin, and only the hash is stored. Live validation checks the password without hashing it. Editing a website keeps the existing hash unless a new password is typed.

Hairpin NAT, always on for NAT and routed networks:
- Port forwards also apply to traffic from the bridge and from the host itself (an `output` chain), at the ingress address and at the public address when one is set. VM-to-VM forwards are masqueraded so replies come back through the host.
- With a public address and websites, traffic from VMs and the host to the public address's ports 80 and 443 goes to Caddy on the host.
- Traffic between VMs on the bridge is accepted explicitly: with `br_netfilter` loaded, as Docker does, it passes through the forward hook and was dropped before.
- Checked with real traffic in network namespaces, with and without `br_netfilter`. With it, a VM can't reach its own port forward through the host's address, because the bridge won't send a frame back out the port it came from; the README says so.

## Phase 5b: DNS records (done)

Public records at Cloudflare (`kvmedge/publicdns.py`):
- The UI process holds one Cloudflare API token in `dns-provider.json` (0600, next to `auth.json`), checked on connect by listing the zones it can see. The token is never returned to the browser and never reaches the agent.
- `GET /api/dns/public` plans, for every website name, www redirect, and remote access hostname, what Cloudflare needs so each has exactly one `A` record at the expected address (public, else ingress; private addresses are refused): create, repoint the first existing `A` (keeping its proxy setting and comment), remove extra `A` records, or remove a `CNAME` so an `A` can exist. Names outside the token's zones are reported, not touched. Records KVM Edge created carry the comment "Managed by KVM Edge"; only those are removed when no website uses the name. Plans are cached for 30 seconds.
- `POST /api/dns/public` takes the keys of the changes the person reviewed, re-plans, and runs them only if the plan is identical (409 with the new plan otherwise). A failure stops the run and reports what was done.
- The DNS badges combine lookups from the host with Cloudflare's view: a correct record that lookups don't see yet shows "Updating", and a proxied record pointing here shows as correct.

Names inside the network:
- `network.domain` (`internal` for new configurations, empty when upgrading so nothing restarts) renders `<domain localOnly="yes">` and a `<dns>` host entry for every VM as `name.domain`.
- `dnsRecords` entries (`A`, `alias`, `TXT`) add names under the domain. An alias renders as a host entry with its target's address, since dnsmasq only follows CNAMEs to names it knows anyway, and that keeps every change live. TXT text can't hold commas or quotes, which libvirt passes to dnsmasq unquoted.
- The applier compares DNS host and TXT entries as sets and changes them in one step with `virsh net-update` (`dns-host`, `dns-txt`), removals first, live when the network is running. A domain change restarts the network like other structural changes.
- Validation: the domain can't contain a website or remote access hostname (VMs couldn't resolve it), record names can't clash with VMs or each other, aliases must point at a VM or `A` record, and records need a domain and a network type that runs libvirt's DNS server.

Deliberately left out: other DNS providers, RFC 2136 updates, SRV and MX records inside the network, and adding records automatically on save (every public change is reviewed first).

## Phase 5c: Several networks (done)

- The configuration splits in two: `network` keeps the host-wide ingress (`wanInterface`, `ingressAddress`, `publicAddress`), and `networks` lists up to 16 networks (`id`, `name`, `type`, `inbound`, `bridge`, `subnet`, `gateway`, `domain`). Guests and DNS records carry a `networkId`. Older configurations upgrade to one network whose ID is derived from its name, the same way its libvirt UUID is, so upgrading twice gives the same result.
- Validation adds unique names, bridges, and internal domains across networks, no overlapping subnets, an ingress address outside every NAT, routed, or isolated subnet, VM addresses inside their own network, and VM and record names unique per network (MACs and addresses stay unique everywhere). Port forwards need the VM's network to be NAT or routed. Messages only name the network when there are several.
- Rendering gives one libvirt definition per network (`<name>.xml` in the bundle) and one firewall table for every NAT and routed network. Traffic between KVM Edge's bridges is dropped, except port forwards used from another network and their replies. Checked with real traffic in network namespaces, with and without `br_netfilter`.
- The applier finds the networks it created by their UUID, removes those no longer configured (removals first, so bridges and subnets are free), and snapshots every one of them for rollback. Snapshots from before this phase still restore. Step wording only names the network when there are several.
- The UI: Network settings has the ingress form and a list of networks; each network is edited on its own page (`#network/<id>`), and **Add network** suggests free values from the host and the other networks. VMs are grouped by network, the VM dialog chooses the network (following a libvirt VM's existing network when picked), port forwards only offer VMs they can reach, and the DNS page has a section per network with its domain set in a dialog.

Deliberately left out: names across networks (each network's DNS server answers only its own), adopting existing libvirt networks, and connecting networks to each other by rule rather than with a second VM interface.

## Behind a home router (done)

A host behind a home router has a private ingress address, and the UI showed it where the router's public address belonged. Decided: find the public address automatically, keep Cloudflare records following it when it changes, and offer UPnP as an opt-in.

- `network` gains `publicAddressAuto` (on for new configurations, and for older ones without a public address) and `upnp` (off). "Behind a router" means the ingress address is in a private or carrier-grade NAT range, checked the same way in Python and the browser.
- The UI process runs a background watcher (`kvmedge/watch.py`). It looks up the public address through `https://1.1.1.1/cdn-cgi/trace` (`kvmedge/publicip.py`) every 10 minutes, saves a changed address as a revision marked `"by": "detected"`, applies it when the host ran the revision before and the plan only touches the firewall, and repoints Cloudflare records that pointed at the old address (`PublicDns.follow`, on by default).
- UPnP (`kvmedge/upnp.py`): SSDP search on the ingress address, the gateway's WANIPConnection or WANPPPConnection service, and SOAP calls, with no proxies, redirects, entity declarations, or control URLs off the router. Forwards follow the applied revision, carry one-hour leases renewed every 20 minutes, and only KVM Edge's own are removed. The router's external address flags carrier-grade NAT and double NAT.
- The UI: the ingress form shows the two switches behind a router, the public address field follows the lookup, a **Your router** panel on Network settings lists the ports to forward with their UPnP status, and the Overview, attention list, dialogs, and DNS callouts name the public address and the router's part.

Deliberately left out: NAT-PMP and PCP (UPnP covers most home routers, and miniupnpd speaks both), checking reachability from outside, and DNS providers other than Cloudflare following the address.

## Caddy hardening (done)

A review of how KVM Edge drives Caddy found the generated Caddyfile safe from injection (every value is checked against a strict pattern, and the agent validates again before rendering), and recommended four changes, all made:

- **Admin API off TCP.** `install.sh` adds `admin unix//run/caddy/admin.sock` to the global options (`kvmedge/caddyadmin.py` edits the Caddyfile; anything it can't edit safely, or an existing `admin` setting, is left alone with a warning) and a drop-in making `/run/caddy` private. Live status warns while `127.0.0.1:2019` still answers.
- **Private site file.** `kvm-edge.caddy` is written `0640 root:caddy`, since it holds bcrypt hashes; `install.sh` fixes existing files.
- **Why a certificate is missing.** A new agent command, `certificates`, reads `journalctl -u caddy` and turns the latest failed attempt for each asked-about hostname into plain words (`kvmedge/certlog.py`); live status shows it in place of "No certificate yet". No manual retry: Caddy's own backoff protects Let's Encrypt's rate limits.
- **Remote access allowlist.** `access.allowFrom` lists IPv4 addresses and subnets; Caddy's `remote_ip` matcher answers others with 403. A save, or a restore, that would shut out the browser making it through remote access is refused.

Deliberately left out: DNS-01 challenges (they need a Caddy build with a DNS plugin; worth it later for hosts behind carrier-grade NAT, and for wildcard certificates that keep hostnames out of Certificate Transparency logs), certificate reasons for the remote-access hostname itself, and IPv6 entries in the allowlist (with Phase 5d).

## Phase 5d: IPv6 (done)

Built 2026-12-20, after Phase 7, starting with a prefix the provider routes to the host: public addresses for VMs, with the firewall deciding what may connect in.

- **Networks.** NAT and routed networks take an optional `subnet6`, a /64. libvirt's network gets a second `<ip family="ipv6">` with the host at `::1` and DHCPv6 handing out `::8000`–`::ffff`. Adding, changing, or removing it restarts the network.
- **VMs.** Each VM takes an optional `ip6`, reserved in libvirt by hostname, since libvirt refuses MAC addresses in IPv6 reservations. Reservations change live with `net-update --parent-index`. The UI suggests addresses that mirror the IPv4 ones (`.10` gets `::10`), fills them in when a network gets a subnet, and moves them when it changes. Internal DNS answers both A and AAAA.
- **Firewall.** A new `ip6 kvmwebui6` table, no NAT66. NAT networks let nothing in except ICMPv6 and incoming rules; routed networks follow their incoming setting. VM rules, restrictions, and rules between networks apply to each IP version their addresses allow, and counters add up across tables. Restricted VMs are now matched by MAC address (`ether saddr`) in both tables, so a VM can't get past by changing its address.
- **Host.** IPv6 forwarding is turned on when needed, after setting `accept_ra=2` on the ingress interface if it was 1, so the host keeps its own default route. Both are written to `/etc/sysctl.d/91-kvm-edge-ipv6.conf`.
- Remote access `allowFrom` takes IPv6 addresses and subnets.

Left for later: public AAAA records for websites and remote access, isolated networks with IPv6 (ULA), NDP proxying for providers that put a single /64 on the link instead of routing it, and showing which address a VM actually got.

## Phase 6: Virtual machines (done)

Cockpit-style management of the host's VMs, decided 2026-12-19. Every change goes through the root agent, as new commands with checked arguments, and the UI process stays unprivileged, reading libvirt through its read-only socket. VM actions take effect directly rather than through revisions: libvirt already keeps VM definitions, and starting or stopping a VM isn't configuration. Networking (address reservations, port forwards, websites) keeps the save, apply, and confirm-or-roll-back flow, and VMs link to it by their interfaces' MAC addresses.

- **6a: Power, settings, and usage (done).**
  - `kvmedge/vms.py` (UI, read-only) lists every VM on `qemu:///system` from `virsh -r`: `list --all --uuid` (with `--autostart` and `--persistent`), `dumpxml` (and `--inactive` for running VMs, to show changes waiting for the next start), and one `domstats --state --cpu-total --balloon --interface --block` for all of them. CPU, disk, and network use are rates between two readings, kept in the UI process; the list is cached for 2 seconds and polled every 3 while the page is open, and use figures update in place so the page doesn't redraw under the cursor.
  - `kvmedge/machines.py` (agent) adds three commands, each naming a VM by UUID: `vm-power` (start, shutdown, reboot, reset, forceoff, pause, resume; a guest that suspended itself is woken with `dompmwakeup`), `vm-settings` (name, vCPUs, memory, autostart; `null` leaves one as it is), and `vm-delete` (disk names to delete with it). Actions that don't fit the VM's state are refused with an explanation before virsh runs.
  - Settings are written by editing the inactive definition (read with `--security-info`, so passwords survive, and keeping namespaced metadata's prefixes) and `virsh define`; vCPU and maximum are kept equal, and a CPU topology is adjusted to multiply to the new count. Running VMs also get `setvcpus --live` and `setmem --live` when the value fits what they started with. Definitions with a `<vcpus>` list or NUMA cells are refused, with `virsh edit` suggested.
  - Deleting is `undefine --managed-save --snapshots-metadata --checkpoints-metadata --nvram`, then `vol-delete` for each chosen disk, which must be a pool volume no other VM uses directly or as a backing file (checked across every pool's volumes).
  - The UI: power and use on each KVM Edge VM's card, a table of other VMs on the host with **Give it an address**, and a page per VM (`#guests/<uuid>`) with power, use, settings, disks, interfaces, and delete. Force off and force reset ask first; force off is offered when a shutdown hasn't finished after 30 seconds.
  - Command syntax and output formats were checked against libvirt 12's `test:///default` driver, including which commands a read-only connection may run.
- **6b: Storage and VM hardware (done).**
  - `kvmedge/storage.py` (UI, read-only) lists pools (`pool-list`, `pool-dumpxml`) and their volumes (`vol-list`, `vol-dumpxml`), up to 64 pools of 500 volumes, marking ISOs, the VMs using each volume (saved or running), and the volumes built on it.
  - `kvmedge/volumes.py` (agent) adds `pool-create` (only the standard `default` and `isos` directory pools, at libvirt's usual paths), `volume-create`, `volume-delete` (refused while a VM or a backing chain uses it), `storage-download`, `storage-import`, `storage-jobs`, and `storage-cancel`. Downloads and imports are background jobs (four at a time) so the agent's 180-second request limit doesn't apply; they write to a hidden partial file opened with `O_EXCL | O_NOFOLLOW` and rename it into place, then `pool-refresh`.
  - Downloads are HTTPS only, redirects included, refuse IP literals that aren't public, stop at 64 GiB or the pool's free space, and are deleted if a given SHA-256 doesn't match.
  - Uploads stream (1 MiB at a time, `application/octet-stream`, same-origin only) into the UI's `uploads/` directory as `<random>.part`; the agent opens that file with `O_NOFOLLOW`, requires a regular file with one link owned by the directory's owner, and copies what it opened. It copies rather than hard-links so the UI's user can't keep a handle on a file that becomes a VM's disk. Uploads the agent never took are removed after a day.
  - `kvmedge/machines.py` adds `vm-disk-add` (a new `<vm>-<target>.qcow2` or a spare volume, on the next free `vdX`, deleted again if attaching fails), `vm-disk-resize` (grow only: `blockresize` while running, else `vol-resize`), `vm-disk-detach` (the volume stays), `vm-cdrom` (`change-media`, or a new SATA or IDE drive for a shut-off VM), `vm-nic-add` (random `52:54:00` MAC, virtio), `vm-nic-remove`, and `vm-nic-move` (`update-device` with the interface's definition on the new network, keeping MAC, model, and PCI address). Each change is made with `--config --live` on a running VM, falling back to `--config` with a note.
  - The UI: a Storage page (pools with space, volumes with their users, downloads and uploads with progress and cancel), and buttons on each VM's disks and interfaces.
- **6c: New VMs (done).**
  - A cloud image catalog (Debian 13 and 12, Ubuntu 24.04 and 22.04, x86-64) in `kvmedge/storage.py`. `storage-cloud-image` names an entry, never a URL; the agent creates the `default` pool if needed, fetches the published `SHA512SUMS` or `SHA256SUMS` over HTTPS, and downloads the image as a background job checked against it.
  - `kvmedge/seediso.py` writes the cloud-init NoCloud seed: ISO 9660 with Joliet names, labelled `cidata`, checked with `blkid` and libarchive. `kvmedge/cloudinit.py` checks the user name, SSH keys (one per line, known key types), and password, hashes the password with SHA-512 crypt (written out, since Python 3.13 dropped `crypt`; checked against the specification's examples and `openssl passwd -6`), and writes `user-data` as JSON after `#cloud-config`, so nothing typed can change its structure. The seed goes in the disk's pool as `<vm>-cidata.iso`, mode 0600, and is never offered as an ISO for other VMs.
  - `kvmedge/newvm.py` adds `vm-create`: it checks everything first (name free, MAC free and `52:54:00`, network exists, sizes within the host), creates the disk (a qcow2 overlay on the image, or an empty qcow2 for an ISO install), writes the seed, and defines a q35 VM from XML it builds itself (validated against libvirt 12's RelaxNG schema and accepted by the test driver), removing the disk and seed again if a step fails. Windows gets SATA, e1000e, Hyper-V enlightenments, Secure Boot, and a TPM when `swtpm` is installed. VNC listens on a socket only, ready for the console in 6d.
  - Volumes handed to a VM (new VMs' images and 6b's attached volumes) must have a backing chain entirely inside the storage pools.
  - The UI: a New VM page (`#guests/new`) with in-place download progress, and, on a KVM Edge network, the address reservation saved as a revision with **Apply and start**. The agent's request limit rose to 16 KiB for SSH keys.
- **6d: Console (done).**
  - noVNC 1.7.0 (MPL-2.0), unchanged, in `static/vendor/novnc` with its licences and provenance (tarball SHA-256, and how to diff it against the release): the only third-party code in KVM Edge. The UI serves its `.js` files by exact path only. The page's security policy gains `img-src 'self' data:` for noVNC's cursors and JPEG updates.
  - `kvmedge/console.py` adds `vm-console`: for a running VM, the agent opens the VNC socket libvirt made (only `/var/lib/libvirt/qemu/domain-*/vnc.sock`, no symlinks), a VNC TCP port, or the serial console's `/dev/pts` pty (set raw, so nothing echoes into the guest), and passes the open file back over its socket with `SCM_RIGHTS`.
  - `kvmedge/tickets.py`: the UI's POST gets the open file and a single-use ticket (30 seconds, bound to the session and VM, at most 8 consoles), so problems arrive as ordinary JSON errors; the WebSocket presents the ticket. A new text console on the same VM takes over from the old one.
  - `kvmedge/websocket.py`: an RFC 6455 server side written in-house (handshake, masked frames, ping, close) and a bridge with backpressure. The WebSocket checks Origin, and the console closes when the session ends.
  - The UI: `#guests/<uuid>/console` (graphical, with Ctrl+Alt+Del, typing text as key presses, fit to window, full screen) and `#guests/<uuid>/console/text`, a terminal emulator written in-house (`static/terminal.js`: VT100/xterm sequences, colours, the alternate screen, scrollback) that the page keeps connected across its redraws.
- **6e: Snapshots (done).**
  - `kvmedge/snapshots.py`: the agent's `vm-snapshot-create`, `vm-snapshot-revert`, and `vm-snapshot-delete`. Names are 1–64 letters, numbers, dots, hyphens, and underscores; descriptions up to 500 characters without control characters. Arguments were checked with `virsh snapshot-create-as --print-xml` against libvirt 12's `domainsnapshot.rng`.
  - Internal snapshots for BIOS VMs whose writable disks are all qcow2; external ones (explicit `--diskspec` per disk, CD-ROMs and read-only or shared disks left out, `--memspec` into a root-only folder outside the pools for running VMs, `--disk-only` for shut-off ones) for UEFI VMs or raw disks, only on libvirt 9.9 or newer, which can revert them. Pools are refreshed afterwards so the new overlay files show on the Storage page.
  - Deleting a VM is refused while it has external snapshots, which would otherwise leave their files behind.
  - The UI: a Snapshots panel on each VM's page (`GET /api/vms/<uuid>/snapshots`, read with `virsh -r`), with dialogs to take, revert to, and delete snapshots.

## Phase 7: Firewall rules (done)

KVM Edge's nftables table used to filter only traffic in and out of its own bridges. Phase 7, decided 2026-12-19, adds rules for the host and for VMs. Firewall changes are confirmed or rolled back like every apply, and every rule shows its packet counter, so it's clear which rules match traffic.

### 7a: The host's own ports (done)

- An opt-in input chain in its own table, `inet kvmwebui_host`, so it covers IPv4 and IPv6. It drops new connections to the host except the ports allowed, each from anywhere or from listed addresses and subnets. Replies, loopback, ICMP, the host's own DHCP replies, DHCP and DNS from VMs on KVM Edge's and libvirt's NAT, routed, and isolated bridges, and Caddy's ports while websites or remote access exist are always allowed. Other firewalls (ufw, firewalld, Docker) keep working: a packet any table drops stays dropped.
- The configuration gains `firewall.hostInput` and a `hostRules` section (name, TCP, UDP or both, a port or range, and sources). Every rule carries the comment `kvm-edge:<id>`, and the agent's `firewall-counters` command reads the counters with `nft -j`.
- **Lockout protection.** The UI refuses to save, or restore, a configuration whose host firewall would block SSH (the ports in `sshd_config`) from an address with an SSH session open now (`ss`), or that allows SSH from nowhere when no session is open.
- The UI: a Firewall page with the on/off switch (turning it on offers an SSH rule), what's always allowed, the rules with packet counters refreshed every 5 seconds, and the services listening on the host, each with what the firewall does with it and an **Allow** button.

### 7b: VM traffic (done)

- **Port forward sources.** Each port forward has an optional list of IPv4 sources (`from`); only they get the DNAT. VMs and the host itself always can.
- **Restricted outgoing traffic.** VMs listed in `firewall.restrictOutbound` open only the new connections their outgoing rules allow, then a counted drop; replies, DHCP and DNS are unaffected.
- **Incoming rules** let outside machines reach one VM on a routed network that's closed to incoming connections.
- **Between networks.** `networkRules` allow new connections from one NAT or routed network to another; replies are allowed while any such rule exists.
- The `vmRules` section holds incoming and outgoing rules: a VM, TCP, UDP, both, or all traffic, a port or range, and IPv4 addresses. A rule that can't take effect (an outgoing rule for an unrestricted VM, an incoming rule on a NAT network or an open routed one, a network rule involving an isolated or bridged network) is kept, left out of the table, and marked with the reason, so changing a network never fails because of a rule.
- Every rule, and every port forward, carries a `kvm-edge:<id>` comment; the agent's `firewall-counters` reads both tables.
- The UI: a **VM traffic** tab on the Firewall page, with each VM's incoming and outgoing state, its rules, and rules between networks. Port forwards gain **Allow only from** and a connection count. Removing a VM or a network removes its rules.

## Phase 8: VMs from elsewhere, more storage, and backups

Asked for on 2026-12-20, after Phase 5d: adopting VMs made before KVM Edge or with other tools, storage pools beyond libvirt's standard two, and backups to remote storage.

### 8a: Bringing VMs over, and pools anywhere (done)

- **Bring onto KVM Edge.** The Add existing VM dialog, opened from **Other VMs on this host**, offers to move the VM's interface to the chosen KVM Edge network after saving its address. It uses the same `update-device` change as **Move**, keeps the MAC address, and switches a running VM at once if libvirt allows it. A network that isn't on the host yet, or a temporary (transient) VM, is explained instead.
- **Pools.** `pool-create` takes a kind: `standard` (the old two), `dir` (any directory, checked after following links against the system's trees, KVM Edge's state, `/var` outside libvirt's storage, home directories themselves, hidden directories, and other pools), or `netfs` (an NFS share libvirt mounts, at an empty or new mount point). A pool that fails to build or start is undefined again. Downloads and uploads work into NFS pools too.
- **Start** and **Remove** for pools. Removing stops and undefines a pool no VM uses, and never deletes files.
- Agent refusals no longer offer "Reload latest", which only fits a revision conflict.

Left out: LVM, iSCSI, and other pool kinds; checking NFS exports from the UI (`showmount`); renaming pools.

### 8b: Backups (done)

- `kvmedge/backups.py`: settings in the agent's state (`backups.json`, root only), a worker that runs jobs one at a time, and a scheduler thread. Running VMs are copied with a push-mode `backup-begin` into a work directory, frozen with `domfsfreeze`/`domfsthaw` around the start when the guest agent answers; shut-off ones with `qemu-img convert`. The archive (tar: `manifest.json`, `domain.xml`, `disks/*.qcow2`, `nvram/`, `tpm/`) streams through `zstd` and `openssl enc` (AES-256-CBC, PBKDF2-SHA256 600,000 iterations, passphrase through a pipe) to the destination; an HMAC-SHA256 of the ciphertext under a separately derived key goes in the index, with a key check so a wrong passphrase is caught at once.
- `kvmedge/destinations.py`: a directory, SFTP (a small SFTP v3 client over `ssh -s sftp`, pipelined, with the confirmed host key and a per-destination ed25519 key), FTP(S) through `ftplib`, and S3 (SigV4, multipart in parts sized to fit 10,000, path-style or virtual-hosted). All stream; uploads go to a part file and are renamed.
- Retention by file name: a schedule deletes only its own oldest backups of each VM.
- Restore unpacks only known members (no links, no paths outside the pool), checks the HMAC before defining, keeps the UUID and MACs only when the original is gone, and removes what it wrote on any failure.
- UI: a Backups page, each destination's backups, and a panel on each VM's page.
- Also: pools and backup directories in `/home` are refused, since the agent runs with `ProtectHome`.

Left for later, then done in 8c to 8f: speed limits, alerts when a backup fails, restoring over an existing VM, and incremental backups.

### 8c: Speed limits (done)

- Each destination can have a limit in Mbit/s (`limitMbps`). The stream an upload reads from is held to it on average, in small reads so the pace is even, which works the same for every kind of destination; restores reading from the destination are held to it too.

### 8d: Alerts (done)

- `kvmedge/alerts.py`: webhooks (JSON, Slack/Mattermost, Discord, ntfy) through `urllib`, https unless the host is private, and email through `smtplib` with STARTTLS or TLS (plain SMTP only to private hosts), with addresses checked so nothing can be added to the headers. Each channel is tried three times, 5 and 30 seconds apart.
- Failed scheduled backups always alert; failures of backups made by hand and finished scheduled backups only if asked. Alerts go out from their own thread, so the next backup isn't held up, and the result of the last one is kept for the page. The webhook URL and SMTP password stay in the agent's state.

### 8e: Restoring over a VM (done)

- `restore(..., replace=True)` puts a backup back over the VM it was made from, keeping its UUID, name, and MACs. It refuses a VM that's running, has snapshots, or has a backup or restore waiting, and disks that aren't plain files or that another volume uses as its base image.
- Each disk the VM has is unpacked beside the file it replaces under a temporary name, on the same filesystem; once the HMAC matches, each takes the old file's place with one rename and its owner and mode. UEFI variables replace the VM's own through a rename, and TPM state is swapped. Disks the backup has that the VM no longer does go into the chosen pool; disks the VM has that the backup doesn't are detached and kept.

### 8f: Incremental backups (done)

- A schedule's `fullEvery` (1 to 60, 1 by default) makes a full backup every so many runs. Each backup in between is libvirt's push-mode `backup-begin` with `<incremental>` naming the checkpoint the one before set, and a new checkpoint (a persistent bitmap in each qcow2 disk), so QEMU copies only the clusters written since. Only the newest checkpoint for each schedule and VM is kept.
- Its name ends `<schedule>i`, and its index names its `base`. The next backup is a full one when it's time, or when the VM is shut off, has a disk that isn't qcow2, its disks changed, the checkpoint or the base backup is gone, the destination changed, or the passphrase changed.
- Restoring walks the bases back to the full backup, downloads and checks each in order, and applies each one's disks with `qemu-img rebase -u` onto the disk so far, then `qemu-img commit`. A disk that grew in between is handled. The restore dialog says how many backups it needs.
- Pruning keeps every backup a kept one builds on; deleting a backup a newer one builds on is refused. Removing a schedule deletes its checkpoints, and replacing a VM from a backup (8e) drops its checkpoints, since the disks no longer hold them.
- Tested against a fake libvirt writing real sparse qcow2 increments, restored with real qemu-img to identical guest data; not yet against a live QEMU.

## Phase 9: Docker containers

Built into KVM Edge rather than integrating Portainer or Dockge, or forking one: a second UI would mean a second sign-in and another app holding Docker's root-equivalent socket, and a fork brings another language stack to maintain. The root agent talks to the Docker Engine API on its unix socket with a fixed set of calls, and the UI never gets the socket.

### 9a: Containers and images (done)

- `kvmedge/docker.py`: an HTTP client over the unix socket (Docker 20.10 and newer: the API version is agreed with Docker from its ping, from 1.41 up to 1.57, the newest checked against Docker's API changelog, and agreed again when Docker refuses it, as Docker 29 does for anything before 1.44), with containers named only by hex ID and images by ID or a checked reference. Commands: state, stats (CPU and memory, measured in parallel and read on their own slower timer), container start, stop, restart, pause, resume, kill, and remove (refused while running), logs (the last 1 to 2,000 lines, unframed for containers without a terminal), pull (in the background, with layer progress), image remove, and pruning unnamed images or stopped containers.
- A Containers page: containers grouped by Compose project, with state, published ports, and use; a warning naming containers that publish ports on every address, since Docker's rules bypass the host firewall; images with their size and the containers using them; logs in a dialog.
- Without Docker, the page says how to install it.

### 9b: Compose stacks, shells, and websites (done)

- Shells: the agent creates a Docker exec with a terminal, sends the upgrade request on its own socket, reads the reply a byte at a time so no output is lost to a buffer, and passes the socket to the UI with the same ticket and WebSocket bridge as a VM's serial console. The browser's terminal tells Docker its size as the window changes.
- `kvmedge/stacks.py`: stacks in the agent's state (`stacks/NAME/compose.yaml` and `.env`, 0600), checked with `docker compose config` in a scratch project before they replace the saved files. Up, update (pull, then up), restart, stop, and remove (down, then the directory, and named volumes if asked) run as background jobs keeping their output. Compose v2 only, as a plugin or standalone; Docker's client settings live in the agent's state because of `ProtectHome`.
- Websites can target `host`, meaning 127.0.0.1, which the Caddyfile, health checks, and change descriptions understand; ports 80 and 443 are refused there. The Containers page offers a website beside each published TCP port.

Left for later: building images from a Dockerfile, private registry logins from the UI, container networks and volumes as their own lists, and creating single containers without a compose file.

## Phase 10: Installing on Ubuntu LTS, and updates (done)

Ubuntu LTS (22.04, 24.04, 26.04) is the target. The installer works on a fresh server and on one that already runs VMs or containers. Decided: anything missing is installed by default without asking, with `--no-...` options to leave parts out. Docker comes from Ubuntu's archive, never Docker's repository. Updates come from tagged GitHub releases through an installed command.

- `kvmedge/hostsetup.py`, standalone so it runs from the release before anything is installed, looks at the host:
  - the system and CPU virtualization;
  - installed packages and snaps;
  - libvirt's VMs and networks, and Docker with Compose v2;
  - VirtualBox and VMware, LXD and Incus, Podman;
  - bridges and their subnets, ports 80, 443 and the UI's;
  - ufw's forward policy and firewalld.

  It plans only missing packages, after checking apt can install each (`apt-cache policy`). `install.sh --check` prints that report and changes nothing.
- Docker of any other kind (docker-ce, snap, podman-docker, or a bare binary) is never installed over. Compose v2 is added from the engine's own source. Caddy is always installed, from Caddy's own apt source (since Phase 11's follow-up; before that, only on systems whose packages lack it, such as Ubuntu 22.04): the key is downloaded from Caddy's address, checked against its pinned fingerprint (`hostsetup.py fingerprint`, an OpenPGP v4 fingerprint in the standard library, so no gpg), and named in the source's `signed-by`. Where another program holds port 80 or 443, Caddy is installed with a `policy-rc.d` that keeps its service from starting, then disabled, and the installer says how to start it once the ports are free.
- Choices go in `/etc/kvm-edge/install.conf`; flags override them, and `--with-...` turns parts back on.
- Rerunning the installer is an update:
  - it backs up the UI's state, `/etc/kvm-edge` and the agent's top-level records to `/var/backups/kvm-edge/` (five kept);
  - it keeps the running version as `/opt/kvm-edge.previous`;
  - after restarting, it waits for both services and an HTTP answer from the UI;
  - if they don't come, it puts the previous files, units and state back.
- `kvm-edge` (`/usr/local/sbin`, `kvmedge/updater.py`) offers `version` and `update [--check] [--version vX.Y.Z] [--force]`, plus `status`, `start`, `stop [--force]` and `restart [--force]` (`kvmedge/service.py`, standalone like the updater).
  - `stop` and `restart` cover the agent and UI only. The firewall unit is never stopped or restarted, so port forwards and VM rules stay loaded.
  - They first ask the agent over its socket for an unconfirmed change and running backup, restore, download, pull and stack jobs, and refuse while there are any, unless `--force`.
  - `start` and `restart` wait up to 30 seconds for both services and an HTTP answer, like the installer.
  - It reads the latest release from GitHub's API, and downloads the tag's tarball into `/var/lib/kvm-edge-update` (0700, 200 MiB at most).
  - It unpacks only plain files and directories inside that directory (links are skipped), then runs that release's `install.sh`.
  - `UPDATE_REPO` in `install.conf` points it at a fork.
- `VERSION` holds the release number; a checkout off the tag installs as `X.Y.Z+git.<commit>`. [RELEASING.md](RELEASING.md) has the release steps.
- The README now leads with Ubuntu, and its bridged-network guide starts with netplan (`netplan try` undoes a change that cuts off SSH).
- Tested in Ubuntu 24.04 and 22.04 minimal cloud-image VMs:
  - a fresh install, all the way to the services running and the UI answering;
  - a rerun as an update, with the state backed up;
  - a broken update rolled back to the previous version by itself;
  - a host with nginx on port 80 and ufw on, installed `--no-docker`, then turned back on with `--with-docker`.

  On 22.04, Compose came from `docker-compose-v2` and Caddy from Caddy's own source. Not yet tested on Ubuntu 26.04 (only `--check`), or with Docker's own `docker-ce`, the Docker snap, or LXD already installed.

Left for later: refusing an update while the agent has a backup, restore or stack job running, showing the version and available updates in the UI, an optional timer that checks for releases, and signed releases.

## Phase 11: Websites behind Cloudflare's proxy (done)

Let's Encrypt often can't reach Caddy through Cloudflare's proxy: TLS-ALPN never passes it, and HTTP-01 fails under settings such as Always Use HTTPS. Websites, and remote access by hostname, can be marked **Behind Cloudflare's proxy** (`cloudflareProxy`) and get a Cloudflare Origin CA certificate instead.

- **Keys stay with root.** `kvmedge/origincerts.py` works as follows:
  - The agent makes an EC P-256 key and a certificate request with `openssl`.
  - The UI posts the request to `POST /certificates` (`origin-ecc`, 15 years).
  - The agent checks the certificate against its key, the names and the issuer, then installs it in `/etc/kvm-edge/certs`: the certificate 0644, the key 0640 root:caddy, plus a JSON file with names, expiry and fingerprint.
  - The agent's `origin-request` and `origin-install` only accept names the saved configuration puts behind the proxy.
  - Certificates no confirmed or saved configuration uses are removed when a change is confirmed.
- **Getting them when needed.** The Deployments page's plan first gets any certificate that's missing, lacks a name, or has under 30 days left (`OriginIssuer`). A refusal is reported in place of the agent's blocker, and not retried for five minutes.
- **Caddy:** `tls CERT KEY` in the site block, and in its www redirect's.
- **DNS:** proxied names are created proxied, or get a "Turn on Cloudflare's proxy" change. Each zone's SSL/TLS mode is read (`settings/ssl`), with a warning unless it's Full (strict). A proxied record not marked in KVM Edge is left alone, with a warning.
- **Health:** the certificate Caddy serves is compared with the installed one's fingerprint, since the Origin CA's roots expire before the certificates do.
- **Replacing a certificate:**
  - `origin-install` reloads Caddy when the applied revision, or one waiting for confirmation, uses the name. Same files mean an unchanged configuration, so only a forced reload rereads them (`systemctl reload caddy` runs `caddy reload --force`; the Caddy test checks both).
  - **New certificate** (`POST /api/dns/origin/renew`) issues a new key and certificate now, then revokes the old one by its Cloudflare id (`DELETE /certificates/{id}`), but only once Caddy has reloaded.
- **Allow list:**
  - For a proxied remote-access hostname, Caddy's `remote_ip` list adds Cloudflare's published ranges.
  - The UI checks `CF-Connecting-IP` against the saved and applied lists, but only when the connecting address Caddy reports is Cloudflare's.
  - Sign-in throttling counts that visitor address too.
  - **Known gap:** WARP and Workers share Cloudflare's ranges. Closing it needs Authenticated Origin Pulls, which isn't done yet.
- **Caddy 2.10 or later.** Found on a real server: Cloudflare offers origins only X25519MLKEM768, so Caddy before 2.10 refuses every handshake from it ("no key exchanges supported", error 525), while direct connections work. Tested with `openssl s_client -groups X25519MLKEM768`: Ubuntu's 2.6.2 and Caddy's 2.9.1 refuse it, Caddy's 2.10.0 accepts it.
  - The installer installs Caddy from Caddy's own source everywhere, and upgrades a Caddy package older than 2.10 (`--only-upgrade`, keeping the Caddyfile). If the source can't be added, the system's Caddy is installed instead, with a warning.
  - Host facts include `caddy version`. Below 2.10, with a website or remote access behind the proxy, the configuration warns once, the Deployments plan carries the warning, and proxied websites' badges say **Caddy too old** instead of **HTTPS ready**.
- **Tests:** `tests/test_origin_certs.py` signs requests with a fake Origin CA through openssl, and has a real Caddy 2.6 serve the result while the health probe checks it.

## Phase 12: Platform foundation

Planned in [FEATURE_EXPANSION.md](FEATURE_EXPANSION.md#phase-12--platform-foundation-and-safe-operations-p0-l).

### 12a: Capabilities (done)

- **`kvmedge/capabilities.py`**, run by the agent as root (`capabilities` command, kept for five minutes). It reads:
  - `/dev/kvm` and the CPU's flags;
  - `virsh version --daemon`;
  - `virsh domcapabilities --machine q35`: KVM first, then QEMU's emulation if KVM fails;
  - `virsh pool-capabilities` and the NFS client;
  - `swtpm`, the backup tools, `nft --version` and `iptables --version`;
  - `caddy version`, Docker's `/version`, Compose's version, and `/sys/kernel/iommu_groups`.
- **What it reports:**
  - items, each with a status (ok, limited, missing, unknown or info), a version, details and a fix;
  - features (`vm.create`, `vm.uefi`, `vm.secureBoot`, `vm.tpm`, `backups.live`, `storage.nfs`, `docker`, `compose`, `websites` and `cloudflareProxy`), each available, unavailable or unknown, with a reason.
- **`GET /api/capabilities`** (`?refresh=1` reads the host again). Without the agent it answers `available: false` with no features.
- **The Host page** shows the items by area.
- **Gating:** `lacks(id)` in `static/api.js` is true only for a feature known to be missing, so unknown never hides anything. It's used for:
  - UEFI, Secure Boot and the TPM on the New VM page;
  - NFS pools in the new pool dialog;
  - live backups on the Backups page.
- **Tests:** real `domcapabilities` and `pool-capabilities` output from libvirt 12.0 with QEMU 10.2. The older host (Ubuntu 22.04's libvirt 8.0 and QEMU 6.2) is derived from it, without OVMF, swtpm, or a backup feature. Also covered: a bare host, Docker not answering, KVM failing, and the endpoint with and without the agent.
- **Left for later parts of Phase 12:**
  - checking the agent's own commands against these features (for example refusing UEFI where there's none, rather than letting libvirt fail);
  - more features as later phases need them, such as passthrough and Docker networks.

### 12b: Tasks (done)

- **`kvmedge/tasks.py`:** a `Task` base class and the agent's one `Tasks` registry.
  - Image pulls, stack actions, downloads and uploads, and backups and restores are `Task`s. Each module still runs its own: Backups keeps its queue and single worker, Storage its limit of four transfers, and each page its own view.
  - States: queued, running, done, failed, cancelled and interrupted.
  - Every task that hasn't finished, and the last 200 that have, are kept in the agent's `tasks.json`. It's written when a task starts, finishes, or records recovery data, and not for progress.
- **Locks:** a task holds resource keys, shared or exclusive: `vm:<uuid>`, `vm-name:<name>`, `pool:<name>`, `file:<pool>/<name>`, `destination:<id>`, `image:<reference>` and `stack:<name>`.
  - A task that would clash is refused, with the module's own message.
  - So is an operation that would clash, through `Tasks.check()`. The agent checks it for VM deletion, snapshots, disk changes, power and settings (shared, so it only meets restores over the VM), VM creation by name, and pool removal.
  - The checks for one pull per image and one action per stack, and the backup/restore check, now go through the locks.
- **Cancelling:** `Task.canceller` is set by the owner.
  - Pulls are newly cancellable: their Unix socket is shut down, and Docker stops pulling when its client goes.
  - Stack actions are newly cancellable: Compose gets SIGTERM.
  - Transfers, backups and restores keep their existing cancellation.
  - `task-cancel` reaches any of them.
- **Recovery:** each module records what it would need to clean up (`Tasks.remember`), and registers a handler for its kinds. `Agent.start()` runs them, now before the backup threads start. Each handler returns a sentence for the task's notes.
  - **Downloads and uploads:** the partial file.
  - **Backups:**
    - libvirt's backup job, if `domjobinfo` still shows one;
    - the work directory;
    - the new checkpoint, unless a chain uses it;
    - a Backups history entry, and the alert for a scheduled backup.
  - **Restores:** the disk files it was writing, unless a VM uses them, and a warning if it had begun swapping disks in.
  - **Pulls and stack actions:** advice only.
- **Commands and endpoints:** `task-list` and `task-cancel`, `GET /api/tasks` and `POST /api/tasks/cancel`.
- **CLI:** `kvm-edge stop`, `restart` and `status` list tasks from `task-list`. They fall back to the per-module commands for an older agent, as during an update.
- **The Tasks page:** running and waiting tasks with progress and Cancel; finished tasks with their result and notes; a callout for tasks interrupted in the last day. The Backups and Containers pages show the new interrupted and cancelled states.
- **Tests (`tests/test_tasks.py`):**
  - the registry, persistence and its bounds, locks, cancelling, and recovery;
  - a download holding its file and pool;
  - real backup and restore runs stopped part-way, with the task file left as a crash leaves it, then recovered;
  - cancelling a real Compose process, and a pull against the fake engine, which sees the client go;
  - the agent's commands and VM guards, and the endpoints with and without the agent.
- **Left for later:**
  - Backups still keeps its own history in `backups.json` for the Backups page, beside the task history.
  - VM creation and snapshots still run in the request rather than as tasks.
  - Audit events (12c) will record who started or cancelled a task. (Done in 12c.)

### 12c: Audit log (done)

- **`kvmedge/audit.py`:** `Audit`, a bounded JSON-lines log. It's appended to with mode 0600 and moved to `.1` at 2 MiB. It also holds the shared filters, paging cursor, and redaction.
  - **An event:** `id`, `at` (UTC, microseconds), `host`, `actor` {kind, name, via, address, session}, `action`, `resource` {type, id, name}, `outcome`, `status`, `error`, `request`, `task` and `details`.
  - **Actors:** `user`, `local` (the local address without an account: the SSH tunnel or the host itself), `visitor` (not signed in), `schedule` and `agent`. `session` is the first 12 hex digits of the session's SHA-256, never the cookie.
  - **Outcomes:** `ok`, `refused` (4xx), `denied` (401/403), `failed` (5xx), and a task's own `done`, `failed`, `cancelled` and `interrupted`.
  - **Redaction:** the UI keeps only the fields `app.AUDITED` lists for each path. `clean()` then redacts secret-looking keys anywhere, and `scrub()` removes PEM blocks, URL credentials and queries, and bounds lengths.
- **The UI (`app.py`):**
  - `AUDITED` lists every POST path, and the PUT, either with what to record or as `None` for reads and checks. A test fails if a new path is missing from it.
  - The event is written just before the reply, so it's there for whoever reads next.
  - The request ID goes out as `X-Request-Id`, and to the agent as the request's `context`, with the actor. An agent from before then refuses an unknown key, so the UI asks again without it.
- **The agent:**
  - `Agent.handle` passes the context to `Tasks.acting()`. Tasks keep `actor` and `request`, and replies list the IDs of the tasks a request started in `taskIds`, which the UI records and doesn't pass on.
  - Scheduled backups act as their schedule.
  - `Tasks.finish` and `Tasks.recover` record each task's end. Rollbacks after a restart or an expired confirmation are recorded as the agent's.
  - The new command is `audit-list` (filters, before, limit).
- **Endpoint:** `GET /api/audit` with `q`, `outcome`, `actor`, `since`, `until`, `before`, `limit` (≤ 1000).
  - It merges both logs newest first, and says if the agent couldn't be asked.
  - `format=csv|jsonl` downloads up to 10,000 events, and is itself recorded. CSV cells that a spreadsheet would run as a formula are prefixed with `'`.
- **Not recorded:**
  - reads;
  - requests without a session, apart from sign-in attempts, or ones throttled away (both would let anyone flood the log);
  - snapshot descriptions and other free text.
- **UI:**
  - the **Audit log** page: filters, paging, export links, and **Related** to follow a request to its task;
  - the Tasks page shows who started each task.
- **Tests (`tests/test_audit.py`):**
  - redaction, rotation, damaged lines, filters and paging;
  - task actors and end events, including after a restart, and agent rollbacks;
  - context and `taskIds` through the real agent socket;
  - a test that sends secrets to every secret-bearing endpoint and finds none in either file;
  - sign-in and session actors, and throttled and unauthenticated requests left out;
  - export, and CSV formula escaping.
- **Left for later:** per-user identities come with RBAC (Phase 19), and the actor already carries a name and session for them. Denied requests from roles, and a retention setting, come then too.

### 12d: Reviewed changes, request checks and errors (done)

- **Previews (`kvmedge/previews.py`):** the agent's `preview` command (action, arguments) runs a command's own checks without acting. It returns:
  - `impact`: a title; changes, each with an effect (`delete`, `change` or `keep`) and a sentence; warnings; and the state the outcome depends on;
  - `blockers`: the checks that fail;
  - `digest`: a SHA-256 of the impact.

  A preview holds names, paths and IDs only, never anything that changes by itself, such as a container's uptime.
  - **vm-delete:** the definition, the disks chosen, internal snapshots, and the disks kept. It warns about backup schedules that name the VM.
  - **vm-snapshot-revert:** what goes back, what's lost, a change of power state, and the other snapshots kept.
  - **volume-delete:** the volume's path. It's blocked by VMs using it, base images, and tasks using the file.
  - **docker-prune:** the exact containers or images. It warns when stacks lose containers, and says how much space is freed.
  - **docker-stack-remove:** containers, networks, the directory with what's in it, and volumes deleted or kept.
  - To share the checks, `Machines.delete_plan`, `Storage.volume_delete_plan` and `Stacks.remove_plan` were split from the operations. Volume deletion now also refuses while a task uses the file.
- **Confirmations (`kvmedge/reviews.py`):** `POST /api/preview` {path, payload} issues a token. It's bound to:
  - the session key;
  - the command and its exact arguments;
  - the digest.

  It's single-use, lasts 120 s, and at most 200 are held. The five changes need `confirm`: without one the answer is 428, and with a bad one 409 with `review: true`.
  - The UI sends the digest to the agent as the context's `expect`. `Agent.handle` recomputes the preview just before acting, and refuses with `changed: true` if there's a blocker now, or the digest differs.
  - The audit event of a reviewed change has `reviewed: true`.
- **Request checks:** `app.FIELD_TYPES` gives every field sent to the agent its exact JSON types (`true` isn't a number), or null. `call_agent` and the preview answer a wrong type with 422 and `field`. A test fails if a field has no type.
- **Errors:** every error reply carries `requestId`.
  - In the browser, `RequestError` keeps the method.
  - Failed changes show **Reference**, which opens the audit log filtered to that request.
  - A field the server names is marked in the dialog.
- **UI (`static/review.js`):** `startReview(path, payload)` runs on the open dialog. It shows the preview in `[data-impact]`, disables Submit until a confirmation arrives, previews again when the dialog's fields change the payload, and previews again after a refusal. `reviewed(payload)` adds the confirmation.
- **Tests (`tests/test_previews.py`, and updated endpoint tests):**
  - confirmations: single use, owner, arguments, expiry, bound;
  - field types;
  - each preview against the fake libvirt and a stubbed Docker;
  - digests that ignore uptime;
  - rechecks refusing after a VM starts or a snapshot is added;
  - the endpoints end to end.

  The dialogs were also driven in headless Chromium, through a refused revert, a fresh preview, and deleting a VM with one disk.
- **Left for later:**
  - previews for restoring over a VM, pool removal, disk detach and image removal;
  - field-level errors from the agent itself;
  - a frontend form-validation component beyond the existing live validators.


### 12e: CI matrix and threat-model review (done)

- **CI (`.github/workflows/ci.yml`)** runs on every pull request and push to `main`:
  - **Tests:** the whole suite, as an ordinary user, in Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13 containers, on each release's own Python (3.10 to 3.14). openssl, zstd and ssh-keygen are installed so the backup tests run, and so is Caddy where the release has it, so the generated Caddyfiles are checked by `caddy adapt`.
  - **Checks:** `node --check` on every frontend module, shellcheck on `install.sh`, and compiling on Python 3.10.
  - **Browser:** `tests/browser/test_browser.py`, in Chromium through Playwright. These test dependencies are installed in CI only. The tests drive the real UI and agent with libvirt faked:
    - every page opens without errors;
    - a revert that was reviewed before a new snapshot is refused and reviewed again;
    - deleting a VM shows which disks go;
    - the audit log shows a snapshot just taken.

    Without Playwright they're skipped; `KVM_EDGE_BROWSER_TESTS=required` makes that a failure.
- **Project rules (`tests/test_project.py`):**
  - what runs on a host imports only the standard library (`sys.stdlib_module_names`);
  - noVNC is the only vendored code;
  - every frontend `import { … } from "./x.js"` names something x.js exports;
  - the page loads only `/app.js` and `/style.css`.
- **Threat model ([THREAT_MODEL.md](THREAT_MODEL.md))** covers privileged commands, browser access and console tickets, paths and outbound requests, secrets, and Docker exposure: their controls, what changed, and the accepted risks. Changes from the review:
  - **`kvmedge/safehttp.py`:**
    - downloads connect only to public addresses, checked on the socket's peer before TLS, so DNS answers, rebinding, numeric host forms and redirects are all covered;
    - Cloudflare and S3 requests refuse redirects, which would carry their `Authorization` header elsewhere;
    - webhooks don't follow a redirect from https to http.
  - **The agent refuses wrongly typed values** instead of raising inside a command. Nine spots: the command name, the VM power action, backup destination and schedule IDs, the webhook format, the email security setting, the SFTP/FTP directory, and the S3 region and prefix. `tests/test_hostile_requests.py` sends every command about 4,300 malformed requests, including fields inside objects, and checks each gets an error reply and the host is untouched.
  - **`UnixConnection.connect`** closes its socket when it can't connect to Docker.
- **Left for later:**
  - signed releases;
  - real-host integration runs (libvirt, Docker, nftables) in CI, which need self-hosted runners;
  - keyboard and accessibility checks in the browser tests.

### 12f: Upgrade checks, health and task-aware maintenance (done)

- **Checks before an update (`kvmedge/checks.py`, `kvm-edge check`).** Run by the installer before it changes anything, with the new release's own code. Read-only, and it doesn't follow links.
  - **Reads every file KVM Edge keeps, as the new release will:**
    - the configuration and its revisions (upgraded and validated, as `Store` does);
    - `auth.json` and `dns-provider.json`;
    - the agent's `state.json`, with its applied and pending revisions;
    - `backups.json`: destination kinds, schedules and the passphrase;
    - `tasks.json` and stacks.
  - **Checks the host:** Python 3.10 or later, and room for the release, the state backup and KVM Edge's records.
  - **Problems stop the install** with "Nothing was changed": a file this release can't read, too old a Python, or too little room. A file root alone can read is a warning when run without root.
  - **Warnings don't stop it:** a pending change or unfinished tasks, which the restart interrupts, and old revisions that can't be restored.
  - **Overrides:** `install.sh --check` runs the checks alone, and `--skip-checks` (`install.sh` or `kvm-edge update`) installs anyway.
- **Maintenance in the agent (`Tasks.pause`, the agent's `maintenance` command).**
  - **While it lasts:** new tasks and applies are refused, saying why, and scheduled backups wait, then run once it ends.
  - **Ending:** it's in memory, ends by itself after the time given (at most a day), and a restart clears it.
  - **Audit:** turning it on or off is recorded as `agent.maintenance`. The `kvm-edge` command now names itself as the actor ("kvm-edge command", via the command line).
- **Task-aware stop, restart and update.** `--wait [MINUTES]` (default 60) and `--force` are mutually exclusive.
  - **`--wait`:** holds new tasks back, polls the agent every 10 seconds, and lists what's left whenever that changes.
  - **Timeout:** nothing changes, and new tasks may start again.
  - **Older agents:** one without the command is waited for without holding new tasks back.
  - **`update`:**
    - refuses while work is under way, as `restart` does;
    - with `--wait`, it downloads first so the wait is as short as possible, and checks for room before downloading;
    - a failed install ends the maintenance it started.
- **Health (the agent's `health` command, `GET /api/health`).**
  - **What's checked:**
    - the agent answers;
    - the UI and agent run the same release;
    - free space for KVM Edge's records, each running directory/fs/NFS storage pool, the backup work directory, and local backup destinations.
  - **How free space is judged:**
    - KVM Edge's records by amount: below 512 MiB is a warning and below 64 MiB a problem;
    - pools and backups by share (below 10%/3%), except that 50 GiB free is always fine and under 1 GiB always a problem.
  - **Where it shows:**
    - the Host page, in a new KVM Edge section;
    - the Overview's attention list, which also shows maintenance;
    - the Tasks page (maintenance);
    - `sudo kvm-edge status`, which lists only what needs a look.
- **Tests:** `tests/test_checks.py` (the update checks, maintenance, health); service, updater and endpoint tests for waiting, refusals and health; a browser test for maintenance on the Overview and Tasks pages.
- **Left for later:** maintenance that outlives a restart, health history and alerting on it (19b), and host-level maintenance and reboots (17g).

## Phase 14j/15d: Docker exposure and safe stack removal (done)

First of the container items in [FEATURE_EXPANSION.md](FEATURE_EXPANSION.md#first-actionable-implementation-backlog-ordered-prs), pulled forward as the backlog asks.

- **Who can reach a published port (`docker.reach`).**
  - **The kinds:** `everywhere` (no address, `0.0.0.0` or `::`), `local` (loopback), `lan` (RFC 1918, 100.64/10, link-local, fc00::/7), `public` (any other address), and `address` when it can't be told.
  - **Families:** a port Docker lists on both `0.0.0.0` and `::` is shown once, with both families.
  - **Containers reached other ways:** those on the host network (`HostConfig.NetworkMode`), and those with addresses of their own on macvlan/ipvlan networks (from `GET /networks`).
  - **On the page:** Public, LAN and Local badges, and a notice for each way a container is open.
- **Opening a stack to other networks is accepted by name.**
  - **The check:** saving reads `compose config --format json` and lists each port, `network_mode: host` and macvlan/ipvlan network (`stacks.exposures`). Anything open to other networks must be named in `public`, or the save is refused with the list (`Exposed`, passed to the browser as `exposed`).
  - **Remembered:** acceptances are kept in the stack's `.kvm-edge.json`, so only something new asks again, and a port taken away is forgotten.
  - **Ports on a LAN address** are allowed, with a note.
  - **Older Compose:** a Compose without `--format json` falls back to `--quiet`, with a note.
  - **Publish on 127.0.0.1 instead:** rewrites short-form ports (`8080:80`, `0.0.0.0:…`, `[::]:…`, a bare `80`, and flow lists) in the editor. Checked against Compose 2.40's reading of the result.
- **Removing a stack keeps its data by default.**
  - **Without asking:** `docker-stack-remove` takes `volumes` and `files`. Without them, it runs `down --remove-orphans` and moves the directory to `stacks/.removed/NAME.YYYYMMDDTHHMMSSZ`.
  - **Kept stacks:** listed as `keptStacks`, restored with `docker-stack-restore` (if the name is free and no project of that name was started elsewhere), or deleted with `docker-stack-delete-kept`, which is reviewed.
  - **The review:**
    - lists containers, networks and named volumes;
    - lists bind mounts from the stack's directory, which go with it, and from elsewhere, which are never deleted;
    - warns when data would be deleted.
  - **Typing the name:** the UI asks for the stack's name before deleting data.
- **Audit:** `stack.save` keeps the accepted keys; `stack.remove` keeps `volumes` and `files`; `stack.restore` and `stack.delete-kept` are new.
- **Tests:**
  - stack tests: exposure kinds, acceptance, removal, kept stacks;
  - preview tests: removal with bind mounts inside and outside;
  - engine tests: reach, host network, macvlan;
  - an API test: `exposed` reaches the browser;
  - a browser test: exposure prompt, publish locally, accept, remove with data kept, restore.
- **Left for later:** a default bind address for containers KVM Edge creates (14b), rewriting long-form ports, and deleting volumes left by removed stacks (14f).

## Phase 13a: VM detail tabs, the hardware table, and what waits for a restart (done)

- **Tabs.** A VM's page has Overview (power, use, settings, a hardware summary, delete), Hardware, and Snapshots and backups, at `#guests/<uuid>`, `/hardware` and `/snapshots`. The breadcrumb names the tab.
- **Every device (`vms.devices`).**
  - **Each device is a row:** the definition's devices other than disks and interfaces become rows with a stable key. Covered: controllers, video, graphics, sound, input, channels (the guest agent named), serial ports and consoles, RNG, watchdog, TPM, memory balloon, host PCI and USB devices, shared folders, and any other element by its tag.
  - **PCI controllers:** a q35 machine's many PCI controllers are one row.
  - **Interfaces:** they report their link state.
  - **Boot order:** comes from per-device `<boot order>` or `<os><boot dev>` (`vms.boot_order`).
  - **The Hardware tab:** shows disks, interfaces and everything else in one table, with the existing actions (add disk, CD-ROM drive and interface; grow, detach, change, eject, move, remove).
- **What waits for a restart (`vms.pending_changes`).**
  - **The comparison:** for a running VM, the live and saved definitions are compared.
    - vCPUs, memory, name, firmware and machine type;
    - each disk by target (media, bus, format, read-only);
    - each interface by MAC (network, model);
    - each other device by key;
    - the boot order.
  - **The result:** `pending` lists each difference in words, and `restartNeeded` says there are any.
  - **On the page:**
    - a Restart needed badge, wherever a VM's state shows;
    - a callout on the VM page;
    - a count on the Hardware tab;
    - "At next start" on each device that changes.
  - **Live-only devices:** a device attached to the running VM alone is "attached until the VM stops".
- **Definition (`GET /api/vms/<uuid>/definition`).** The live and saved XML through libvirt's read-only socket, which leaves out passwords, with `passwd`, `password` and key attributes blanked as well. Shown on request on the Hardware tab.
- **Tests:**
  - a q35 definition with every kind of device;
  - the pending diff, including hotplugged devices;
  - redaction;
  - the definition endpoint;
  - a browser test of the tabs, the restart notice and the definition.
- **Left for later:** editing the devices shown read-only (13c–13g; most are editable since 16b), a constrained XML editor, and choosing the boot order (13c).

## Phase 13f: The virtual media library (done)

- **The ISO library, on the Storage page.**
  - **Finding volumes:** a search box finds them by name, and an ISOs-only switch hides disk images. Rows are hidden in place, so typing keeps focus, and the filter is kept across refreshes.
  - **Usage:** each ISO's users show in the volume table and in the Insert dialog.
- **Checksums.**
  - **Working them out:** `volume-checksum` (`POST /api/storage/checksum`) works out a volume's SHA-256 as a background job. It's a cancellable task, sharing the file lock, in the same limit of four as downloads and uploads.
  - **Downloads:** they record the SHA-256 they computed, and whether it matched one given.
  - **What the UI gets:** `storage-jobs` returns the checksums, keyed by path. Each is valid only while the file's size and modification time are unchanged.
  - **Not kept:** they're held in memory alone, as working one out again is cheap compared to a stale one.
- **Several CD-ROM drives.**
  - **Adding and removing:** a shut-off VM can gain more drives, and `vm-cdrom-remove` takes one out. Running VMs can do neither, so the page offers both only when the VM is shut off.
- **Boot order (`vm-boot`).**
  - **The order itself:** disks by target and interfaces by MAC, first to last, become per-device `<boot order>`. Any `<os><boot dev>` goes, since libvirt can't have both. A running VM gets it at its next start.
  - **Booting from a disc:** **Boot from it** on a drive puts it first, with the VM's disks after it.
  - **While the installer comes first:** the page says the VM starts from the installer, and offers **Boot from the disk first**.
  - **VMs that only fall back to a disc** (`hd` then `cdrom`, as new VMs are made): the Hardware tab says so.
  - **In the UI:** `bootKeys` expands `<os><boot dev>` into devices, so the Boots 1st/2nd badges show for both kinds of definition.
- **VirtIO drivers for Windows.**
  - **Downloading:** the Download dialog fills in the Fedora project's stable `virtio-win.iso` address, unless one is already in a pool. It publishes no checksum list.
  - **New VMs:** a Windows VM can be created with a **Drivers ISO** in a second CD-ROM drive. It's checked before anything is made.
- **Tests:**
  - checksums: worked out, kept while unchanged, dropped once the file changes;
  - several drives, and removing one;
  - the boot order, with each way it can be refused;
  - a Windows VM with the drivers ISO;
  - a browser test of the filter, checksums, two drives, booting from the installer and back, and removing a drive.
- **Left for later:**
  - tags on ISOs;
  - fetching a publisher's checksum list for any download;
  - a full boot-order editor and one-time boot (13c).

## Phase 13e: Disk settings (done)

- **`vm-disk-settings`** (`POST /api/vms/<uuid>/disk-settings`) edits a disk's saved definition. Each choice is constrained:
  - **bus:** virtio, scsi or sata, plus ide only on non-q35 machines; drives get sata or scsi;
  - **cache:** default, none, writeback, writethrough or directsync. `unsafe` isn't offered;
  - **I/O mode:** default, threads, native or io_uring. Native is refused unless the cache is none or directsync;
  - **discard:** default, unmap or ignore;
  - **read-only;**
  - **serial:** up to 20 safe characters;
  - **limits:** total IOPS and bytes a second.
- **A new bus:**
  - **When:** only when the VM is shut off.
  - **The disk's name:** it gets a free name with the bus's prefix (vda becomes sda).
  - **Address and boot order:** its old `<address>` goes, so libvirt places it again, and its `<boot order>` follows it.
  - **SCSI:** a virtio-scsi controller is added if there's none.
  - **The note:** it says the guest needs a driver and has to find file systems by UUID or label.
- **A running VM:**
  - **Limits:** new limits apply at once with `blkdeviotune --live`.
  - **The rest:** it waits for the next start. Phase 13a's pending list reports each setting in words ("cache default now, none at next start").
- **Limits KVM Edge doesn't edit:** a disk with read, write or burst limits keeps them. Changing its limits is refused with a pointer to `virsh`, while its other settings can still change.
- **The hardware table:** shows each disk's non-default settings under its bus.
- **Detach:** it was already separate from deleting the volume. It now warns when it's the disk the VM boots from.
- **Tests:**
  - every setting saved, and set back to the defaults;
  - live limits;
  - a bus change, with the boot order kept, the address dropped, and the controller added once;
  - each refusal;
  - a browser test of the dialog, a refusal shown in it, and a bus change.
- **Left for later:**
  - setting the boot priority in this dialog: Phase 13f's **Boot from it**, and 13c's boot-order editor;
  - per-direction and burst limits.

## Phase 13g: Network interface settings (done)

- **`vm-nic-settings`** (`POST /api/vms/<uuid>/nic-settings`) edits an interface in the saved definition:
  - **model:** virtio, e1000e, e1000 or rtl8139;
  - **virtual cable:** `<link state>`;
  - **MAC address;**
  - **limits:** average download and upload bandwidth, taken in Mbit/s and kept in libvirt's kilobytes a second;
  - **MTU:** 576–9216, for network and bridge interfaces only.
- **Checks:**
  - **MAC address:** six hexadecimal pairs, not multicast, and used by no other interface on any VM, saved or running.
  - **Shut off only:** a new model or MAC address needs the VM shut off.
- **A running VM:**
  - **Cable and limits:** apply at once (`domif-setlink`, `domiftune --live`).
  - **MTU:** waits for the next start. Phase 13a's pending list reports cable, MTU and limits in words.
- **Reservations:** they follow the MAC address. A KVM Edge address on the old MAC moves to the new one, saved as a revision to apply.
- **Warnings about what stops reaching the VM:** the settings dialog (for unplugging) and the Remove dialog name the port forwards and websites that reach it through the interface.
- **The hardware table:** shows each interface's MTU and limits.
- **VLAN tags:** not offered. libvirt applies them only on Open vSwitch bridges (and SR-IOV), and KVM Edge's networks are Linux bridges.
- **Tests:**
  - every setting saved, and cleared;
  - MAC address checks, including another VM's;
  - live cable and limits on a running VM, and what it refuses;
  - the pending text for disk and interface settings;
  - a browser test of the dialog, the hardware table, and the reservation following a new MAC address.

## Phase 13b: The console: pop-out, keys, clipboard and display options (done)

- **Pop out:** a console moves into its own window, at the same page with `?popout`, which hides the sidebar and top bar and gives the console the whole window. The page it came from goes back to the VM, so there's one console per window and a text console isn't fought over.
- **Keys:**
  - **Other keys…** sends Ctrl+Alt+Backspace, Ctrl+Alt+F1–F7, Alt+Tab, Alt+F4, Super, Print Screen and Escape. Each key goes down in order and comes up in reverse, with both keysym and key code, so QEMU's extended key events use scancodes where they're offered.
  - **Keyboard layout:** QEMU's extended key events send scancodes, so the guest's own layout applies and there's no layout to choose. **Type text…** still assumes a US layout.
- **Clipboard:**
  - **In the console:** the RFB cut-text messages both ways (noVNC's `clipboard` event and `clipboardPasteFrom`), shown in a Clipboard form with Copy for this computer.
  - **The agent:** it works when the VM has QEMU's `qemu-vdagent` channel with copy-paste, which `vm-clipboard` (`POST /api/vms/<uuid>/clipboard`) adds or removes, and the guest runs spice-vdagent.
  - **Hosts that can't:** a new capability `vm.clipboard` (libvirt 8.4 and QEMU 6.1 or later) says whether this host can. Ubuntu 22.04's libvirt 8.0 can't, and the form says so.
  - **The hardware table:** shows the agent, with Remove.
- **Display options**, remembered in the browser: fit to window, resize the guest's display to match (`resizeSession`), view only, and quality and compression for slow links.
- **Session limits:**
  - **Per VM:** at most 4 windows can watch one VM's screen, as each gets every screen update. The total stays at 8, and one text console per VM.
  - **Who else is watching:** the console's POST says how many others have the same screen open, and the bar shows it, since they see what each other types.
- **SPICE, assessed:** not added.
  - **Browser clients:** spice-html5 is unmaintained, and would need a second WebSocket proxy, codecs and its own input handling.
  - **What QEMU offers instead:** QEMU's VNC server now covers what SPICE was chosen for here: the clipboard (via qemu-vdagent), resizing, and audio-less admin use.
  - **For SPICE features** (USB redirection, multiple monitors, streaming video): use virt-manager or remote-viewer over the SSH tunnel.
- **Tests:**
  - **Browser:** a test against a fake RFB server, checking a key combination arriving in order, view only holding keys back and being remembered, clipboard text both ways, adding the clipboard agent, and pop-out into a window without the sidebar.
  - **Unit:** the per-VM viewer limit, the viewer count, the clipboard channel, and the capability on old and new hosts.

## Phase 13c: Boot order, one-time boot, and firmware (done)

- **Boot order editor:**
  - **The dialog:** every disk, drive and interface, ticked to boot from and moved up or down, saved through Phase 13f's `vm-boot` as per-device `<boot order>`.
  - **Expansion:** `vms.boot_keys` expands `<os><boot dev>`, as `bootKeys` does in the browser.
- **One-time boot (`vm-boot-once`):** libvirt has no one-time boot, so KVM Edge emulates it.
  - **How:** it saves the definition, puts the device first, starts the VM, and defines the original again. The running VM keeps the order it started with, and later starts use the usual one.
  - **If the start fails:** the order is still put back.
  - **Limits:** shut-off VMs only.
- **Firmware (`vm-firmware`)**, for shut-off VMs:
  - **Firmware:** BIOS or UEFI.
  - **Secure Boot:** UEFI on q35 only, with `<features><smm>` added.
  - **Machine type:** kept, or updated to the newest of its family. `pc`/`q35` aliases are expanded by libvirt.
  - **How the definition changes:** a firmware change drops the explicit `<loader>`, `<nvram>` and `<firmware>`, so libvirt selects firmware again by its features.
  - **Fresh firmware variables:** the old NVRAM file is renamed beside it (`<file>.<UTC time>.old`), only for a plain file directly in `/var/lib/libvirt/qemu/nvram`, so libvirt makes fresh variables from the new firmware's template. Old Secure Boot keys don't linger.
- **Warnings:**
  - **Changing firmware:** BIOS and UEFI aren't interchangeable for an installed system. The dialog warns before, and the notes after.
  - **The TPM:** a firmware change can make disk encryption tied to the TPM ask for its recovery key. Deleting a VM deletes its TPM, which the delete dialog now says.
  - **The machine type:** a newer version can make Windows ask to be activated again.
- **The Hardware tab:** a Firmware and machine panel shows the firmware, Secure Boot, machine type, NVRAM path and TPM.
- **Tests:**
  - **One-time boot:** it runs from the chosen device and keeps the saved order, and the order comes back after a failed start.
  - **Firmware:**
    - UEFI to Secure Boot, with the NVRAM set aside and SMM on;
    - to BIOS, with the machine type updated;
    - every refusal;
    - Secure Boot needing q35;
    - NVRAM outside libvirt's directory left alone.
  - **Browser:** a test of the editor, Start once, and the firmware dialog with its warning.
- **Left for later:** adding or removing a TPM, and choosing a specific firmware file.

## Phase 14a/14b: A container in detail, and new containers (done)

- **The detail (`docker-inspect`):** `kvmedge/containers.py` turns Docker's inspect, and its image's, into what the page shows:
  - image, digest and platform; created, started and stopped times, exit code, OOM and error;
  - restart policy and count; health, failing streak and the last check's output; the health check;
  - entry point, command, working directory and user;
  - published ports (from the container's own settings, so a stopped one shows them, with 0.0.0.0 and :: merged), and its networks' addresses, MACs and aliases;
  - mounts; memory, CPU, CPU set and process limits; privileged mode, extra capabilities, devices and a read-only root.
- **Redaction:**
  - environment values are left out by default;
  - label values and command-line arguments with secret-looking names (pass, secret, token, key, auth, …) are masked, as are passwords in URLs, and so is the health check's output.
  - **Showing values** is a separate command, `docker-inspect-reveal`, behind its own path, `/api/docker/inspect-reveal`, which the audit log records as `container.reveal`. A request can't ask the plain path for values.
- **Creating (`docker-container-create`):** a typed spec with every field checked before Docker sees it:
  - **Name and image:** the image has to be on the host already.
  - **Command:** split as a shell would (`shlex`), but not run by one.
  - **Environment:** `NAME=value` lines, without repeats.
  - **Ports:** up to 32, on 127.0.0.1 unless an address is given; no duplicates.
  - **Mounts:** up to 32 named volumes, host paths, or tmpfs with a size.
    - A host path has to exist, and neither it nor where its links lead can be a system directory (`volumes.SYSTEM_TREES` and `TOO_BROAD`), Docker's, containerd's or libvirt's data, or `/var/run`.
  - **Network:** one of Docker's networks, `host` or `none`. The host's network and none take no published ports.
  - **Limits, health check and restart policy:** memory and CPU limits, a `CMD-SHELL` health check, and the restart policy.
  - **Unknown fields** are refused, so there's no way to ask for privileged mode, capabilities or devices.
- **Exposure:** as for stacks (14j), a port on every address or a public one, or the host's network, raises `Exposed`. `Exposed` now names what it's about. The container is created only with each accepted by key. LAN addresses are the user's choice. The dialog offers to rewrite ports to 127.0.0.1.
- **After creating:** the container is created and started, or created only. A failed start keeps the container and says why. Docker's warnings are passed on, and volumes it'll make are noted.
- **Labels and audit:** containers get the label `kvm-edge.managed=1`. The audit log keeps the image, ports, mounts, network, restart policy, limits and accepted exposures, never the environment or command.
- **The UI:**
  - **The detail page:** `#containers/<id>` shows the container's actions, and is read again when its state changes.
  - **New container:** a wide dialog with Docker-style port and mount lines, parsed in the browser with errors by line.
  - **Networks:** Docker's state now lists its networks, for the dialog's choice.
- **Roles:** KVM Edge has no roles: every account is an administrator, so creating containers is gated by sign-in, as everything else is.
- **Tests:**
  - **Fake engine:** it now answers inspect, image inspect and create.
  - **Unit tests:**
    - the detail, with every redaction, and revealing;
    - a full spec and Docker's create body;
    - exposure accepted by key, the host network, and LAN addresses;
    - 21 refused specs;
    - the API path, the reveal split and the audit entries.
  - **Browser:** detail, reveal and hide, and creating with the exposure question and the local rewrite, plus a parse error.
- **Left for later:** more than one network at creation (14e connects them), a user and working directory, labels of your own, and an env file upload.

## Phase 14c: Edit, update, roll back, clone and rename containers (done)

- **Settings back out (`docker-container-spec`):** `containers.spec_of` turns a container's inspect into the create dialog's spec.
  - **What's copied:** the command and environment only where they differ from the image's own, so a newer image's defaults apply.
  - **Ports:** from the host config.
  - **Mounts:** volumes (anonymous ones by name, so their data carries over) and binds from `Mounts`, tmpfs from the host config.
  - **The rest:** limits, restart policy, and a health check unless it's the image's.
  - **Settings it has no field for:** privileged mode, capabilities, devices and GPUs, extra hosts, DNS, sysctls, security options, PID/IPC modes, a changed entry point, user or working directory, extra networks, and labels of its own. They're listed as `lost`.
  - **Audit:** the environment's values go to the browser, so the path is recorded (`container.spec`).
- **Recreating (`docker-container-recreate`)** is a background task (`recreate`) in the Docker jobs list, as pulls are. It's needed because pulling and health checks can outlast the agent call's 180 seconds.
  - **Before it starts:** the spec is checked as for create. Exposure needs accepting. Lost settings and Compose containers are refused, and so are names that are taken or end in `.previous`. An unchanged spec without a pull is refused ("Nothing changed").
  - **Steps:**
    1. pull, if asked;
    2. if the spec is unchanged and the tag still points at the same image, stop: "Already up to date";
    3. remove an older `NAME.previous`;
    4. stop with the chosen timeout (1–300 s), and rename the old container to `NAME.previous`;
    5. create and start the new one;
    6. wait for healthy (up to 300 s) if it has a health check, its own or the image's, or for it to keep running for 5 s if not.
  - **If any step fails** after the rename: the new container is removed, the old one renamed back and started if it was running, and the error says so.
  - **If the agent stops mid-way:** recovery puts the old container back when nothing took its name.
- **Image pinning:** the kept `NAME.previous` holds the old image, so pruning leaves it and a rollback has it.
- **Rolling back (`docker-container-rollback`):** stops the current container and swaps names with `NAME.previous` (through a temporary name), then starts the previous one. The newer one is kept as `NAME.previous`.
- **Rename (`docker-container-rename`)** takes `NAME.previous` along. Compose containers are refused, as Compose would name them back.
- **The UI:**
  - **The container's page:** Edit, Update image, Clone, Rename and (with a `NAME.previous`) Roll back, and the container's recreate jobs.
  - **Edit:** the create dialog prefilled, with a stop time and "Pull the image again". It shows what changes (`specChanges`, without repeating environment values) and needs a second Recreate.
  - **Clone:** the create dialog prefilled, with ports cleared and a note about shared volumes.
  - **Compose containers** point to their stack.
- **Tests:**
  - **The spec round trip:** the image's command and environment aren't copied.
  - **Recreate:**
    - a recreate with `NAME.previous` kept, then roll back, rename, and a second recreate replacing the older kept one;
    - a crashing or unhealthy new container, with the old one put back;
    - image updates, both "already up to date" and a moved tag, with the old image pinned;
    - every refusal;
    - recovery after an interrupted recreate.
  - **Browser:** edit with the diff, recreate, roll back and rename.
- **Left for later:** building from a Dockerfile (14i), and keeping more than one previous version.

## Phase 14e/14f: Docker networks and volumes (done)

- **In Docker's state:** `docker.list_networks` and `docker.list_volumes` put networks and volumes in Docker's state, read with the containers it already lists, so the page needs no extra request.
  - **Networks:** each has its subnets and gateways, the containers on it, whether it's Docker's own, internal, or a stack's.
  - **Volumes:** each has the containers that mount it (where, read-only, running), its stack, whether it's unnamed, and whether nothing uses it.
- **Networks (`kvmedge/dockerobjects.py`):**
  - **`docker-network-create`:** bridge networks, optionally internal.
    - **A chosen subnet:** IPv4, /8–/29, private, and with no host bits.
    - **Overlaps:** it may not overlap Docker's other networks, or the host's interfaces, routes and libvirt networks, from `discovery.in_use_networks`, skipping Docker's own bridges.
    - **The gateway:** inside the subnet.
  - **`docker-network-remove`:** refuses Docker's own networks, stacks' networks, and networks with containers on them, naming the containers.
  - **`docker-network-connect`:** aliases (up to 8 DNS labels), and a fixed IPv4 address. The address has to be in the network's subnet, and not the network, broadcast or gateway address.
    - **Refused:** `host` and `none`; aliases or addresses on the default bridge; a container that's on the network already.
  - **`docker-network-disconnect`:** notes when that leaves the container on no network.
- **Volumes:**
  - **`docker-volume-create`:** local volumes.
  - **`docker-volume-usage`:** sizes from `/system/df?type=volume`, or the full `/system/df` on older Docker, on request.
  - **`docker-volume-remove`:** a reviewed change (`previews.docker_volume_remove`). It's blocked while any container, even a stopped one, mounts the volume, and warns when it's a stack's.
  - **No file browser,** as planned: files are reached through a container's shell.
- **Audit:** everything but reading sizes is recorded.
- **The UI:**
  - **Networks panel:** New network, Connect with aliases and a fixed address, × to disconnect, and Remove.
  - **Volumes panel:** Not used markers, Measure sizes, New volume, and a reviewed Delete.
- **Tests:**
  - **Fake engine:** it answers networks, volumes and `/system/df`.
  - **Unit tests:**
    - listing with users;
    - subnet checks, with every refusal;
    - connect with aliases and an address, every refusal, disconnect, and remove refusals;
    - volume create, delete refused in use, and delete;
    - through the UI server: the review before a volume delete.
  - **Browser:** the whole flow.
- **Left for later:** macvlan and ipvlan networks, IPv6 subnets, volume drivers other than local, and scoped file upload and download.

## Phase 14d: Logs, processes and shell options (done)

- **Logs:**
  - **`docker.log_lines`** splits Docker's framed log stream into lines marked `out` or `err`. A line split across frames is joined, and a last line without a newline still shows. A container with a terminal has one stream.
  - **`docker-logs`** takes `stream` (both, out or err), which it passes to Docker's stdout/stderr choice. It returns the lines, newest kept up to the 2 MiB limit, and the plain text as before.
  - **The dialog:**
    - lines (100–2000), stream, and times shown or hidden;
    - search, with a count, and stderr in red;
    - follow, polling every 2 s while the page is visible;
    - download as `NAME-TIME.log`, with stderr lines prefixed.
  - **Its listeners** are scoped to the dialog with an AbortController, so they don't outlive it.
- **Processes (`docker-processes`):** Docker's `top` for a running container (up to 500 rows), in a dialog from its page.
- **Shell options:**
  - **What can be chosen:** `docker-shell` takes the shell from a fixed list (auto, bash, sh, ash, zsh; auto is the old bash-or-sh), a user (name or number, optionally `:group`, checked by pattern), and an absolute working directory without `..`.
  - **The ticket request** (`open_shell`) accepts them as optional fields. The audit log keeps them.
  - **The shell page:** an options form opens a new session with them; a new choice is a new console key. There's a link to open another shell in a new window. Reconnect, resizing and separate sessions per window were there already.
- **Tests:**
  - **Fake engine:** it honours stdout/stderr and answers `top`.
  - **Unit tests:** stream marking and filtering, split frames, processes, and shell choices with their refusals.
  - **Browser:** stderr marking, search, times, stream, download, processes, and a shell opened with options.
- **Left for later:** streaming logs over a WebSocket instead of polling, and `ps` arguments.

## Phase 14g: Images in detail, tags, updates and cleanup (done)

- **`kvmedge/images.py`:**
  - **`docker-image-detail`:** inspect and history (up to 200 layers, with each step's command, cleaned of `#(nop)`), and the containers using the image.
  - **`docker-image-tag`:** a reference checked against Docker's pattern, never a bare ID, with `latest` by default.
  - **`docker-image-updates`:** up to 30 tags, 6 at a time.
    - **How:** Docker's distribution endpoint, which asks the registry with the daemon's credentials. The tag's current digest is compared with the image's `RepoDigests`.
    - **Each tag** is `current`, `newer` or `unknown` with the reason (a local build, or a registry refusing).
  - **`docker-build-cache`:** the build cache's size and how much is in use, from `/system/df`.
- **Cleanup:** `docker-prune` gained two reviewed kinds:
  - **`unused-images`:** every image no container uses, named or not;
  - **`build-cache`:** `/build/prune`, previewed with the size of what isn't in use.
- **Requests:** `docker.request` can now send headers, for registry credentials (14h).
- **The UI:**
  - **Image rows:** Details and Tag on each.
  - **Check for updates:** badges per tag, with Pull it on a newer one.
  - **Under the list:** Remove unnamed, Remove unused and Clear build cache.
- **Tests:**
  - **Unit tests:** detail with layers and users; tags and refusals; update states, including an unauthorized registry; registry names; the new prunes and their previews.
  - **Browser:** detail, tag, updates and pull, and the reviewed cache clear.
- **Left for later:**
  - saving images to a tar file and loading them, which need a file transfer path through the agent;
  - architecture lists of multi-platform images.

## Phase 14h: Registry logins, pushes and tags (done)

- **`kvmedge/registries.py`:** logins kept in `config.json` of the agent's Docker client settings (`/var/lib/kvm-edge-agent/docker-config`), which Compose already used. The directory is `0700`, and the file `0600`, written through a temporary file. Docker Hub is kept under Docker's own key, so a login there works as `docker login` would. Other settings in the file, such as credential helpers, are kept as they are, and listed.
  - **Commands:**
    - **`docker-registry-login`:** checks the login through Docker's `/auth` before keeping it.
    - **`docker-registry-test`** and **`docker-registry-logout`**.
    - **`docker-registries`:** lists registries and user names; the Docker state carries them too.
  - **`docker-registry-tags`:** the registry's v2 `tags/list` over HTTPS.
    - **Signing in:** as its 401 challenge asks. That's a bearer token from the auth server it names (HTTPS only, sent the login, if one is kept), or basic auth.
    - **Redirects** aren't followed, so the Authorization header goes nowhere else.
    - **Limits:** answers are capped at 1 MiB, and at 500 tags.
- **Pulls and pushes:**
  - **Credentials:** pulls, pushes and update checks send `X-Registry-Auth` with the login for the reference's registry.
  - **Pushes:** `docker-push` runs as a background job like a pull (`Job` with kind `push`), with progress, cancelling, failures from Docker's stream (`denied: …`), and recovery after a restart.
- **The audit log** keeps `registry.login` (registry and user name), `registry.logout` and `image.push`. The password or token is never kept.
- **The UI:**
  - **Registries panel:** logins with Browse, Test and Sign out, plus Add login and Browse tags (Docker Hub and every login).
  - **Images:** Push on tagged images, and push jobs under Images.
- **Tests:**
  - **Fake engine:** it answers `/auth` and push.
  - **Fake registry:** with a bearer challenge.
  - **Unit tests:** logins checked, kept `0600` and removed; other settings kept; credentials on pulls and pushes; a refused push; tags signed in for; redirects not followed.
  - **API:** the secret is kept out of replies and the audit log.
  - **Browser:** the full flow.
- **Left for later:**
  - credential helpers (`credHelpers`, `credsStore`), which KVM Edge leaves alone;
  - registry certificates of a private CA, which Docker reads from `/etc/docker/certs.d`;
  - deleting tags in a registry.

## Phase 15a: A stack's page and editor (done)

- **Files and profiles:**
  - **Override file:** a stack can have `compose.override.yaml`, which is checked and saved with the rest (`0600`) and deleted when saved empty.
  - **Profiles:** the chosen profiles are kept in `.kvm-edge.json`. Saving without naming them keeps them.
  - **Every Compose command** names the project, directory, each compose file and each profile (`Stacks.argv`). `execute` takes the subcommand, so the arguments in front can vary.
- **`kvmedge/compose.py`** reads Compose's JSON:
  - **Services:** image or build, ports, mounts, networks, network mode, restart, health check, replicas, profiles and `depends_on` with conditions.
  - **Levels:** the start order as levels.
  - **Warnings:**
    - privileged;
    - host PID or IPC;
    - wide capabilities;
    - Docker's socket, or a system tree, bind-mounted;
    - an image without a version.
  - **Redaction:** environment values, build arguments, secret-looking labels and inline secret or config contents are masked.
- **Commands:**
  - **`docker-stack-inspect`:** the files, with Compose's reading of them, described, plus the profiles the files name (`config --profiles`, or none from an older Compose).
  - **`docker-stack-check`:** the same for drafts, in a scratch project beside the stack, without saving. It lists what would be opened to other networks and isn't accepted yet.
  - **`docker-stack-get`** also returns the override file and profiles. **`docker-stack-save`** takes them, with `profiles` kept in the audit log.
- **The UI:**
  - **The page:** `#containers/stack/NAME` has services with their containers' live states, the start order in columns, warnings, and Compose's reading.
  - **The editor:**
    - three tabs, with profile checkboxes;
    - Check, Save, and Save and update;
    - exposures accepted, or published on 127.0.0.1, as in the dialog.
  - **Drafts:** they live in `store.stackDraft`, so a redraw keeps them, and background refreshes pause while the editor is open.
- **Tests:**
  - **Stand-in Compose:** it reads any number of `--file` and `--profile` flags and lists profiles.
  - **Unit tests:** override and profiles through every command; a draft checked without saving; open ports flagged; detail; an older Compose; and the description, warnings and redaction.
  - **Browser:** the page and the editor end to end.
- **Left for later:**
  - more than one override file;
  - `include:`;
  - a stack's page for projects started elsewhere (15c).

## Phase 15b: Stack revisions, deployments and rollback (done)

- **`kvmedge/stackhistory.py`:** revisions in `NAME/.kvm-edge-history/NNNNNN.json`, `0600`, written through a temporary file. They hold the compose and override files and the profiles.
  - **The `.env`:**
    - **Encryption:** it's encrypted by openssl (AES-256-CBC, PBKDF2) with a random key in `stacks/.history.key` (`0600`, made once, passed as `-pass file:`, so never on a command line).
    - **Authentication:** an HMAC under the same key. A changed record, or a replaced key, is refused.
    - **Diffs:** each variable's value is also kept as an HMAC, so a diff names what changed without decrypting.
    - **Without openssl,** only names are kept, and the save says so.
  - **Recording:** a save that changes nothing makes no revision. The last 50 are kept.
  - **`deployments.jsonl`:** a line as each start or update begins, and another as it ends. Each says which revision ran, who ran it, how it ended, and each service's image name, ID and registry digests, read from Docker afterwards. The last 100 are kept.
- **`Stacks`:**
  - **Saving:** every save records a revision, with the actor, and returns its number. A stack from before gets its files as they were as revision 1 first.
  - **`stack_history`** and **`diff`:** a unified diff of each file, the profiles added or removed, and the `.env` variables added, removed or changed.
  - **`rollback`:** saves a revision's files again (`Rolled back to revision N`), through the same checks and exposure acceptance as any save. With `deploy`, it tags the images the revision last ran well with back under their names, when they're still on the host, and runs `up` without pulling; images no longer there are named.
- **Commands:** `docker-stack-history`, `docker-stack-diff` and `docker-stack-rollback`. The audit log keeps `stack.rollback` with the revision, whether it was deployed, and what was accepted.
- **The UI:**
  - **The stack page's History panel:** revisions with their last deployment, Changes, and Roll back.
  - **Deployments:** outcomes and images. The history is read again as the stack's jobs end.
  - **Diffs:** coloured lines; `.env` changes by name only.
  - **The rollback dialog:** it shows what changes from now.
- **Tests:**
  - **Unit tests:**
    - revisions sealed, deduplicated and diffed;
    - a tampered `.env` refused;
    - no openssl;
    - a stack from before history;
    - deployments with outcome and images;
    - a rollback that puts files and images back, and one that doesn't deploy.
  - **Browser:** changes, a deployment, and a rollback.
- **Left for later:**
  - pinning images by digest in the compose file itself;
  - rolling back automatically when an update fails;
  - pruning images old revisions still need.

## Phase 15c: Adopting Compose projects started elsewhere (done)

- **`kvmedge/adoption.py`:**
  - **`plan(name)`** reads the project's containers (with inspect, for mounts) and their Compose labels: `working_dir`, `config_files` and `environment_file`.
    - **Agreement:** every container has to agree on them.
    - **The files:** up to two compose files (a compose file and an override), plus the `.env` (the label's, or the working directory's). Each is read where it is: a plain file the agent can read, within the size limits. A home directory or `/root` is refused with how to move the project.
    - **Compose's reading:** the copies are read with the project's own directory (`--project-directory` plus `--env-file`), and described as on a stack's page.
    - **Comparison** with what runs:
      - services the files don't have;
      - other images;
      - bind and named volume mounts that differ, with named volumes named as Compose names them.
    - **The digest** covers the paths and contents.
  - **`adopt(name, digest, public)`:**
    - **Checks:** it plans again and refuses a different digest. Open ports have to be accepted, as on any save.
    - **The copies:** it writes the files `0600` into `stacks/NAME/`, and keeps `projectDirectory` and where they came from in `.kvm-edge.json`.
    - **History:** it records the first revision, `Adopted from …`.
  - **Not shown to the UI:** the files' texts and the `.env`, only names, paths and sizes.
- **`Stacks`:**
  - **Commands of an adopted stack** keep its project directory, with `--env-file` naming KVM Edge's copy of the `.env`. Drafts are checked the same way.
  - **Saving** keeps `projectDirectory` and `adopted` in the settings.
- **Commands:** `docker-stack-adopt-plan`, and `docker-stack-adopt` (audited as `stack.adopt`, with what was accepted).
- **The UI:**
  - **Adopt** on projects started elsewhere, which are otherwise left alone as before.
  - **The dialog:** the files, `.env` variables counted, services, differences, warnings and open ports. Then it goes to the new stack's page.
- **Tests:**
  - **Unit tests:**
    - a plan, then adoption in place, with commands, history, saving and the originals checked;
    - differences;
    - files changed since the plan;
    - what can't be adopted;
    - open ports accepted first.
  - **Browser:** adoption end to end.
- **Left for later:**
  - projects from the old `docker-compose`, which doesn't label its source;
  - more than two compose files;
  - moving an adopted project's data under KVM Edge.

## Phase 15e: Stacks deployed from Git, by hand (done)

- **`kvmedge/gitsource.py`:**
  - **Sources:** `https://` only, with no credentials in the URL. Branch or tag names can't start with `-` or hold `..`. The directory must be relative, with no `..`.
  - **git runs** with:
    - `GIT_ALLOW_PROTOCOL=https`, and `protocol.allow=never` except https;
    - no prompts and no askpass;
    - no system or user settings;
    - `http.followRedirects=false`, and hooks pointed at `/dev/null`.
  - **A token** goes in an `http.extraHeader` through `GIT_CONFIG_*` environment variables, never on a command line.
  - **Fetches** are one commit deep. A checkout is forced and keeps untracked files. A checkout over 512 MiB is refused.
  - **The compose file** is the first of the usual names in the directory, plus an override if there is one. Neither can be a link out of the repository.
- **`kvmedge/gitstacks.py`:**
  - **`review`:** fetches into `stacks/.git-review/NAME`, so a running stack's files don't change. It returns the commit (ID, subject, author, date), diffs against the stack's files, Compose's reading, warnings, what isn't accepted, and whether anything is built.
    - **Linking an existing stack:** this warns about data bind-mounted from its own directory, which would be looked for in the checkout.
  - **`deploy`:**
    - **The commit:** it fetches into the stack's checkout (`NAME/.kvm-edge-git`), refuses a commit the branch has moved on from, and checks out the reviewed commit.
    - **Saving:** it saves through the usual checks with the checkout as the project directory. On failure, it puts the checkout back, or removes a new stack.
    - **The source:** URL, ref, directory, user name, sealed token and commit go in `.kvm-edge.json`.
    - **Starting:** with `start`, it runs `build` (`up --build`) when a service is built, or else `update`.
  - **`check`:** reviews the head again. **`unlink`:** forgets the source.
- **`Stacks`:**
  - **`save`:** takes a project directory, and keeps `source`.
  - **`inspect`:** returns the source (whether a token is kept, never the token) and the project directory.
  - **`build`:** a new action, recorded as a deployment.
- **Removal:** removing an adopted stack says its project directory and original files are kept (the 15d review).
- **Commands:**
  - `docker-stack-git-review` and `docker-stack-git-check`, which change nothing;
  - `docker-stack-git-deploy`, audited without the token;
  - `docker-stack-git-unlink`.
- **The installer** adds `git` with Docker.
- **The UI:**
  - **From Git:** a two-step dialog, review then create or deploy. Changing the source after a review asks for a new one.
  - **The stack page's Git panel:** the source and deployed commit, Check for updates (a review dialog, then Deploy), and Unlink.
- **Tests:**
  - **Unit tests:** a real local repository stands in for an https one (`url.insteadOf`, file allowed in the test only). They cover:
    - a new stack reviewed then deployed;
    - updates reviewed, with the running files untouched and a moved branch refused;
    - a commit Compose refuses, which leaves the checkout and nothing new;
    - what a source can be;
    - git's environment;
    - the token sealed and used again;
    - unlinking.
  - **Browser:** create, then check and deploy an update.
- **Left for later:**
  - automatic deploys from a webhook or polling, with signatures, approval and rollback;
  - SSH repositories;
  - submodules.

## Phase 15f: One service at a time (done)

- **`Stacks.service_action(name, service, action, count)`** queues a stack job for one service:
  - `start` (`up --detach SERVICE`), `restart`, `stop`;
  - `pull`, and `rebuild` (`build --pull`, only for a service with `build`);
  - `recreate` (`up --detach --no-deps --force-recreate`);
  - `scale` (`up --detach --no-deps --no-recreate --scale SERVICE=N`, 0 to 20).
  - The service must be one Compose reads with the chosen profiles. Only scaling takes a count.
  - These jobs hold the stack's lock like the others, and aren't recorded as deployments.
- **`compose.services`** says whether a service can be scaled: not with a fixed `container_name` or a fixed host port, past one container.
- **Containers carry their health** (`healthy`, `starting`, `unhealthy`), read from Docker's status.
- **The command:** `docker-stack-service`, audited with the service, action and count.
- **The UI:**
  - The stack page's services table shows a health badge (the worst of a service's containers, with a count when there are several).
  - Each service has an Actions dialog listing only what applies to it.
  - Jobs name the service ("scaled app to 3").
- **Already done:** the start order (15a) and the deployment history (15b).
- **Tests:**
  - every action's Compose arguments, and what's refused;
  - that acting on one service isn't a deployment;
  - health from status text;
  - a browser test: the health badge, scaling, and what an unscalable or pulled-only service offers.

## Phase 18a: Stacks in the backup catalog (done)

- **One catalog for VMs and stacks.** The backup engine has a second kind of workload, sharing everything else with VM backups:
  - the passphrase, the encryption (openssl AES-256-CBC with PBKDF2 and the HMAC index), zstd and speed limits;
  - destinations, the one-at-a-time worker, task locks, history, cancelling, recovery after a restart, and alerts.
- **`Backups.send`** is factored out of the VM upload: it streams any archive through zstd and openssl to a destination, writes its index, and deletes it on failure. VM backups use it unchanged.
- **New `kvmedge/stackbackups.py`:**
  - **`collect`:**
    - the stack's files (compose, override, `.env`, settings without the Git token);
    - a manifest (`kvm-edge-stack-backup/1`, `type: stack`, `version: 1`, consistency "configuration"), with the profiles, project directory, latest revision and Git source;
    - the images its containers run, with their registry digests. Without Docker, the files are backed up anyway, with a note.
  - **Names:** `NAME.stack.STAMP.TAG.kvmbackup`, which VM backup names (whose second part is 8 hex digits) never match. Old catalogs and VM backups are unchanged.
- **`Backups`:**
  - **`run_stacks`** and **`backup_stack`**. A stack's backup job takes the stack's lock shared, so a stack busy with a job of its own is refused, as a VM being restored is.
  - **Schedules** take `stacks` and `allStacks` beside `vms` and `all`.
  - **Retention** keeps a schedule's last backups of each stack.
  - **`list`, `info` and `delete`** handle stacks' backups, and jobs and history say which workload.
  - **`restore`** refuses a stack's backup, saying restoring comes later.
  - **Alerts** name "stack NAME".
  - **The state** lists the host's stacks.
- **The command:** `backup-run-stacks`, audited.
- **The UI:**
  - **Back up** on a stack's page.
  - Stacks in Back up now and in schedules.
  - "What" columns in jobs, history and the catalog.
  - A Details dialog for a stack's backup: its files, revision, Git commit and image digests.
- **Tests:**
  - a stack's backup decrypted as anyone with the passphrase could, with its members, manifest, images and no Git token;
  - the catalog beside a VM's backup, the details, the refused restore, and deleting it;
  - without Docker;
  - schedules for chosen and all stacks, with retention and an alert;
  - the checks, and a busy stack refused;
  - a browser test.
- **Next:**
  - named volumes (18b);
  - bind data and an image archive (18c);
  - consistency choices (18d);
  - restore (18e).

## Phase 18b: Docker volumes, backed up and restored (done)

- **New `kvmedge/volumedata.py`:**
  - **`mountpoint`** takes only plain local volumes (no driver options) whose directory is Docker's own `.../volumes/NAME/_data`, with no links on the way.
  - **`add_volume`** walks a volume without following links and archives `volumes/NAME/data/...`: regular files, directories and symbolic links, with uid, gid, mode and time.
    - Hard links become separate files. Sockets, pipes and devices are left out with a note.
    - A file that changes while it's read is padded or cut to its listed size, and noted.
    - A `manifest.jsonl` follows the data, with each entry's SHA-256 or link target.
  - **`Extractor`** writes one volume's entries into a new directory, never trusting the archive:
    - names must be under the volume's prefix, with no empty, `.` or `..` parts and limits on length and depth;
    - each directory is opened with `O_NOFOLLOW` from the volume's own descriptor, files are created `O_EXCL | O_NOFOLLOW`, and link targets are only data;
    - setuid and setgid bits are dropped, owners are restored by number when root, and only files, directories and links are accepted;
    - the result is checked against the manifest.
- **`Backups`:**
  - **A volume workload:**
    - **Backing up:** `run_volumes` and `backup_volume`, named `NAME.volume.STAMP.manual.kvmbackup`, with manifest type `kvm-edge-volume-backup/1`.
    - **The record:** the volume's driver, labels, users, and whether any ran during the copy ("live" or "stopped"), plus files, bytes and changes.
  - **Stacks' backups include their named volumes** (by Compose's project label), with the same records. A stack's consistency is "live" if any volume was copied while in use.
  - **`send`** accepts index fields known only after the archive is written.
  - **`restore_volume`** restores one volume, from a volume's or a stack's backup, into a new volume:
    - **Before it starts:** an existing name is refused, and the passphrase is checked.
    - **The job:** it creates the volume, checks free space, unpacks as the backup streams in, then checks the HMAC and the manifest.
    - **On any failure:** the new volume is deleted. A restore the agent was stopped during deletes it on restart.
  - **The rest:** `list`, `info`, `delete`, history and alerts handle volumes. VM `restore` refuses stack and volume backups.
- **Commands:** `backup-run-volumes` and `backup-restore-volume`, both audited.
- **The UI:**
  - **Back up** on each volume.
  - **Restore** for volume backups, and **Restore a volume** for stack backups.
  - Volumes in a stack backup's Details, with a "Live" badge explaining it's not a consistent copy of a database.
- **Tests (real openssl):**
  - a volume with modes, a link pointing outside and a pipe, backed up live and restored exactly;
  - a stack's backup with its volume, which is restored;
  - damaged and truncated backups leaving no volume behind;
  - crafted archives refused: a file under a link the archive made, `..`, and a device file;
  - non-local volumes;
  - recovery after a restart;
  - a browser test: back up from the volumes list, then restore as a new volume.
- **Next:** bind mounts on allowlisted paths, and an image archive (18c); stopping or dumping for consistency (18d); whole-stack restore (18e).

## Phase 18c: What else a stack's backup holds (done)

- **Revisions:**
  - `history/revisions.json` is in every stack backup: each revision's compose, override, profiles, time, reason, actor and `.env` key names.
  - It leaves out the sealed values and their HMACs, which stay on this host.
  - The index counts them.
- **Bind mounts, chosen per stack:**
  - **The settings:** `Stacks.backup_settings` and `set_backup_settings` keep `backup: {binds, images}` in the stack's settings. They survive saving the stack, as the Git source does.
  - **What can be chosen:** `bind_candidates` lists the stack's bind sources from Compose's reading, with `bind_problem`.
    - **Allowed:** the stack's own and project directories.
    - **Refused:**
      - system trees, KVM Edge's directories, `/var/lib/docker` and sockets;
      - directories as broad as `/srv`;
      - anything missing, or not a file or directory.
  - **At backup time:** binds are checked again, and one that's gone or no longer allowed is left out with a note.
  - **In the archive:** each is `binds/N/data` (a directory, or a single file) with its manifest, through `volumedata.add_tree`, the same walker volumes use. It's labelled "live" when the stack's containers ran.
- **Images:**
  - With `images`, the images its containers run go in as `images/images.tar`. `Docker.download` streams `docker save` (`/images/get`) into the work directory, after checking for room.
  - The work directory is cleaned up afterwards.
  - The index records the images and size.
- **The command:** `docker-stack-backup-settings`, audited.
- **The UI:**
  - **The stack page's Backups panel:** the bind mounts with why some can't be chosen, and the images choice. Changed choices hold off redraws until saved.
  - **Details** lists the binds, saved images and revisions.
- **Tests:**
  - chosen binds (a directory, and a single file in the stack's directory) and the image archive in a backup;
  - refused choices (a system directory, Docker's socket, a path that isn't a bind mount);
  - the settings surviving a save;
  - a dropped bind noted;
  - revisions without `.env` values;
  - `Docker.download` against the fake engine;
  - a browser test.
- **Next:** stopping or dumping for consistency (18d); restoring a whole stack, including its binds and images (18e).

## Phase 18d: Consistent stack backups (done)

- **New `kvmedge/dumps.py`:** a fixed command for each database, with credentials from the container's own environment variables, so nothing from KVM Edge reaches a shell:
  - **The profiles:**
    - `postgres` (`pg_dumpall --clean --if-exists`);
    - `mysql` (`mariadb-dump` or `mysqldump --single-transaction`, the password in `MYSQL_PWD`);
    - `mongodb` (`mongodump --archive`);
    - `redis` (`SAVE`, its snapshot then copied with its volume).
  - **`suggest`** matches an image's repository name to a profile.
- **`Docker.run_to_file`** runs a command in a container without a terminal. It demultiplexes stdout into a file as it streams, keeps the end of stderr, and returns the exit code.
- **Stack backup settings** gain `stop` and `dumps` (service and profile, checked against the stack's services). `inspect` returns each service's suggested profile.
- **`Backups.backup_stack`**, in order:
  1. reads the files;
  2. runs the dumps into the work directory while the stack runs (a failed dump fails the backup, and nothing is sent);
  3. saves the images;
  4. with `stop`, stops the running containers, dependents first, recording their IDs with the task;
  5. copies volumes and binds, and sends;
  6. always starts them again in dependency order.
  - **If a container won't stop:** what was stopped is started again, and nothing is backed up.
  - **After an agent restart:** the recorded containers are started again.
  - **The index** records the dumps, `stoppedDuringCopy`, and each volume's and bind's consistency.
- **The UI:** the stack's Backups panel has Live or Stop, and dump checkboxes for services with a profile. Details shows "Stopped while copied" and the dumps.
- **Tests:**
  - a dump and a stop:
    - dumped while running;
    - stopped app-first and started database-first;
    - the dump in the archive;
    - consistency "stopped";
  - a failed dump sending nothing;
  - a destination failure while stopped, and a container that won't stop, both starting the stack again;
  - recovery after a restart;
  - image-to-profile matching;
  - `run_to_file` against the fake engine;
  - a browser test.
- **Next:** restoring a whole stack: its files, volumes, binds, images and dumps (18e).

## Phase 18e: Verifying backups, and restoring a stack as a new one (done)

- **Verify**, for any backup: a job that downloads it, checks its HMAC, decrypts it, and checks each volume and bind tree against its manifest, writing nothing (`backup-verify`). An interrupted one isn't counted as a failed backup.
- **`volumedata.Extractor`** is now general: any tree (`volumes/NAME` or `binds/N`), a dry mode that only hashes, and trees whose root is a single file.
- **New `kvmedge/stackrestore.py`**:
  - **`preview`** reads only the start of the backup (its manifest, files and revisions), and plans the restore: the new project's volumes (`NEW_KEY` for the original's own), each bind's target (relative to the new stack's directory when it was in the original's, otherwise `restored-binds/N`), dumps and images. Compose then reads the stack under its new name, listing its published ports and which are in use.
  - **Remapped ports** are written to the override file with Compose's `!override` (or `!reset []` when none stay published). A backup with its own override file can't be remapped here.
  - **`restore`** refuses an existing stack, Compose project or volume name, and unaccepted exposures, then queues a job that verifies the whole backup, saves the stack (a revision "Restored from …"), makes its volumes with the new project's labels, writes every tree and dump in a second read (the HMAC checked again), loads images (`Docker.upload` to `/images/load`), and optionally starts it.
  - **On any failure, or after an agent restart,** the new stack's directory and volumes are deleted.
- **The UI:** Verify on each backup, and **Restore as a new stack** on stack backups: a dialog that previews first (and again after any change), with host ports to change, exposures to accept, and Start.
- **Tests:** verifying (whole, a VM backup, a damaged one); a full restore beside the original (volume, a bind inside and one outside the stack's directory, a dump, images, a remapped port, start); a damaged backup restoring nothing; refusals; recovery after a restart; a verify interrupted by one; a browser test.
- **Next:** restoring over the existing stack, in place, and rehearsals (18f).

## Phase 18f: Replacing a stack with its backup, and rehearsals (done)

- **`stackrestore.replace`**: a stack's backup over the stack itself, with a preview (`backup-replace-stack-preview`) and its name typed to confirm (`backup-replace-stack`). Its job:
  1. verifies the whole backup;
  2. takes the stack down (`Stacks.compose_now`, Compose run and waited for by a job already holding the stack);
  3. saves the backup's files as a new revision;
  4. writes each volume's data beside its `_data` and each bind mount's beside it (`.kvm-edge-new`), new volumes made as needed, dumps into `dumps/`;
  5. swaps each in by rename, the live one set aside (`.kvm-edge-old`), every step recorded with the task;
  6. loads images, deletes what was set aside, and starts the stack if it was running or asked to.
  - **On a failure or an agent restart**, `undo_replace` puts back what was set aside, deletes what was new, rolls the files back to the revision before, and starts it again if it was running.
  - **Bind mounts** are replaced only if they're still among the stack's own that could be backed up; otherwise their data goes in `restored-binds/`.
- **`stackrestore.rehearse`** (`backup-rehearse-stack`): restores as `NAME-rehearsal` with every published port reset, refused if anything would still be reachable, starts it, waits (up to `REHEARSAL_WAIT`) for every container to run and none to be starting or unhealthy, and always deletes it (`compose down --volumes`, its volumes, its directory), also after a restart.
- **The UI:** Replace and Rehearse on stack backups; the Replace dialog previews, then asks for the name.
- **Tests:** a replace restoring a changed volume, both binds and the `.env`, leaving nothing beside them; a replace failing at the last step putting everything back; recovery of a swap cut short; a rehearsal that passes and one whose containers exit, both deleted; a browser test.
- With this, the ordered backlog in `docs/FEATURE_EXPANSION.md` §5 is done.

## Phase 16a: Host hardware inventory (done)

- **Reading the host (`kvmedge/hardware.py`).**
  - **Where from:** sysfs, `/proc` and udev's records, through a `Tree` rooted at `/`, so tests build a host in a directory (`tests/fakehardware.py`). Links that lead out of the tree, or to nothing, aren't followed. Addresses come from `ip -j address` when it answers.
  - **Disks:** partitions, size, model, serial, transport, filesystem and label, by-id and by-path names, and the stable name to give a VM: model and serial before WWN.
  - **Interfaces:** kind (physical, wireless, bridge, bond, VLAN, tap, veth, loopback), MAC, state, speed, MTU, driver, PCI address, the bridge it's in and its ports, and the owner of Docker's and libvirt's bridges.
  - **PCI devices:** IDs and names from `pci.ids`, falling back to the class, the driver, the IOMMU group, the boot display, and the other devices in the group.
  - **USB devices:** IDs, names, kind, bus and device numbers, and the controller they're on. Root hubs are left out.
- **What uses each device.**
  - **The host:**
    - mounts (by device number, or by source for btrfs) and swap, followed through partitions and LVM, RAID and dm-crypt holders;
    - the default route's interface and the interfaces under it;
    - the PCI controllers and USB devices behind those;
    - the boot display, PCI bridges and USB hubs.
  - **VMs:** saved and running definitions (`Machines.definitions`). This covers block disks by any name, PCI and USB host devices (by vendor and product, and by address when one is given), taps, direct interfaces, and bridges.
  - **IOMMU groups:** a device whose group holds one the host needs is marked held.
  - **When unsure:** if libvirt doesn't list the VMs, `vmsKnown` is false and nothing is called free.
- **Agent and API:** `host-hardware` (no arguments), `GET /api/hardware`.
- **UI:** the Host page has tabs, **Software and health** and **Hardware** (`#host/hardware`). The Hardware tab has tables of disks with their partitions, interfaces, PCI devices with the IOMMU state, and USB devices, each with a Host, VM or Free column.
- **Tests:**
  - a fake host covering the root disk on LVM, a spare disk, a USB disk, an NVMe drive given to a VM, a management bridge, two GPUs in separate groups, a NIC and a USB device given to VMs, and a hub;
  - escaped mount points, btrfs mounts, no IOMMU, libvirt not answering, an empty host, and a link out of the tree;
  - the agent command and the API;
  - a browser test of the tab.
- **Left for later:** giving VMs physical disks (16c), USB devices (16d) and PCI devices (16e), which will check against this inventory; SMART health (16i).

## Phase 17a/17b: The network map, and conflicts across networks (done)

- **One picture (`kvmedge/topology.py`, `GET /api/topology`).**
  - **Where it's from:** `build()` is pure. It takes the saved configuration, the host's interfaces, routes and listening sockets (discovery), libvirt's networks, the VMs, and Docker's state from the agent.
  - **Segments:**
    - KVM Edge's networks (a bridged one takes its host bridge's subnet);
    - libvirt's other networks;
    - Docker's networks, with the bridge each uses (Docker's `bridge.name` option, `docker0`, or `br-<id>`);
    - the host's interfaces with addresses that no network above is on. `docker0`, `br-…` and `virbrN` are named as Docker's or libvirt's even when those don't answer.
  - **Members:**
    - VMs, by network or bridge, with their reserved address;
    - reservations without a VM;
    - containers with their addresses;
    - host-network containers, on the uplink.
  - **Ports:** forwards (on the ingress address), Caddy's 80 and 443 when there are websites, the remote access port, containers' published ports, and other listening sockets. A socket on a port Docker or Caddy publishes is theirs.
- **Conflicts:**
  - **Subnets:** subnets of different owners that overlap, IPv4 and IPv6 separately, with each host route counted as its interface's.
  - **Ports:** the same port and protocol claimed by two owners on overlapping addresses.
  - **MACs:** a MAC address on two VMs.
  - **Addresses:** an address used by two owners. A VM and its own reservation share a MAC, so they're one owner.
- **Free:** subnets from the usual candidates that overlap nothing (Docker's networks included), and five free TCP ports from 8080.
- **UI:** the Host page's **Network map** tab (`#host/network`) shows:
  - the conflicts, and which sources couldn't be read;
  - a table of networks and what's on them;
  - a table of published ports;
  - the free subnets and ports.
- **Docker:** `list_networks` now reports a network's bridge name when Docker's options give one.
- **Tests:**
  - every kind of segment and its members;
  - ports and the ones Docker and Caddy own;
  - overlaps with KVM Edge's network and with a VPN route;
  - port clashes with a forward, the host and Caddy, and none on different addresses;
  - a shared MAC, a shared address, and a reservation without its VM;
  - Docker, libvirt and the host not answering;
  - the API;
  - a browser test with a conflict that clears on **Check again**.
- **Left for later:** suggesting the free subnets in the network form itself, DHCP and DNS management (17b, 17f), and editing host interfaces (17c).

## Phase 17g: The host as a system, and restarting it (done)

- **The system (`kvmedge/hostinfo.py`, `GET /api/system`).** The UI reads it itself, unprivileged:
  - release, kernel, architecture, uptime, load, CPU model and count, memory and swap, from `/etc/os-release` and `/proc`;
  - a pending restart and the packages that asked for it (`/run/reboot-required*`), and Ubuntu's waiting updates (update-notifier);
  - temperatures from hwmon, or thermal zones without it, marked hot within 5 °C of their high or critical limit;
  - the services KVM Edge works with, from one `systemctl show`. Units that aren't installed are left out;
  - package versions from `dpkg-query`.
- **Interfaces:** the Hardware tab adds each interface's traffic, errors and drops since boot.
- **Restarting or shutting down (`host-power`, `POST /api/host/power`).**
  - **A reviewed change.** Its preview (`Previews.host_power`) is the only check:
    - the typed `hostname` must be the host's name;
    - no task may be queued or running;
    - no applied change may be waiting to be confirmed.
  - **What it lists:**
    - **Running VMs:** what libvirt-guests does to each, from its `ON_SHUTDOWN` and `ON_BOOT`. The defaults are read from its script, then `/etc/default` and `/etc/sysconfig`. Without the service enabled, VMs lose power, and there's a warning with the command that enables it.
    - **Running containers:** whether Docker brings each back, by its restart policy.
  - **Acting:** `systemctl reboot` or `poweroff` runs 3 seconds after the answer. It's audited as `host.power`.
- **UI:** the first tab of the Host page has a System panel with **Restart…** and **Shut down…**. Their dialog reviews the change again as the host's name is typed.
- **Tests:**
  - the system, temperatures, services and packages from a host in a directory, with none of them there;
  - libvirt-guests' settings;
  - the preview, with and without libvirt-guests, and each blocker;
  - doing it as reviewed, and refusing it once a VM has started since;
  - the endpoint, with its review and audit record;
  - a browser test.
- **Left for later:** a host maintenance mode that stops workloads first; temperature and service alerts (19b).

## Phase 16b: More virtual devices (done)

- **`vm-device` (`kvmedge/vmdevices.py`, `POST /api/vms/<uuid>/device`).** It takes a `kind`, an `action` (add, change or remove) and a few `settings`, and changes the saved definition in place. No XML comes from the browser: each kind has fixed choices and its own checks.
  - **Video:** virtio, QXL, VGA, Bochs, ramfb or none, with a note when the console will show nothing.
  - **Sound:** ICH9, ICH6, AC97 or USB; USB audio needs a USB controller.
  - **USB controller:** qemu-xhci, nec-xhci, EHCI or none. None is refused while a tablet, USB disk, host USB device, redirection or USB sound card needs it.
  - **Random number generator:** virtio, from `/dev/urandom`.
  - **Watchdog:** i6300esb, or iTCO on q35, and what it does.
  - **Tablet** and **serial console** (with its console, which the text console needs).
  - **virtio SCSI controller:** removal is refused while a disk is on the SCSI bus.
  - **TPM:** emulated, version 2.0, CRB on q35 and TIS otherwise, on a shut-off VM, when the host has `swtpm`. Removing it warns that its keys are gone.
  - **Shared folder (virtiofs):** on a shut-off VM, when the host has `virtiofsd`. The directory passes the pool checks (no system, home or KVM Edge directories, nothing too broad), must exist, and can't hold or be inside a storage pool. A tag of up to 36 characters names it. The VM's memory becomes shared memfd memory, which virtiofs needs.
  - A running VM gets the change at its next start, and the answer says so. It's audited as `vm.device`.
- **UI:** **Add device** on the Hardware tab opens a chooser, and each device's row has **Change** or **Remove** where `vm-device` handles it.
- **Tests:** each kind's edits and refusals, the shared folder's checks, the saved definition through the fake libvirt, what the agent says the host offers, and a browser test.
- **Left for later:** parallel ports, other input devices, sound and video settings beyond the model, and read-only shared folders.

## Phase 16i: Physical disk health (done)

- **`kvmedge/smart.py`.** It reads each physical disk (HDD, SSD, NVMe, USB) with `smartctl --json -a -n standby`, so a spun-down disk isn't woken. smartmontools is optional: without `smartctl`, the reading says how to install it, and nothing else changes.
  - **`parse()`** gives each disk a status (ok, warning, problem, standby, unsupported or unknown) and the reasons, with temperature, power-on hours and wear.
  - **Problems:** SMART's overall verdict is failing; an attribute is below its threshold now; NVMe critical warnings; spare blocks under their threshold; smartctl's "disk failing" bit.
  - **Warnings:** reallocated, pending or unreadable sectors; attributes that failed in the past; a failed last self-test; NVMe media errors; SCSI grown defects; 90% or more of rated endurance used; SMART turned off.
  - **`Health`** keeps the last reading for six hours. A refresh within a minute of the last gets the last, and only one reading runs at a time.
- **Agent:** `host-disk-health` (with `refresh`) returns the reading. `health` adds a check for each disk that warns or fails, from the last reading; a stale reading is read again in the background. So failing disks show in the Overview's health and in `sudo kvm-edge status`.
- **UI:** `GET /api/hardware/health`. The Hardware tab's disk table has a Health column, with **Read again**.
- **Storage utilization:** the free-space checks for pools, KVM Edge's directories and local backup destinations (12f) already cover it. Alerts that notify are for 19b.
- **Tests:** smartctl JSON for healthy, worn, failing, sleeping, unsupported and unreadable ATA and NVMe disks; odd values; reading every disk of a fake host; the kept reading; the agent command and health checks; the endpoint; a browser test.
- **Left for later:** running self-tests, a disk's full attribute table, temperature history (19a), and volume snapshots and clones on backends that support them (16g).

## Phase 18g: The snapshot tree, disk-only snapshots and merges as tasks (done)

- **Reading (`snapshots.read`):**
  - **The tree.** `tree()` puts each snapshot after the one it was taken from, oldest first, with its depth and how many follow from it. A parent libvirt doesn't list, or a loop, puts the snapshot at the top level, and none are lost.
  - **Backing chains.** `chains()` lists, for each disk a snapshot covers, its file and the files beneath it. A running VM's `backingStore` gives them; otherwise each volume's `vol-dumpxml` does. It follows at most 16 files, and stops at a loop.
  - **`guestAgent`:** connected, disconnected, or none, from the guest agent channel's state.
- **Taking one (`vm-snapshot-create`)** has `memory` and `quiesce`:
  - an external snapshot of a running VM can be disk-only (`memory: false`, `--disk-only`, with no memory file);
  - `quiesce` adds `--quiesce` to a disk-only one, and needs the guest agent connected;
  - refused: disk-only internal snapshots of a running VM (libvirt can't), freezing with memory, and freezing a shut-off VM;
  - the answer says whether it kept memory or was frozen, with a note for a crash-consistent one.
- **Deleting an external snapshot is a task (`snapshot-delete`)** that holds the VM exclusively:
  - virsh runs with a six-hour timeout (`Machines.virsh(long=True)`, `Host.run(timeout=)`), since a merge outlasts the usual 90 seconds;
  - a second thread reads `virsh blockjob --info` every second for the task's progress;
  - on failure, the error lists what each disk is on now;
  - after an agent restart, the task says to check the snapshots, since libvirt finishes or abandons the merge itself.

  Internal snapshots, which libvirt deletes at once, are still deleted directly.
- **UI:**
  - the Snapshots panel shows the tree indented, how many follow from each snapshot, and the disks' files;
  - the create dialog offers **Disks and memory** or **Disks only**, and **Freeze the guest's filesystems**, for an external snapshot of a running VM;
  - the delete dialog says what happens to the snapshots that follow;
  - a merging snapshot is marked **Merging** until its task ends, and the Tasks page links to the VM.
- **Tests:**
  - the tree, the chains from either source, and the guest agent's state;
  - each memory and freezing choice, and what's refused;
  - a merge as a task with its progress, holding the VM, and a failed merge's report;
  - a browser test.
- **Left for later:**
  - deleting a snapshot with the ones that follow it;
  - reverting without the snapshot's memory;
  - pausing or cancelling a merge (libvirt has no clean way);
  - quiescing internal snapshots.


## Phase 18h: KVM Edge's own settings: export, restore and rollback (done)

- **`kvm-edge export [FILE] [--secrets] [--passphrase-file FILE]`** (`kvmedge/selfbackup.py`, root only) writes one file, encrypted with a passphrase of at least 12 characters. It holds:
  - the configuration and its revisions, both audit logs, the backup settings, and `install.conf`;
  - with `--secrets` only: `auth.json`, `dns-provider.json`, the backup secrets, `backup-keys/`, `docker-config/` and `certs/`. Without it, `backups.json`'s passphrase, destination passwords and secret keys, alert webhook and email password are taken out, and the manifest lists which.

  What this host has applied (`state.json`), generated files (nft, Caddy), tasks, stacks and uploads are never in it.
- **The format.** Each export has three parts:
  - a header line: format version, salt, a key check, and an HMAC-SHA256 over the header and ciphertext, keyed by PBKDF2-SHA256 (600,000 rounds);
  - openssl AES-256-CBC;
  - inside, a gzipped tar of `manifest.json` (each file's set, size and SHA-256) and the files.

  The HMAC is checked before anything is decrypted. Every member must be a plain file that the manifest lists, at a path in the fixed catalog. A secret is refused in an export that says it has none. Files this release can't read (read as `kvm-edge check` reads them) stop the restore before it changes anything.
- **`kvm-edge restore FILE`** shows what it would write and asks. Then it stops the agent and UI (refusing to interrupt work, with `--wait`/`--force`), copies what it may replace to `/var/backups/kvm-edge/kvm-edge-VERSION-TIME-before-restore.tar.gz`, writes, and starts them again. If they don't come up, the copy goes back. What it writes:
  - **On a host with a configuration,** the restored one is a new revision (`by: "restored"`, shown as "Restored from an export"). Its own history is kept.
  - **On a new host,** the revisions come back as they were.
  - **Audit logs** are written only where the host has none.
  - **Missing backup secrets** are taken from the host's own `backups.json`, when it has the same destination.

  Nothing on the host changes until the restored configuration is applied from Deployments. `--list` and `--extract DIRECTORY` only read.
- **`kvm-edge rollback [--to COPY] [--list]`** puts back a copy from `/var/backups/kvm-edge`. By default that's the one the installer made before the last update. If the copy was made with another release, `Updater.release/download` fetch that release and its installer runs after the files are back. It too copies first, and puts that copy back if the installer or the services fail.
- **Writes never follow links.** Files are written through directory handles opened with `O_NOFOLLOW`, then a temporary file is renamed into place. Owners and modes are set as KVM Edge makes them:
  - UI state: the `kvm-edge` user, `0600`;
  - agent state: root, `0600`;
  - `install.conf`: root, `0644`;
  - certificate keys and Caddy files: root, group `caddy`, `0640`.

  A link or odd file where one would go is refused before anything stops. A copy's members are checked the same way: only plain files under the three folders, the agent's top level, `backup-keys/` and `docker-config/`, with plain names, and never `uploads/`.
- **A health check, `private-files`:**
  - the agent's state and the copies must be root's alone;
  - the UI's state must be the `kvm-edge` user's alone;
  - `/etc/kvm-edge` and `certs/` must be root's, and only root may change them;
  - certificate keys mustn't be world-readable.

  Each problem comes with the `chmod` or `chown` that fixes it.
- **UI.** The Host page has **KVM Edge's own settings**: when they were last exported (from `exports.json`, written by `export`), the commands, and the copies kept (`own-copies`, `GET /api/own-copies`).
- **Docs:** [RECOVERY.md](RECOVERY.md) covers what to keep off the host, rebuilding a lost host step by step, undoing a restore, and undoing an update.
- **Tests:**
  - round trips with and without secrets;
  - wrong passphrase, and changed, cut-short or foreign files;
  - traversal, links, paths outside the catalog, and secrets in an export that says it has none;
  - unreadable settings, refused before anything stops;
  - restoring onto a new host and a working one;
  - asking first, refusing while busy, and putting back on failure;
  - a link planted in the state;
  - rollbacks of the same and an older release, a failing installer, and odd copies;
  - the private-files check, the agent command, the route, and a browser test.
- **Left for later:**
  - exporting on a schedule from the UI (cron with `--passphrase-file` does it now);
  - sending exports to a backup destination;
  - encrypting the installer's copies.

## Phase 19a: Usage over time (done)

- **Sampling (`kvmedge/metrics.py`).** The web UI samples every 15 seconds in a thread started by `main()`:
  - **The host,** from `/proc/stat`, `/proc/meminfo`, `/proc/diskstats` (disks with a `device` in `/sys/block`) and `/proc/net/dev` (interfaces with a `device`).
  - **Running VMs,** from one `virsh -r domstats --list-running`, with names, vCPUs and memory from the VM list (`Reader.recent`, so it isn't read again more often than every five minutes).
  - **Running containers,** from the agent's new `container-usage` command. It reads each container's cgroup v2 as root: `cpu.stat`, `memory.current` less `inactive_file`, `memory.max`, `io.stat`, and the network namespace of its first process (`/proc/PID/net/dev`). Docker only names them and says which are on the host's network.
- **Rates** come from two readings in a row. The first reading, and a counter that went back (a restart), give none.
- **Keeping it.** Each object (`host`, `vm:UUID`, `container:NAME`) has a `Timeline`: three tiers of fixed rings, each bucket a sum and count per metric in `array`s.
  - The tiers are 15 seconds × 240, 5 minutes × 288, and 1 hour × 720: about 42 KiB an object, for at most 300.
  - A bucket that's empty, or holds an older time, is `None`, never zero.
  - The two coarse tiers go to `metrics.json` (0600, through a rename) every ten minutes, and on SIGTERM. Objects with nothing left in 30 days are dropped. A damaged file starts afresh.
- **API:**
  - `GET /api/metrics`: every object with its latest values and memory total, and why VMs or containers weren't sampled;
  - `GET /api/metrics/series?key=&range=1h|6h|24h|7d|30d`: one object's metrics. The range picks the tier: 240, 72, 288, 168 or 720 points.
- **UI.** The Host page has a **Usage** tab:
  - a control row with what to show, by group, and the range;
  - four SVG line charts: CPU, memory, disk (read and written), network (received and sent). Each has gaps for missing samples, a wash under single series, an end dot, and a legend with the latest values for pairs;
  - a crosshair and a readout of every line, on hover or with the arrow keys;
  - a table of each chart's numbers;
  - a **Now** table of every object.

  Colors are the validated categorical slots 1 and 2. Orange is below 3:1 contrast on white, so values are always given as text too. Charts keep their last drawing, faded, while another object or range loads. A VM's **Use** panel links to its charts with **Over time**.
- **Tests:**
  - reading the host and cgroups from fake trees;
  - rates, counters going back, VMs off and on, and containers by name and on the host's network;
  - averaging into bigger buckets, gaps, and memory that stays bounded while the rings wrap;
  - the object cap, odd names, saving and loading, and damaged files;
  - the routes, the agent command, and a browser test.
- **Left for later:**
  - per-disk and per-interface breakdowns;
  - storage pool capacity over time;
  - latency;
  - thresholds and alerts on these figures (19b);
  - a Prometheus exporter (19g).

## Phase 19b: Alerts (done)

- **Watching (`kvmedge/alerting.py`).** A thread in the web UI evaluates once a minute:
  - **thresholds** on 19a's latest figures: CPU or memory percent, disk or network MiB/s; of the host, one VM or container, every VM, or every container. Up to 50, each with a level and minutes in a row (1–1440);
  - **the Host page's health checks** (`health_state`), at problems, problems and warnings, or off;
  - **reachability**, every five minutes: live status for VMs, port forwards, sites and Caddy (`reachability()` in app.py, through the shared `StatusCache`). Only "bad" counts, twice in a row.
- **Alerts' lifecycle.** Each alert is kept by a key (`rule:ID:OBJECT`, `check:ID`, `reach:KIND:ID`):
  - It's waiting until it's been seen enough times, then firing, then resolved when a check finds it gone.
  - A source that can't be read changes nothing. A health check or reachability item that's no longer listed is gone. A threshold with no figures for ten minutes (a VM that stopped) is gone.
  - Changing the settings drops alerts that are no longer watched, without a message.
  - The state goes to `alerts.json` (0600, through a rename) after each evaluation, so a restart neither forgets nor repeats.
- **Messages.** Firing and resolving go into an outbox. Due items are sent together, at most 20 a message, through the agent's new `alert-send` command:
  - It checks the items (state, title up to 300, detail up to 2000), uses the backups' webhook and email settings, and sends once.
  - It returns each channel's result. The UI tries a failed channel again, alone, after 1, 5, 15 and 60 minutes, then gives up. If the agent can't be reached, every channel is tried again.
  - The agent refuses more than 60 messages an hour.
  - `alerts.describe` has an `alerts` kind (one subject for one alert, counts for several). The JSON webhook gets `{"event": "alerts", "alerts": [...]}`; ntfy is high priority while anything fires.
- **Silences.** All alerts for up to 168 hours, or one alert. During one, or while the agent is in maintenance:
  - firing alerts are recorded as held, not sent;
  - an alert still firing when it ends is sent then;
  - one that resolved meanwhile is never sent, and neither is its resolution.
  - an alert sent before the silence still sends its resolution.
- **Events.** The last 200: fired, resolved, sent, failed (first failure), gave up, unsent (no channel), held, silenced, settings.
- **API:**
  - `GET /api/alerts`;
  - `POST /api/alerts/settings` (audited as `alerts.settings`);
  - `POST /api/alerts/silence` (`alerts.silence`, keeping the key and hours).
- **UI.** An **Alerts** page, with a count of firing alerts beside it in the menu (refreshed with the status, every minute). It has:
  - **Now:** alerts, their state ("Waiting 3 of 10 minutes"), since when, and whether a message went, with silence buttons;
  - **What's watched**, with the threshold dialog (unit follows the metric);
  - **Where alerts go:** the backups' channel dialog, renamed, with **Send a test**;
  - **What happened.**

  Callouts say when no channel is set up, maintenance is on, everything is silenced, or a source can't be read.
- **Tests:**
  - settings checks;
  - waiting and firing, a dip restarting the wait, several in one message, unknown figures;
  - removed rules, checks and forwards;
  - health levels, health that can't be read, reachability's two checks;
  - maintenance and silences, including an alert gone while held;
  - retries per channel and giving up, no agent, no channels;
  - restart, damaged files, and message formats;
  - the agent command and its limit, the routes, and a browser test.
- **Left for later:**
  - repeating a message while an alert keeps firing;
  - per-alert channels and severities;
  - alerts on a storage pool's growth, temperatures, certificates nearing expiry (the health checks cover what they cover);
  - a maintenance switch in the UI. Silences do that job for alerts.

## Phase 13d: CPU model, topology, pinning and memory ceilings (done)

- **Reading.** `parse_domain` gains:
  - `cpu`: mode, model, topology, `cpuset`, per-vCPU pins, and whether NUMA cells are set out;
  - `balloon` and `freePageReporting`.

  Pending changes list the CPU (`cpu_words`), the balloon, and a vCPU or memory maximum, but only when a maximum above the count is involved, so a plain count change isn't listed twice.
- **What the host offers.** `parse_domcaps` reads the CPU modes: whether host-passthrough works, the host-model's name, and the usable custom models. The capability report passes them to the UI as `cpu`.
- **`vm-cpu`** (uuid, mode, model, topology, maxVcpus, cpuset, pin):
  - **mode:** host-passthrough (`check="none" migratable="on"`), host-model, or a custom model (`match="exact"`, `fallback="forbid"`), which must be one libvirt lists as usable;
  - **maxVcpus:** from the current count to the host's CPUs, written as `<vcpu current>`;
  - **topology:** sockets × cores × threads, which must equal the maximum; automatic removes it;
  - **cpuset:** a CPU list within the host's CPUs. With `pin`, each vCPU gets its own CPU from it (`<cputune><vcpupin>`), and other `cputune` settings stay.

  A `<vcpus>` element or NUMA cells keep the count and topology as they are. The changes are saved in the definition, for the next start.
- **`vm-memory`** (uuid, maxMemoryMiB, balloon, freePageReporting):
  - `<memory>` becomes the maximum, and `<currentMemory>` stays what the VM starts with;
  - a maximum above the start, or free page reporting, needs the balloon;
  - the balloon off is `<memballoon model="none"/>`;
  - an existing `<maxMemory>` (DIMM hot-plug) still caps it.
- **Settings keep a ceiling.** A vCPU or memory count up to a higher maximum only changes `current`/`currentMemory`, and the topology stays. Past the maximum, both move together, as before. Running VMs still take a count up to the ceiling live (`setvcpus --live`, `setmem --live`).
- **UI.** A **CPU and memory** panel on the Hardware tab, with **Change CPU** (model choices from the host, a manual topology, host CPUs and pinning) and **Change memory** dialogs.
- **Tests:**
  - domcaps CPU parsing, CPU and memory commands with their refusals, ceilings kept by the settings, and pending changes;
  - a browser test.
- **Left for later:**
  - CPU feature flags;
  - live re-pinning of a running VM;
  - emulator and I/O thread pinning;
  - NUMA cells, hugepages and DIMM memory hot-plug.

## Phase 13h: The guest agent (done)

- **Reading (`kvmedge/guest.py`).** The agent's `vm-guest-info` (uuid) first checks the running definition's guest agent channel (`snapshots.guest_agent`). Only when it's connected does it ask:
  - `virsh guestinfo` (with no flags, so libvirt skips what the guest agent can't answer): OS, kernel, host name, time zone, users, filesystems;
  - `virsh domifaddr --source agent`: interfaces and addresses, without loopback;
  - the freeze status, through `qemu-agent-command` with a fixed `guest-fsfreeze-status` and a 5-second timeout.

  Lists are capped at 64 items. A guest that doesn't answer gets a problem line, not an error.
- **Asking (`vm-guest`, uuid and action):**
  - `shutdown` and `reboot` with `--mode agent`;
  - `sync-time` (`domtime --sync`);
  - `thaw` (`domfsthaw`).

  Each needs a running VM with a connected agent, takes the VM's lock as shared, and is audited as `vm.guest`.
- **The channel as a device.** `vmdevices` gains `agent`, which adds or removes `<channel type="unix"><target type="virtio" name="org.qemu.guest_agent.0"/>`.
- **API:** `GET /api/vms/UUID/guest` (agent unavailable: `available: false` with the reason) and `POST /api/vms/UUID/guest`.
- **UI.** A **Guest** panel on a running VM's Overview tab, read again every 30 seconds while shown. It has:
  - the system, host name, addresses, time zone, users, and filesystem use with meters;
  - a frozen-filesystems callout with **Thaw them**;
  - shut down and reboot from inside, and setting the clock.

  The device chooser lists the guest agent channel.
- **Tests:**
  - parsing `guestinfo` and `domifaddr`, including bounds;
  - info for connected, disconnected and shut-off VMs, with no questions when the agent can't answer;
  - each action and its refusals, and the channel device;
  - a browser test.
- **Left for later:**
  - setting a guest user's password;
  - running commands in the guest (`guest-exec`), deliberately left out: it's arbitrary code in the VM;
  - showing guest-reported addresses in the VM list.

## Phase 13i: Saved state, start order, several VMs at once (done)

- **Managed save.**
  - Two new power actions: `save` (`virsh managedsave`, from running or paused) and `discard-save` (`managedsave-remove`, when shut off).
  - The VM list reads `virsh list --with-managed-save`. A shut-off VM with a saved state has `savedState`, shows as **Saved**, and offers **Resume** and **Discard saved state**.
- **Several VMs (`vm-power-many`, uuids and action).** Up to 64 different VMs, each with its own lock check and its own result, so one failure doesn't stop the rest. Audited as `vm.power-many`.
- **Start order (`kvmedge/startorder.py`).**
  - The order is a list of up to 64 persistent VMs, each with a wait of 0–600 seconds. It's kept in the agent's `start-order.json`.
  - Setting it turns off libvirt's autostart for those VMs. Turning autostart back on in a VM's settings takes it out of the order.
  - When the agent starts, it compares the kernel's boot ID with the last one it recorded. Only on a new boot does it start the VMs, in a thread: it waits for libvirt (up to two minutes), starts each VM, and waits that VM's delay before the next. It skips VMs already running, and failures don't stop the rest. The results are kept as `lastRun`.
  - `GET /api/vms/start-order` reads it; `POST` (`vm-start-order-set`) saves it, audited as `vm.start-order`.
- **UI:**
  - **Save and stop** among the power actions;
  - **Several VMs** and **Start order** on the Virtual machines page;
  - a VM's **Start with the host** row says where it is in the order.
- **Tests:**
  - setting the order, and its refusals;
  - once per boot, in order with waits, and not again on an agent restart;
  - failures and running VMs don't stop the rest;
  - a damaged file;
  - several VMs at once, and saved state;
  - a browser test.

## Phase 16h: Copying, converting, moving and cloning disks (done)

- **`kvmedge/diskcopy.py`.** Each operation is a `disk-copy` task with `qemu-img convert -p`, whose progress the task shows. A copy is written under a hidden part-file name, then renamed and made root-only (0600); a failed, cancelled or interrupted one is removed.
- **Checking images first.** The chain is followed one image at a time with `qemu-img info -U`, never with `--backing-chain`. Every file must be a plain file under a pool's directory. Refused:
  - backing files elsewhere, or `json:` pseudo-files;
  - external data files;
  - multi-file VMDKs;
  - formats other than qcow2, raw, vmdk, vdi, vhdx and vpc.

  The space needed comes from `qemu-img measure` (falling back to the virtual size), plus 256 MiB, against the pool's free space.
- **`volume-copy`** (pool, name, toPool, toName, format): into a directory pool as qcow2 or raw. Refused while a running VM uses the source. Audited as `volume.copy`.
- **`vm-disk-move`** (uuid, target, pool, name, format, removeOld): the VM must be shut off, without snapshots or a saved state, and holds its lock exclusively. When the copy is done, the saved definition's disk becomes a file disk on the copy, with any `backingStore` dropped. With `removeOld`, the original is deleted unless another VM or a backing chain uses it.
- **`vm-clone`** (uuid, name): copies each writable disk to `NAME-TARGET.FORMAT` in its pool (non-qcow2/raw disks become qcow2).
  - Shared: CD-ROMs and read-only or shareable disks.
  - Dropped: the cloud-init seed, the UUID and MAC addresses.
  - The NVRAM file is copied to `NAME_VARS.fd`.
  - The notes cover guest identity, and an empty TPM when there is one.
- **UI:**
  - **Copy** on volumes, which suggests the new name and says when it converts;
  - **Move** on a shut-off VM's disks;
  - a **Clone** panel on a shut-off VM.
- **Tests:**
  - with a fake `qemu-img` that logs what it was asked to open: a conversion, every refusal (outside files are never opened), chain folding, space, failure cleanup and restart recovery;
  - moving, with and without deleting, and its refusals;
  - cloning, and a failed clone;
  - a browser test.
- **Left for later:**
  - live block migration (`virsh blockcopy`) of a running VM's disk;
  - copying into LVM or other non-directory pools (with 16g);
  - downloading a volume through the browser.

## Phase 16g: LVM and SMB pools, pool lifecycle, provisioning (done)

- **LVM (`kvmedge/poolkinds.py`, `pool-create` kind `lvm` with `group`).**
  - It adopts an existing volume group with `pool-define-as NAME logical --source-name GROUP --target /dev/GROUP`, and never runs `pool-build`.
  - **`pool-sources`** lists groups (from `vgs` and `lvs`), each marked unusable when:
    - any of its volumes is mounted or swapped on (`/proc/self/mounts`, `/proc/swaps`, compared by real device);
    - any volume is open (`lv_attr`) without a VM using it;
    - it has thin volumes.
  - Volumes in it:
    - new ones are raw and named without an extension;
    - `vm-disk-add` attaches them with `--sourcetype block`;
    - deleting one that something has open or mounted is refused;
    - removing the pool says its volumes stay in the group.
- **SMB (kind `smb`, with `host`, `export` as the share, `username`, `password` and `domain`).**
  - The share name is checked (no `.`/`..` components). Credentials with control characters are refused.
  - The credentials go to `/etc/kvm-edge/smb/NAME.credentials` (0600, in a 0700 directory) and are removed with the pool.
  - The pool is defined from XML: a `netfs` pool with `cifs` format, and libvirt's `fs:mount_opts` for `credentials=` (or `guest`), `nobrl`, file and dir modes, and uid/gid for `libvirt-qemu`/`kvm` when they exist.
  - A share that doesn't mount leaves no pool and no credentials file. The password is never in libvirt's definition or the audit log.
- **Lifecycle:** `pool-stop` (refused while a running VM uses the pool) and `pool-refresh`, each audited.
- **Provisioning:** each pool reports `provisioned`, the total size of its non-ISO volumes. The UI shows what they could grow to, and the share of the pool when overcommitted.
- **Copies into LVM:** `volume-copy`, `vm-disk-move` and `vm-clone` make a logical volume of the disk's size, then run `qemu-img convert -n` into it. A failure deletes the volume, also after a restart. Disks moved into one become block disks. Logical volumes are accepted as copy sources, by their `/dev/GROUP/NAME` path.
- **Tests:**
  - which groups are offered;
  - adopting one formats nothing;
  - LVM volumes and their guards;
  - SMB with a password, guest access, refusals, and a share that won't mount;
  - stop, rescan, provisioning;
  - copies and moves into LVM;
  - a browser test.
- **Left for later:** iSCSI, ZFS and Ceph pools, and whole-disk (`disk`) pools, which would partition a disk.

## Phase 17d: Everything the firewall does, in one place (done)

- **`kvmedge/firewallview.py`, through the agent's `firewall-inventory`:**
  - **tables:** every nftables table from `nft -j list ruleset`, with:
    - an owner: certain for KVM Edge's three tables; for the rest, guessed from table and chain names (libvirt, Docker by either backend, ufw, firewalld, iptables, not known);
    - hooks with their policies, and the rule count.
  - **docker:** from Docker's `/info` (`FirewallBackend`), `iptables -V` and whether `DOCKER-USER` exists. Notes cover the cases KVM Edge can't see or work with: legacy iptables, no `DOCKER-USER`, the nftables backend.
  - **drops:** the newest 100 logged drops, parsed from `journalctl -k`.
- **Logging drops:** the new `firewall.logDrops` setting (default off) adds `limit rate 10/minute burst 20 packets log prefix "kvm-edge-drop: "` before the host table's final drop. It's validated, summarized in change lists, and saved as a revision like other firewall changes.
- **What's not applied:** `GET /api/firewall` reports `pending`, the change lines between the applied revision and what's saved, for the firewall's parts only. `?inventory=1` adds the inventory.
- **UI:** an **Everything** tab (`#firewall/all`), with these panels:
  - pending changes;
  - one table of KVM Edge's rules with their counters;
  - containers' reachability (published ports by exposure, host network, own addresses) and Docker's backend;
  - dropped connections, with **Log drops**;
  - every table on the host, calling out other tables that drop input by default.

  The inventory is read when the tab opens, then every 30 seconds.
- **Tests:**
  - owners, hooks and counts from a ruleset;
  - Docker backend notes;
  - drop log parsing and limits;
  - the log rule's place;
  - pending changes limited to the firewall's parts;
  - a browser test.
- **Left for later:** logging VM traffic drops, and per-container egress rules.

## Phase 17e: Websites for parts of a site, with several upstreams (done)

- **New route fields** (`ROUTE_DEFAULTS`; older routes get them on upgrade):
  - `path` and `stripPath`;
  - `targets`, up to 8 more upstreams (a VM or this host, and a port), shared by `lbPolicy`: `round_robin`, `least_conn`, `ip_hash`, `first` or `random`;
  - `healthPath`;
  - `headers`, up to 16, `up` or `down`;
  - `container`, for a route to this host.
- **Validation:**
  - Paths are plain URL paths, with no `.`, `..` or `//` parts.
  - A hostname and path pair is claimed once, so two routes for the whole site still clash.
  - Routes for one hostname must agree on Cloudflare's proxy and the www redirect.
  - Upstreams must exist, appear once, and stay off ports 80 and 443 on this host.
  - Header names are letters, digits and hyphens. Values can't hold quotes, backslashes or control characters, and braces only around a placeholder.
- **Caddyfile:** one site block per hostname.
  - Each path gets a `handle` with a `path P P/*` matcher, longest first, and `uri strip_prefix` when stripped. The rest of the site is a final `handle`, or a 404.
  - `reverse_proxy` lists every upstream, with `lb_policy`, `health_uri` with `health_interval 30s`, and quoted `header_up` and `header_down`.
- **Status:** each upstream is probed, at the health path or the route's own path. `several()` combines the results: a warning while some answer, the worst result when none do. Removing a VM drops it from other websites' upstreams.
- **UI:**
  - A **Routing** section in the website dialog.
  - On the Domain routes page: the path beside the hostname, tags for upstreams, health path, headers and stripping, and a link to the container.
- **Tests:**
  - rendering, ordering, validation, change lines, and origin certificates for shared hostnames;
  - combining upstream health, and the probed path;
  - a browser test.

## Phase 17f: IPv6 for websites, website names inside networks, DNS providers, remote session policy (done)

- **Public IPv6** (`network.publicAddress6`, a global address or empty).
  - `dns.classify` checks `AAAA` records against it. A missing record is partial, and a wrong or extra one is a mismatch. Without the address, any `AAAA` record is flagged.
  - `publicdns.plan` creates, repoints and removes `AAAA` records the way it does `A` records (`point()`). Without the address, only `AAAA` records KVM Edge made are removed. Following a new IPv4 address only touches `A` records.
  - `health.check` probes each website's certificate at the address, but only when it's on one of this host's interfaces (discovery now lists global IPv6 addresses). A failure is a warning.
- **DNS providers:** `Provider` describes what a client must do, and `PROVIDERS` maps the name saved with the token to its client. `connect(token, provider)` saves that name. Cloudflare is still the only provider.
- **Website names inside a network** (`networks[].websiteNames`, off by default).
  - `internal_dns` adds websites' hostnames, and remote access by hostname, at the gateway, plus the IPv6 gateway with an IPv6 subnet. Hostnames behind Cloudflare's proxy are left out.
  - It needs a NAT, routed or isolated network with a domain.
- **Remote access policy** (`access.idleMinutes` 5–720, `access.maxHours` 1–168, `access.viewOnly`).
  - Sessions record whether they signed in remotely. `Sessions.remote_limits` reads the saved policy at each request, capped at the tunnel's limits.
  - View-only access refuses every remote request other than `GET`, except signing in and out. The session state reports it, and the UI shows a banner.
- **Tests:**
  - validation, upgrade and change lines;
  - network XML;
  - `AAAA` checks and plans, apply and follow;
  - the provider registry;
  - remote session limits and view-only access through the app;
  - IPv6 status probes;
  - a browser test.
- **Left for later:** another DNS provider, `AAAA` records for remote access by address, and IPv6 allow lists for port forwards.

## Phase 14i: Building images (done)

- **`kvmedge/imagebuild.py`, `Builder`, through the agent's `docker-build`, `docker-build-info` and `docker-builder-create`:**
  - **Contexts:**
    - a stack's folder (its project directory, so a Git checkout too). The folder and Dockerfile resolve inside it.
    - an archive the UI received through `POST /api/docker/build-context`, up to 1 GiB, kept in the shared upload directory. The agent opens it with `O_NOFOLLOW` as a plain file with one link, owned like the directory. `check_members` refuses absolute or `..` names, links out of the archive, hard links to missing members, and special files, and anything over 4 GiB or 100,000 entries. It then unpacks (with tarfile's `data` filter) into `builds/JOB`, 0700, deleted after the build and on recovery.
  - **The command:**
    - `docker buildx build --progress plain … --load|--push`, with `--platform` checked against `buildx inspect`.
    - With memory or CPU limits, `DOCKER_BUILDKIT=0 docker build --memory … --cpu-quota …`, then `docker push`.
    - Several platforms need a push and a non-`docker` driver. `docker-builder-create` makes `kvm-edge-multi` with the `docker-container` driver.
    - It runs with the stacks' Docker client settings, which hold the registry logins.
  - **The job:** an `image-build` task holding `image:TAG`, with up to 600 lines of output, a timeout (1–360 minutes), cancel, and recovery. Build arguments' values are masked in the echoed command.
- **App:**
  - routes `/api/docker/build`, `/build-info` and `/builder-create`, plus `/build-context` (octet-stream);
  - upload checks shared with storage uploads (`upload_allowed`, `receive_upload`);
  - the audit keeps everything but the build arguments.
- **UI:**
  - **Build image** on Images, with the source, folder, Dockerfile, name, arguments, platforms, push, pull, no-cache, limits and timeout;
  - build jobs with their output and **Cancel**.
- **Tests:**
  - commands for BuildKit, limits and several platforms;
  - every refusal, including archives that reach out;
  - uploads that aren't plain files;
  - failure, cancel and recovery;
  - a browser test that uploads an archive and checks the audit.
- **Left for later:** building straight from a Git URL, BuildKit secrets (`--secret`), and build cache export.

## Phase 15g: The app catalog (done)

- **`kvmedge/catalog.py`:**
  - **Built-in templates:** whoami, Uptime Kuma, Gitea + PostgreSQL, WordPress + MariaDB. Images are pinned, ports are `127.0.0.1:${HTTP_PORT}`, data lives in named volumes, and database passwords are parameters.
  - **`check_template`:** the `kvm-edge-template/1` format, with known keys only. Parameter types are checked (text, port, secret, hostname, choice, number), and defaults pass their own checks. Every `$VAR` in the compose file must be a parameter (`$$` stays literal), and the website names a port parameter, a hostname parameter and a service.
  - **`render`:**
    - checks each value and writes a single-quoted `.env` (no quotes or control characters);
    - generates secrets left empty (`secrets.token_urlsafe`) and reports which;
    - refuses ports 80 and 443;
    - normalizes hostnames with the model's check;
    - prefixes the compose file with `# kvm-edge-catalog: ID VERSION` (`made_from`).
  - **`Catalog`:** imported templates in the UI's `catalog.json` (0600, atomic writes), up to 100. A new version replaces the old one. Built-in ids can't be replaced or removed, and a hand-broken entry is skipped rather than failing the list.
- **App routes, handled in the UI process (no agent command):**
  - `GET /api/catalog` and `GET /api/catalog/export?id=` (a download);
  - `POST /api/catalog/render` (read-only, not audited: the stack it makes is saved and audited as `stack.save`);
  - `POST /api/catalog/import` and `POST /api/catalog/remove`, audited by id, name and version, without the compose file.
- **UI:**
  - **App catalog** beside New stack lists templates with Use, Export and Remove, and has an import field.
  - **Use** asks for the parameters, then opens the stack editor prefilled, with a note on generated secrets and the template's notes.
  - After saving, the website dialog opens with the hostname and port filled in.
- **Tests:**
  - built-ins are pinned and loopback-only;
  - rendering and secret generation;
  - every value and template refusal;
  - import, replace, export and remove, including a broken file;
  - the app routes with the audit;
  - a browser test from the catalog to a saved stack and website.
- **Left for later:** templates from a URL or Git repository with signatures, upgrading a stack to a newer template version (diffing its .env against the new parameters), and more built-in apps.

## Phase 19e: Configuration as a file, scheduled actions, bulk stacks, signed webhooks (done)

- **Configuration export and import (`kvmedge/configfile.py`):**
  - **`GET /api/config/export[?hashes=1]`** downloads `kvm-edge-config/1` JSON of the saved configuration. Website `basicAuth` hashes are replaced with a marker unless asked for. The export is audited as `config.export`, recording whether hashes were included.
  - **`POST /api/config/import/check`** upgrades, restores left-out hashes from this host (same route id and user, otherwise refused), validates, and returns the change lines. **`POST /api/config/import`** does the same and commits the next revision, with the same account, lockout and firewall refusals as `PUT /api/config` (now `save_refusal`). It's audited as `config.import`. Nothing is applied.
  - Secrets outside the configuration stay with `kvm-edge export`.
- **Typed templates:** the app catalog's typed parameters (15g).
- **Scheduled actions (`kvmedge/schedules.py`, run by the web UI):**
  - **What can be scheduled:** VM start, shutdown or reboot, and stack up, stop, restart or update, on chosen weekdays at HH:MM local time. Only those fixed actions: there are no hooks or commands.
  - **Running:** checks every 30 s. A schedule runs once per due time, never before it was saved or changed (`since`). A due time missed by more than 15 minutes is marked missed, not run.
  - **As the schedule:** runs go through the agent with a `schedule` actor (agent-side checks and audit), and are also audited in the UI log as `schedule.run`.
  - **Routes:** `GET/POST /api/schedules` and `POST /api/schedules/run` (Run now).
  - **Alerts:** failed and missed runs are alerts (`schedule:ID`) that resolve when it runs again.
- **Bulk operations:** **Several stacks** (one action for the stacks ticked, each its own job), beside the existing Several VMs.
- **Signed webhooks:**
  - **Turning it on:** `signed` makes a 32-byte secret in the agent's backup settings, returned once as `signingSecret` and never in the state (`signed: true` only). `newSecret` replaces it.
  - **Headers:** messages carry `X-KVM-Edge-Timestamp` and `X-KVM-Edge-Signature: sha256=HMAC(secret, "TS." + body)`.
  - **Self-backups:** without `--secrets`, they leave it out with the webhook.
- **Tests:**
  - schedule checks, timing, missed runs, changes, failures and alerts;
  - export redaction and hash keeping or refusal;
  - signatures, and the secret's life cycle;
  - the app routes with their audit;
  - a browser test of adding a schedule, Run now starting a VM, and importing a configuration.
- **Left for later:**
  - snapshots on a schedule, with retention;
  - following a scheduled stack job to its end;
  - importing parts of a configuration;
  - bulk actions over the API in one request.

## Phase 19g: Metrics for Prometheus, the API's description (done)

- **`kvmedge/exporter.py`: `GET /metrics`** in Prometheus text format (0.0.4). It covers:
  - usage gauges per object (`kind`, `name` and `key` labels; no sample, no line);
  - VM states and vCPUs;
  - alerts firing, pending and waiting;
  - health checks by status, and maintenance;
  - scheduled actions;
  - the saved, applied and unapplied revisions;
  - `kvm_edge_up` with the release, and `kvm_edge_source_error` for sources that couldn't be read.

  The health checks and the agent's status are cached for 15 s, so scrapes don't add load.
- **`MetricsToken`:** one bearer token for `/metrics` only.
  - **Storage:** a SHA-256 in `metrics-token.json` (0600), compared in constant time.
  - **Life cycle:** made (shown once), replaced or revoked with `POST /api/metrics/token`, audited as `metrics.token`.
  - **The gate:** `begin()` lets it through for `GET /metrics` alone. Everything else still needs a session.
- **`kvmedge/openapi.py`:** an OpenAPI 3.1 description built from app.py's route tables.
  - **Writes:** each path's fields and JSON types from `FIELD_TYPES` and the defaults, its audit action, and whether it needs a preview. Handlers' docstrings describe the routes that take free-form bodies.
  - **Reads:** an explicit `GET_ROUTES` table.
  - **Shared parts:** error responses, and the cookie and bearer security schemes.
  - **Where it's served:** `GET /api/openapi.json` and `app.py --openapi`, with the copy committed as `docs/openapi.json`.
  - **Drift checks:** tests check that every GET literal in `do_GET`, every VM ending, every POST table and `Handler.post`'s paths are described, that `$ref`s resolve, and that the committed copy is current.
- **`docs/API.md`:**
  - reaching the API through the tunnel, signing in, and the `Origin` and preview rules;
  - curl and Python standard-library clients;
  - a Prometheus scrape configuration and Grafana queries.
- **UI:** Metrics for Prometheus on Host → Usage, with Make a token (shown once), Make a new token and Revoke.
- **Left for later:** typed response schemas, per-user API tokens (19d, after 19c's roles), and counters with Prometheus' `_total` semantics.

## Phase 17c: The host's bridges, VLANs and bonds through netplan, with a timed rollback (done)

- **`kvmedge/hostnet.py` (in the agent):**
  - **Facts:** interfaces from `ip -j -d link` and `addr` (physical when `/sys/class/net/X/device` exists), default routes, and which netplan files name each interface (a key search; netplan isn't parsed).
  - **Ownership:** KVM Edge's own `/etc/netplan/90-kvm-edge.yaml` is written from a JSON description kept in its first line.
  - **`check_spec`:**
    - names (15 characters) that don't collide with interfaces KVM Edge doesn't own;
    - members that exist, are used once, and have no addresses of their own;
    - an interface named in another file only when taken over;
    - bond modes and VLAN IDs;
    - addresses with prefixes, gateways inside a fixed address's network, and one gateway per family;
    - a bridge used by a bridged network is never removed.
  - **Taking over:** `netplan set ethernets.NAME=null` removes the interface from the file that had it. KVM Edge's file then matches it by MAC with `set-name`.
  - **Apply:**
    1. snapshot every file, into state and `netplan-backups/`;
    2. write the file (0600) and run `netplan generate`; if that fails, put the files back, and nothing changed;
    3. run `netplan apply` and delete removed devices;
    4. a 30 s health watch (a default route if there was one, the fixed addresses, an IPv4 lease for DHCP) rolls back at once on failure;
    5. a confirm timer (30–600 s, 120 by default) rolls back if it isn't kept.
  - **Recovery:** agent start rolls back an unconfirmed change. A rollback puts the files back, deletes the devices it made and runs `netplan apply`, audited when the agent decides it.
  - **Agent commands:** `host-network`, `host-network-preview`, `-apply`, `-confirm` and `-rollback`.
- **systemd:** the agent's unit has `ReadWritePaths=-/etc/netplan`, since `ProtectSystem=full` makes /etc read-only otherwise.
- **App:**
  - `GET /api/host/network`;
  - `POST /api/host/network/preview|apply|confirm|rollback`, with apply, confirm and rollback audited.
- **UI: Host → Bridges and VLANs:**
  - **Lists:** interfaces, what sets each up, and the default route.
  - **Editing:** KVM Edge's bridges, VLANs and bonds are edited as a draft. Choosing an interface set up elsewhere takes it over and brings its addressing (DHCP, or fixed with the gateway). A bridge keeps the first interface's MAC by default.
  - **Applying:** Review and apply shows the changes, warnings about addresses that go away, and the file.
  - **While a change waits:** a countdown with Keep it and Roll back now, polled every 2 s, and the last result.
- **Tests:**
  - **Unit:** facts; spec refusals; taking over and rendering; apply, check and confirm; an immediate rollback when the route is lost; time-out and restart rollbacks; a refused generate; confirming waits for the check; the preview's warnings.
  - **Browser:** a bridge over a DHCP interface applied and kept, then a VLAN rolled back by hand.
- **Not covered:** NetworkManager and ifupdown hosts (the README's manual steps stay), Wi-Fi, routes other than the default, and giving an interface back to the file it came from (it stays in KVM Edge's file).

## Phase 16c: The host's disks and partitions, given to a VM (done)

- **`kvmedge/passthrough.py`:** checks against the hardware inventory (16a), which follows mounts, swap and the LVM, RAID and dm-crypt volumes built on a device, and every VM's saved and running definitions.
  - **Refused:**
    - what the host uses, giving its main reason (the root filesystem before swap);
    - what another VM has, counting the disk under a partition and the partitions of a disk, even read-only;
    - anything, when libvirt doesn't list the VMs;
    - disc drives;
    - a device with no `/dev/disk/by-id` or by-path name.
  - **Warned:** existing file systems, and LVM, RAID, LUKS, ZFS and bcache signatures that nothing uses yet.
  - **`disk_choices`:** every disk and partition, with why each can't be given.
- **`Machines.host_disk_attach`:** `attach-disk` by the stable name, as a block device, raw, `cache=none`, `io=native`, virtio, with the drive's serial (whole disks only), and read-only if asked. The agent holds a lock across the check and the attach.
  - **Detach:** says a host device is left as it is.
  - **Delete:** already refused anything that isn't a pool's volume.
- **Backups:** a device node that isn't a pool's volume is left out, with a note. A restore over the VM refuses when a disk in the backup is now a host disk.
- **API:**
  - agent: `vm-host-disk` (uuid, device, readOnly) and `vm-host-disk-choices`;
  - app: `POST /api/vms/<uuid>/host-disk` (audited `vm.host-disk`) and `GET /api/vms/<uuid>/host-disks`.
- **UI:**
  - **Add host disk** on the VM's Hardware tab: free devices to choose, the others disabled with the reason, warnings, and a read-only option.
  - Host disks show as **Host disk**, without Grow or Move.
- **Tests:** refusals over the fake host (root disk, /boot, LVM, a mounted USB disk, a VM's NVMe drive and its partition, a partition given to another VM, libvirt not answering, paths that aren't the host's disks); the attach flags; detach; delete; backups and restore; a browser test.

## Phase 16d: USB devices, given to a VM (done)

- **`passthrough.check_usb` and `usb_choices`**, against the hardware inventory:
  - **Refused:**
    - hubs, and devices behind something the host needs, such as a USB disk it has mounted;
    - devices another VM has;
    - anything, when libvirt doesn't list the VMs;
    - devices with no IDs.
  - **Two alike:** when two devices with the same IDs are plugged in, matching by ID is refused. They must be matched by port.
- **XML:** `<hostdev type='usb' managed='yes'>`, with `startupPolicy='optional'` so the VM starts while the device is unplugged. It matches the vendor and product IDs, plus the bus and device numbers when matched by port.
  - **Adding:** with `attach-device`, live when the VM runs, and always saved.
- **`Machines.hostdev(uuid, action, key)`:**
  - **remove:** any host device.
  - **reconnect:** a running VM's USB device after it was unplugged; detach live if it can, then attach live.
  - **Keys:** devices are named by the key `vms.describe_device` gives: `hostdev:usb:VVVV:PPPP[:BUS.DEV]`.
- **The VM page:** says whether each USB device is plugged in now, reading `/sys/bus/usb/devices`, which anyone can read.
- **API:**
  - agent: `vm-host-usb` (uuid, device, byPort), `vm-host-usb-choices` and `vm-hostdev` (uuid, action, key);
  - app: `POST /api/vms/<uuid>/host-usb` and `/hostdev`, both audited, and `GET /api/vms/<uuid>/host-usb`.
- **UI:**
  - **Add USB device:** an option to match only in the current port, which changes which devices can be chosen as it's ticked.
  - **Device rows:** Reconnect (running VMs) and Remove.
- **Tests:** IDs or port; hubs; the host's USB disk; another VM's device; libvirt not answering; two alike; attach, reconnect and remove; a browser test with two identical keyboards.
- **Not covered:** reattaching by itself when a device is plugged in again. That needs a udev rule calling the agent; Reconnect does it by hand.

## Phase 16e: PCI devices, given to a VM through VFIO (done)

- **`passthrough.check_pci`, `pci_choices` and `pci_warnings`**, against the hardware inventory:
  - **Groups:** a device goes with every other device in its IOMMU group, bridges aside.
  - **Refused:**
    - **The IOMMU is off:** the reply carries the inventory's hint for turning it on.
    - **libvirt doesn't list the VMs.**
    - **Bridges.**
    - **No IOMMU group.**
    - **The host needs it, or a group member:** the boot display, the controllers of its disks, the interface carrying the default route.
    - **It controls something a VM has:** a disk, interface or USB device behind it. Found from their sysfs paths, so a VM's NVMe disk keeps its controller.
    - **Another VM has it, or a group member.**
  - **Warned:** devices on a host driver now (libvirt moves them to vfio-pci when the VM starts), interfaces that are up, and GPUs.
- **`Machines.host_pci_attach`:** a managed `<hostdev type='pci'>` for each group member, with `attach-device --config`, never live. If one fails, those already added are taken off.
  - **Removing:** `Machines.hostdev` removes one together with its group peers (`pci_group_keys`), from the saved definition. A running VM keeps them until it stops.
- **Recovery:** `host-pci-reattach` runs `virsh nodedev-reattach` for a device on vfio-pci that no running VM has. The README has the recovery steps.
- **API:**
  - agent: `vm-host-pci` (uuid, device), `vm-host-pci-choices` and `host-pci-reattach` (device);
  - app: `POST /api/vms/<uuid>/host-pci`, `GET /api/vms/<uuid>/host-pci` and `POST /api/hardware/pci-reattach`, audited.
- **UI:** Add PCI device on the VM's Hardware tab, and Give back to the host on vfio-pci rows of the Host page's Hardware tab.
- **Tests:** a GPU with its audio; the boot display and the audio in its group; the controllers of the root disk and of the management interface; a bridge; another VM's NIC; the NVMe controller of a VM's disk; no IOMMU; libvirt not answering; reattach; saving for the next start and removing the group; a browser test.
- **Not covered:**
  - **SR-IOV virtual functions:** their creation and assignment aren't handled; they show as ordinary devices.
  - **ROM files and vendor quirks.**
  - **Binding devices to vfio-pci at boot.**

## Phase 16f: Devices, GPUs and privileges for containers, sharing ownership with VMs (done)

- **`kvmedge/containerdevices.py`:**
  - **`check_devices`:**
    - **Kinds:** character devices of known kinds only. Paths are resolved through links, so `/dev/serial/by-id/…` gives `/dev/ttyUSB0` inside.
    - **Ownership:** each device is followed through its `/sys/class` entry (or, for raw USB, its bus and number) to the USB device and PCI devices behind it. It's refused when a VM has them, or when the host needs the USB device.
    - **Permissions:** `r` or `rw`, never `m`.
    - **Disks:** refused.
  - **`check_gpus`:** NVIDIA device requests (`all` or a count), only when `docker info` lists the `nvidia` runtime.
  - **`check_privileges` and `elevations`:** capabilities from a fixed list, and privileged mode, each accepted by key (`cap:NAME`, `privileged`) through `Elevated`, a kind of `Exposed`.
  - **`container_users`:** what containers were given, by sysfs path or `nvidia`. The agent adds it to the inventory for VM passthrough, so USB and PCI checks refuse what a container has.
  - **`spec_fields`:** a container's devices, GPUs, capabilities and privileged mode, read back into its spec. Edit, recreate and clone keep them; what can't be carried is still "lost".
- **Container specs:** gain `devices`, `gpus`, `capAdd` and `privileged`. `build` reads the hardware only when devices or GPUs are given. The agent holds the passthrough lock across creating and recreating, as it does for VMs.
- **UI:** a **Devices and privileges** section in the container dialog. The acceptance box for privileges says what they give.
- **Tests:**
  - **Unit:** free devices; a VM's USB stick (by its stable name too); a VM's GPU; raw USB devices; the host's USB disk; disks; paths outside /dev; duplicates; VMs refused what containers have; the NVIDIA runtime; capabilities; reading a spec back.
  - **Browser:** a container refused a VM's serial port, then given another read-only with `NET_ADMIN`, once accepted.
- **For 19c:** privileged mode and capabilities are marked `kind: "privilege"`, for roles to keep to admins.
- **Not covered:**
  - CDI device names;
  - choosing particular NVIDIA GPUs by ID;
  - devices in Compose stacks, whose files say what they need.

## Phase 19c: Several accounts, with roles (done)

- **`kvmedge/auth.py`:**
  - **`Accounts`:** `auth.json` holds `{"version": 2, "users": [...], "invites": [...]}`.
    - **Migration:** a file from before, with one account at the top level, reads as that account, as owner. It's written in the new shape on the next change.
    - **Sign-in:** a wrong username costs as much time as a wrong password.
    - **Invitations:** an owner names the account and its role and gets a link that works once, for 72 hours. Only its hash is kept. The invited person sets the password and authenticator; the account exists only once a code works, so every account has two-factor sign-in.
    - **Owners:** there's always one. The last owner can't be removed, demoted, or delete their account while others remain.
  - **`Sessions`:** each one records its account. Changing a password or authenticator signs out only that account's other browsers. A role change or removal signs that account out everywhere.
- **`kvmedge/roles.py`:** roles are owner, admin, operator, backup operator and viewer.
  - **The table:** each route is named the way the audit log names it, and listed under the lowest role that may use it. A route that isn't listed is for admins, so a new route starts closed.
  - **Operators:** VM power, consoles, boot once and taking snapshots, plus container and stack start, stop and restart. Each action is checked: an operator can restart a container but not remove it.
  - **Backup operators:** taking, checking and cancelling backups. Restores make or replace VMs and stacks, so they stay with admins.
  - **Viewers:** the GETs the pages show, and POSTs that only read and say nothing secret.
  - **Admins only:** Compose, changing VMs' definitions and devices, image builds, container shells, revealed environment values, exports, the audit log, the deployment plan, and the metrics token.
- **`app.py`:**
  - **Checking:** `begin` checks every GET, PUT and DELETE; `post` checks POSTs once their body is read, since some depend on the action. A removed account's session gets 401.
  - **Secrets:** websites' password hashes are left out of `/api/config` for those who aren't admins, as an export leaves them out.
  - **Routes:** `/api/users` and `/api/users/invite|withdraw|role|remove` (owners, audited), and `/api/invite/check|begin|accept` (open, throttled).
- **`kvm-edge check`** reads both shapes of `auth.json`.
- **UI:**
  - **Account page:** shows the account's role. Owners get a **People** section to invite, change roles, remove accounts and withdraw invitations.
  - **Invitations:** the link opens a page that makes the account.
  - **Other roles:** a note at the top of every page says what the role can do. The audit log and deployments are hidden. Refused changes show the server's message.
- **Tests:**
  - **Unit:** the role table against every route; each role's allowed and refused requests through the server; hashes kept from viewers; role changes and removal signing out; always an owner; invitations' checks, expiry and withdrawal; migrating the old file.
  - **Browser:** an owner invites a viewer, who sets up their own account in another browser and is refused a VM start, then is made an operator, signs in again and starts it.
- **Not covered:**
  - **Scoped project roles:** a role over some VMs or stacks only.
  - **Cancelling tasks:** operators and backup operators can cancel any task, not only their own.
  - **Hidden controls:** buttons for changes a role can't make are still shown, and refused when used.

## Phase 19d: API tokens, limited to some VMs and stacks, and more audit filters (done)

- **`kvmedge/apitokens.py`:** tokens look like `kvme_<id>_<secret>` and are kept in `api-tokens.json` (mode 0600).
  - **Stored:** only a SHA-256 of the secret, which has 256 random bits, so a fast hash is enough.
  - **Each token has:** a name, a role (admin, operator, backup operator or viewer, never owner), an optional limit to some VMs (by UUID) and stacks (by name), and an optional expiry of 1 to 3650 days.
  - **Rotating:** gives a new secret. The old one can keep working for up to 7 days.
  - **Revoking:** removes the token.
  - **Last use:** when and from where it was last used, saved at most once a minute unless the address changes.
- **`kvmedge/roles.py`:**
  - **`in_scope`:** a limited token may make requests about its own VMs (`/api/vms/<uuid>/…`, power-many, backups) and stacks (stack routes, stack backups). It may also read `GET /api/vms` and `GET /api/docker`. Anything else is refused.
  - **`scoped_reply`:** filters every reply to a limited token to its VMs, and its stacks and their containers. That covers the Docker state changes reply with. Images, networks, volumes and registries are left out.
- **`app.py`:**
  - **Checking:** `Authorization: Bearer` is checked in `begin`, once accounts exist. Wrong tokens are throttled like passwords.
  - **What a token is:** it acts with its role and limits. It can't use the account pages or manage accounts and tokens.
  - **Origin:** token writes don't need an `Origin` header.
  - **Records:** console tickets belong to the token. The audit actor is `{"kind": "token", "name", "session": <token id>}`.
  - **Routes:** `GET /api/tokens` and `POST /api/tokens`, `/api/tokens/rotate` and `/api/tokens/revoke` (owners, audited, never the secret). `--reset-sign-in` removes the tokens too.
- **Audit log:** new filters, `action` (a family such as `vm`, or one action such as `vm.power`) and `resource` (a type, ID or name, whole). They're in the filter form, and exports take them as well.
- **UI:**
  - **API tokens section:** for owners, under Remote access. Make a token with a role, expiry and optional limits, shown once with a curl example. Rotate it with a choice of grace period, or revoke it.
  - **Audit log:** tokens are named as such.
- **Tests:**
  - **Unit:** the file and its hashing, expiry, rotation grace, revocation and validation; scope decisions and reply filtering. Through the server: role checks for tokens, no Origin needed, audit records and filters, wrong and revoked tokens throttled, a limited token's lists and refusals, the reset.
  - **Browser:** an owner makes a token limited to one VM, a script sees only that VM, then the token is rotated with no grace and revoked.
- **Not covered:**
  - limiting a token to single containers, outside stacks;
  - limiting a token to an address range;
  - per-resource limits for accounts (only tokens have them).

## Phase 19f: Sign-in through an OpenID Connect provider (done)

Decided with the user: OIDC only, not LDAP. KVM Edge's own authenticator code is still asked for. Owners invite each person and choose their role; people link the provider to their own account, and identities no account is linked to are refused.

- **`kvmedge/oidc.py`, standard library only:**
  - **Settings:** checked against the provider's discovery document. The issuer must match, and the endpoints must use HTTPS, or HTTP to this host. They're kept in `oidc.json` (mode 0600), and the client secret is never sent back.
  - **The flow:** authorization code with PKCE (S256), a nonce, and a state bound to the browser by a `SameSite=Lax` cookie scoped to `/api/oidc`. Pending sign-ins last 10 minutes and are used once.
  - **The token request:** to the token endpoint, with `client_secret_basic` (or `client_secret_post`, or none for a public client). Redirects aren't followed, and answers are capped at 1 MiB.
  - **The ID token:** its signature is checked even though it came straight from the token endpoint. That's RS256/384/512 against the provider's JWKS (RSA keys of 2048 bits or more, and the keys are fetched again once for an unknown `kid`), or HS256 with the client secret. Other algorithms are refused. Then `iss`, `aud` (and `azp` with several audiences), `exp` and `iat` (2 minutes' leeway), `nonce` and `sub`.
- **`kvmedge/auth.py`:** accounts can link one provider identity (`issuer`, `subject`, `display`). An identity links to one account only.
- **`app.py`:**
  - **Owner routes:** `GET/POST /api/oidc` and `/api/oidc/remove`, and `/api/users/oidc-unlink`.
  - **Everyone's routes:** `POST /api/oidc/start` (`signin`, or `link` for the signed-in account) and `/api/account/oidc/unlink`.
  - **The callback:** `GET /api/oidc/callback` signs in to the code stage, or links, then redirects to `/?oidc=<code>`. The page explains the code, and arbitrary text never travels in the URL.
  - **Records:** failures are throttled like passwords, and every outcome is audited as `session.provider` with what was tried.
- **Self-backup:** exports keep `api-tokens.json` and `oidc.json` as secrets, with the accounts.
- **UI:**
  - **Sign-in page:** **Sign in with …**.
  - **Remote access:** each person can link and unlink. Owners get a **Sign-in provider** section, with the redirect URIs to register, and can unlink people under People.
- **Tests:**
  - **The fake provider:** `tests/fakeoidc.py` serves discovery, JWKS, an authorize step and a token endpoint that checks PKCE and client authentication. It signs with an RSA-2048 key made in pure Python.
  - **Unit:** settings checks; each way an ID token can be wrong (issuer, audience, azp, expiry, iat, nonce, subject, `alg: none`, an unknown key, a forged payload); linking then signing in and the code; unknown identities refused; the browser binding and single use; cancelling; one identity per account; unlinking; removal.
  - **Browser:** an owner sets up the provider, links, signs out, signs in with it and the code, then a stranger the provider knows is refused.
- **Not covered:**
  - ES256 and EdDSA signatures;
  - mapping provider groups to roles (declined);
  - signing in with the provider alone, without KVM Edge's code (declined);
  - LDAP (declined).
