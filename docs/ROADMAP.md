# KVM Edge roadmap

The goal is the most user-friendly way to manage a KVM host's guest networking, with port forwarding and a shared reverse proxy, while downloading, exporting, and uploading as few configuration files as possible.

## Decisions

- **Apply changes directly.** A small root agent will apply configuration on the host, so routine changes need no exported files. The export bundle stays available as an advanced fallback.
- **Python standard library only.** No pip dependencies, so installation stays a checkout or a package.
- **SSH tunnel first.** Documentation recommends the SSH tunnel as the normal way to reach the UI, because it exposes no port. LAN or public access will be an opt-in mode that supports two-factor sign-in (TOTP), and the docs strongly encourage enabling it.
- **Network types:** NAT, isolated, and bridged first; routed later. Adopting an existing libvirt NAT network comes after that, because libvirt's own firewall rules complicate it.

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

## Phase 2: Apply agent and installer

- `kvm-edge-agent` runs as root under systemd on the Unix socket `/run/kvm-edge/agent.sock`, restricted by group, with a fixed command set: `discover`, `status`, `plan`, `apply <revision>`, `confirm`, `rollback`.
- The agent reads and validates the saved configuration itself and never trusts payloads from the UI.
- It applies the least disruptive change. A reservation change uses `virsh net-update … ip-dhcp-host --live --config`. Only subnet, bridge, or type changes restart the network, and the UI warns first, naming the running VMs affected.
- A confirm-or-roll-back timer restores the previous revision unless the UI confirms within 60 seconds.
- Caddy coexists with existing sites: one `import /etc/kvm-edge/caddy/*.caddy` line, with a per-site `bind` instead of the global `default_bind`.
- `kvm-edge-firewall.service` reloads the table, ordered `After=nftables.service`, `PartOf=nftables.service`, `Before=libvirtd.service`.
- `install.sh`, later a `.deb`, sets up the packages, `ip_forward`, the units, the Caddy import, and the service user.
- The Deployments page becomes "Pending changes", with Apply and Roll back.

## Phase 3: Network types

NAT (the current behaviour) first, then isolated and bridged to the LAN. Routed comes later, with the upstream static route shown in the UI.

## Phase 4: Live status and remote access

- Per-VM and per-rule health, drift detection against the applied revision, and certificate status.
- Opt-in LAN or public access served through Caddy, with sign-in and TOTP two-factor authentication, strongly encouraged in the UI and docs. This needs wider `Host` and `Origin` checks in `app.py`.

## Phase 5: Extras

Per-route options (HTTPS upstreams, `www` redirects, basic auth), hairpin NAT, multiple networks, and IPv6.
