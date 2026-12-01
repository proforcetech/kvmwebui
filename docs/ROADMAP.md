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

## Phase 3: Network types

NAT (the current behaviour) first, then isolated and bridged to the LAN. Routed comes later, with the upstream static route shown in the UI.

## Phase 4: Live status and remote access

- Per-VM and per-rule health, drift detection against the applied revision, and certificate status.
- Opt-in LAN or public access served through Caddy, with sign-in and TOTP two-factor authentication, strongly encouraged in the UI and docs. This needs wider `Host` and `Origin` checks in `app.py`.

## Phase 5: Extras

Per-route options (HTTPS upstreams, `www` redirects, basic auth), hairpin NAT, multiple networks, and IPv6.
