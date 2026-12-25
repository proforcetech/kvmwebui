# KVM Edge — Feature Expansion Roadmap

**Status:** Proposed for discussion; not an implementation commitment  
**Baseline:** KVM Edge `VERSION` 1.0.0, main commit `a673a0344a5cf307ea3cb0c5a5c315a1b8496d80`  
**Scope:** Continue the completed Phases 0–11 in [ROADMAP.md](ROADMAP.md). This document describes new work, not a replacement for that history.

## 1. Product direction

Evolve KVM Edge from an excellent edge networking and VM tool into a lightweight, self-hosted infrastructure control plane for Linux servers running KVM/QEMU/libvirt and Docker Engine/Compose. The product should offer one UI for workloads, storage, networks, services, hardware, recovery and administration.

The primary release target remains a **single Linux host**. Multi-host management is a later, separately gated capability; it must not make local installations depend on an external controller.

### Goals

- Manage an existing VM or container without needing the CLI for common operations.
- Offer full device/media management, with explicit *live*, *next boot*, and *requires shutdown* states.
- Make standalone Docker containers and Compose applications first-class resources.
- Keep networking, Caddy, certificates, DNS, firewall and exposure integrated across workloads.
- Make destructive operations predictably safe, previewed and auditable.
- Keep installations lightweight, support upgrades in place and preserve workloads created outside KVM Edge.
- Provide clear, reusable APIs and task progress for future automation and multi-host support.

### Non-goals for the next major feature cycle

- Replatforming the app to a new language or frontend framework.
- Creating a general unrestricted root shell, raw Docker API proxy or unrestricted libvirt XML upload.
- Automatic cluster HA, Kubernetes, Ceph orchestration or distributed storage before the single-host foundation is stable.
- Automatically adopting, deleting or rewriting third-party libvirt networks, Docker stacks, Caddy sites, host disks or firewall rules.
- Supporting every hypervisor, CPU architecture or Docker-compatible engine immediately.

## 2. Baseline and gap analysis

This is a source/documentation review, not a live integration test or security audit. The existing roadmap marks Phases 0–11 complete; preserve their behavior and regression tests.

| Area | Existing baseline | Main expansion gap |
| --- | --- | --- |
| VMs | Create from ISO/cloud image, power, rename, vCPU/RAM/autostart, discover unmanaged domains | Clone/import/export, templates, CPU topology, boot/firmware, device editing, guest agent |
| Console | VNC and serial browser consoles, single-use tickets and session-bound WebSockets | Clipboard, special keys, pop-out, layout/resize, optional SPICE strategy |
| VM disks/media | Add/attach/detach/grow disk; insert/eject ISO; create CD-ROM; live/config fallback | Bus/model/cache options, media library UX, physical drives, disk conversion/migration |
| Storage | Directory/NFS pools; RAW/QCOW2 volumes; verified downloads/uploads | More pool types, disk inventory/SMART, allocation, import formats and safe physical resources |
| Networking | NAT/isolated/routed/bridged, IPv4/IPv6, reservations, forwards, nftables, Caddy | NIC settings, host VLAN/bond/bridge workflows, unified conflict/topology views |
| Hardware | VM profiles and creation defaults, TPM where supported | Advanced controllers, PCI/USB/GPU/VFIO/SR-IOV, ownership tracking |
| VM recovery | Internal/external snapshots, encrypted full/incremental backup, schedules, alerts, several destinations, replace/clone restore | Snapshot trees, verification, inventory, application-consistency indicators |
| Docker | Engine API discovery, lifecycle actions, logs, shells, image pull/remove, prune, resource usage | Standalone container create/recreate, full inspection, networks, volumes, build/registry |
| Compose | Validated managed stacks, .env, lifecycle/update, job output; unmanaged discovery | Safer stack deletion, revisions/diff/rollback, adoption, Git, templates |
| Container exposure | Caddy upstream on host loopback, warning about Docker-published ports | Enforceable exposure policy and network/firewall coexistence |
| Auth | Local account, mandatory TOTP, recovery codes, rate limit, session-bound consoles | Multi-user/resource permissions, API tokens, structured audit, safe defaults |
| Host operations | Discovery, status, installer/update lifecycle and guarded apply/rollback | Inventory, unified tasks, maintenance, performance history, remote management |

### Source map

- Web API/routing/session handling: [app.py](../app.py); [kvmedge/auth.py](../kvmedge/auth.py).
- Privileged command dispatch and apply transaction: [kvmedge/agent.py](../kvmedge/agent.py), [kvmedge/applier.py](../kvmedge/applier.py).
- VM inventory/actions/provisioning: [kvmedge/vms.py](../kvmedge/vms.py), [kvmedge/machines.py](../kvmedge/machines.py), [kvmedge/newvm.py](../kvmedge/newvm.py), [kvmedge/cloudinit.py](../kvmedge/cloudinit.py).
- Console transport: [kvmedge/console.py](../kvmedge/console.py), [kvmedge/tickets.py](../kvmedge/tickets.py), [kvmedge/websocket.py](../kvmedge/websocket.py), [static/console.js](../static/console.js), [static/terminal.js](../static/terminal.js).
- Storage: [kvmedge/storage.py](../kvmedge/storage.py), [kvmedge/volumes.py](../kvmedge/volumes.py).
- Docker/Compose: [kvmedge/docker.py](../kvmedge/docker.py), [kvmedge/stacks.py](../kvmedge/stacks.py), [static/containers.js](../static/containers.js).
- Networking/edge: [kvmedge/model.py](../kvmedge/model.py), [kvmedge/discovery.py](../kvmedge/discovery.py), [kvmedge/firewall.py](../kvmedge/firewall.py), [kvmedge/renderers.py](../kvmedge/renderers.py), Caddy/DNS/health modules.
- Recovery: [kvmedge/backups.py](../kvmedge/backups.py), [kvmedge/destinations.py](../kvmedge/destinations.py), [kvmedge/snapshots.py](../kvmedge/snapshots.py), [kvmedge/alerts.py](../kvmedge/alerts.py).
- Frontend integration: [static/app.js](../static/app.js), [static/api.js](../static/api.js), [static/vms.js](../static/vms.js), [static/storage.js](../static/storage.js).
- Install/upgrade: [install.sh](../install.sh), [deploy/systemd](../deploy/systemd), [kvmedge/updater.py](../kvmedge/updater.py), [RELEASING.md](RELEASING.md).

Read the relevant tests before changing an existing command or contract.

## 3. Architecture and cross-cutting design

### Preserve the current trust boundary

The UI process remains unprivileged. The root agent owns Docker Engine, privileged libvirt operations, host configuration and backup credentials. Extend its command allowlist with typed arguments, server-side capability checks and validated identifiers; never pass arbitrary commands, paths, HTTP methods or XML through to root. Keep root-owned state separate from UI-owned state.

Treat unrestricted Docker create, Compose, privileged containers, host bind mounts and broad VM device passthrough as effectively root-administrator operations. Do **not** label a role as a restricted operator if it can create such configurations. A delegated deployer, if offered, must use enforced restricted templates/policies, with no escape to raw unrestricted Compose.

Retain SSH-tunnel-first/loopback-only management and optional Caddy-backed remote access. All HTTP and WebSocket access shares authentication, origin validation, authorization and resource-bound expiring tickets. Retain current unauthenticated local-tunnel mode only as an explicitly documented trusted local admin mode; once accounts are configured, require sign-in everywhere. API tokens must be scoped, revocable, hashed at rest, distinguish machine access from browser sessions, and not grant console access by default.

### Common resource model, not a new hypervisor

- Identity: host ID (local by default), resource type, stable native ID, optional project/tags, display name and ownership flags.
- Inventory: live observed state, configured/persistent state, desired change, last observation time, capability flags and dependency references.
- Libvirt and Docker remain the sources of truth for their resources. Existing KVM Edge configuration/revision files remain authoritative for managed networks, firewall and websites. Do not duplicate entire domain/container state as a competing source of truth.
- Adoption is explicit and does not silently overwrite externally managed workloads. Show configuration drift, but avoid automatically reconciling unmanaged objects.
- Each action has validation, permission, prerequisites, impact preview, result and audit event. For dangerous operations, use a short-lived confirmation bound to the target and intended diff; immediately recheck observed state before execution.
- For VM edits, distinguish applied-live, saved-for-next-boot, requires-shutdown and unsupported. Avoid silent partial success: report which config/live operation succeeded and the recovery path.
- For container edits, distinguish mutable changes from recreation. Preview changes, lost/replaced container IDs, mounts and published ports. Preserve named data by default and account for prior image digest.
- Retain current transactional revision apply/rollback for edge networking. Use that mechanism, or a deliberately equivalent timed rollback, for lockout-prone host networking. Other actions use per-resource locks and explicit compensating operations; not every destructive operation is reversible.

### Unified tasks, events, and audit

Introduce a shared job abstraction in `kvmedge/jobs.py` (proposed) with ID, type, host/resource references, submitted-by identity, timestamps, state, phase, progress, bounded output, warnings, cancellation capability and result/error. States: queued, running, waiting-for-confirmation, succeeded, failed, cancelled, interrupted. Cancellation is cooperative; never claim safe cancellation of a non-interruptible merge or commit.

Adapt existing storage, Docker pull/stack and backup jobs rather than rewriting them wholesale. Persist lightweight metadata/history atomically (SQLite via stdlib is a candidate, evaluated against existing JSON storage), not raw secret-bearing environment/Compose output. Resource locking prevents conflicting backup, disk resize, snapshots, delete, migrations and stack recreation. Recover/reconcile interrupted jobs and partial files on restart. Expose active jobs to update/stop/restart safeguards.

Proposed API patterns, illustrative rather than existing routes:

- `GET /api/capabilities`, `GET /api/jobs`, `GET /api/jobs/<id>`, `POST /api/jobs/<id>/cancel`.
- `GET /api/vms/<uuid>/devices`, `POST /api/vms/<uuid>/devices/<type>/<action>`.
- `GET /api/docker/containers/<id>`, separate validated lifecycle/config/recreate operations.
- `GET /api/docker/networks`, `GET /api/docker/volumes`, image/registry/build endpoints.
- `GET /api/audit`, `GET /api/metrics` plus exports/pagination.
- Reuse existing endpoints where possible. Version new public automation contracts before exposing them, with consistent errors, capability flags, job IDs, pagination and idempotency keys for retryable mutations. Do not expose internal agent protocol as a public API.

### UI principles

Extend existing hash navigation and JS modules. Split the growing `static/app.js` by domain gradually; avoid a frontend rewrite. Keep shared forms, confirmation dialogs, progress, tables, responsive layouts and device selectors reusable. Never redraw over a focused editor or reset a connected console on polling.

Suggested navigation:

- Overview — resource status, jobs, alerts, attention and capacity.
- Virtualization — VMs, templates, snapshots, virtual media.
- Containers — containers, applications/stacks, images, registries, networks, volumes, catalog.
- Infrastructure — host, hardware, storage, networks, IP/DNS, firewall, port forwards, websites and certificates.
- Protection — backups, recovery, history, alerts.
- Administration — task center, users/permissions, audit, API tokens, settings and updates.

Use detailed tabs for VMs (Overview, Console, Hardware, Network, Storage, Snapshots, Backup, Guest, Events) and containers (Overview, Terminal, Logs, Configuration, Storage, Network, Resources, Health, Events). Keep global quick actions, search, status and filters; only show supported controls or explain why not.

## 4. Implementation roadmap

Priorities: P0 = correctness/security/dependency gate; P1 = high-value core use; P2 = advanced; P3 = optional future product scope. Sizes S/M/L/XL are relative effort/risk, not delivery dates. Implement incremental, reviewable PRs; release numbering is proposed later and must not change VERSION merely for planning.

### Phase 12 — Platform foundation and safe operations (P0, L)

| ID | Deliverable | Size |
| --- | --- | --- |
| 12a | Capability discovery (libvirt/QEMU/firmware, storage backend, Docker/Compose/API, device availability, nftables backend, Caddy), feature gating | M |
| 12b | Unified task model, persisted bounded history, cancellation semantics, concurrency guards, recovery; adapt existing background jobs | L |
| 12c | Structured audit events (actor, host, resource, action, outcome, correlation/job ID); redaction; export/filter; explicit local-tunnel actor | M |
| 12d | Common API validation and frontend action/confirmation components, error display, dry-run/impact preview | M |
| 12e | CI regression/integration matrix; threat-model reviews of privileged commands, console tickets, path/SSRF controls, secrets and Docker exposure | L |
| 12f | Migration/upgrade checks, disk space/agent health checks, task-aware maintenance/restarts | M |

Security review targets are not asserted vulnerabilities: untrusted Compose including bind paths, symlink/race protections, DNS resolution and redirect handling for download/Git/registry URLs, archive path traversal, qcow2 backing chains, secret-bearing logs/inspect data, public Docker ports, console WebSocket/ticket revocation and global resource locks.

**Acceptance:** supported features are accurately shown; existing UI works without a local agent where applicable; a task continues when the browser closes; restart can explain/reconcile interrupted work; jobs cannot race unsafe operations; audit logs never record passwords/private keys, unredacted env values or tokens. Existing tests pass.

### Phase 13 — Complete VM control and console UX (P1, L)

| ID | Deliverable | Size |
| --- | --- | --- |
| 13a | VM detail tabs and unified hardware table; add/edit/remove device; pending configuration diff and restart-required indicators | M |
| 13b | Console pop-out, keyboard shortcuts/layout, clipboard when protocol supports it, reconnect, view-only mode, resize/scaling, session limits; assess SPICE client/proxy separately | M |
| 13c | Boot sequence by device, one-time installer boot where supported, BIOS/UEFI/Secure Boot settings, machine type, firmware/NVRAM/TPM lifecycle warnings | L |
| 13d | CPU topology, host-model/passthrough/custom CPU model, vCPU maximum, memory/balloon settings, hotplug, CPU pinning and basic affinity; advanced NUMA/hugepages later | L |
| 13e | Disk editor: supported buses (VirtIO/SCSI/SATA/IDE), format, cache/I/O mode, discard, read-only, boot priority, serial, IOPS limits, attach/detach/grow; separate detach from delete | L |
| 13f | Virtual media library: ISO search/tag/checksum/usage, multiple optical drives, insert/swap/eject, VirtIO driver image workflows, installation boot status | M |
| 13g | NIC editor: model, MAC validation/generation, attach/detach/move, virtual cable/link, rate limits, MTU and VLAN only where supported; preserve reservations and warn about route impacts | L |
| 13h | Guest agent status/IP/OS/host name, guest-assisted shutdown, freeze/thaw status and supported safe guest operations | M |
| 13i | Managed save/resume and autostart/order where supported, improved power operations and bulk actions | M |

**Integration:** extend existing VM reader/action modules, not an arbitrary VM XML endpoint. For advanced options, show read-only sanitized XML and a validated constrained editor; unrestricted XML editing, if ever provided, is an explicitly root-equivalent admin feature with offline validation and backup of prior definition. Preserve unknown XML/namespaces. Check libvirt live/config semantics by actual version and guest state.

**Acceptance:** create a Linux VM and Windows-profile VM, open consoles, mount/swap/eject ISO, add/grow/detach disks, attach/remove/move adapters, inspect active vs persistent configuration, change boot order, verify settings after restart; do not destroy an unrelated storage volume or reset a VM silently. Unsupported operations explain their prerequisites.

### Phase 14 — Docker parity: containers, networks, volumes and images (P1, XL)

| ID | Deliverable | Size |
| --- | --- | --- |
| 14a | Container detail/inspect view: image digest, health, restart policy, command, labels, port/mount/network configuration and resource limits; redact sensitive fields by default | M |
| 14b | Create standalone container wizard: image, name, command, env/env-file, ports, named volumes, bind paths, tmpfs, networks, resource limits, health checks and restart policy | L |
| 14c | Edit/update/recreate/clone/rename; diff, pull/build pin, stop timeout, health verification, previous spec/image rollback when possible; preserve persistent data | L |
| 14d | Web terminal enhancements: shell selection, user/workdir where permitted, resize, reconnect, separate sessions; live logs, stderr/stdout separation, timestamp/tail/search/download and process viewer | L |
| 14e | Docker networks: list/inspect/create/remove, connect/disconnect running container, aliases, static IPs/IPAM, subnet/gateway, bridge/internal/host/none, later macvlan/ipvlan; detect host/libvirt conflicts | L |
| 14f | Docker volumes: list/inspect/create/delete, show attachments and orphan candidates, mount/read-only, usage; safe scoped browse/upload/download later; no arbitrary host filesystem browser | L |
| 14g | Image operations: pull/tag/remove/save/load, digests/architecture/layers/history/usage, updates, selective prune preview, build cache accounting | L |
| 14h | Registry manager: private registry credentials in root-only state, login/test/logout, repository/tag browsing where API supports it, authenticated pull/push, TLS validation and credentials lifecycle | L |
| 14i | Image builder: Dockerfile + bounded uploaded or approved Git context, BuildKit where available, streaming output, resource constraints, cache, optional multi-arch support | L |
| 14j | Docker publication security: default new published ports to loopback for Caddy use; explicit public bindings with warning and preview; accurately discover IPv4/IPv6/wildcard/host-network exposure | L |

Networks and volumes require ownership/dependency checks; external user-created objects are visible and not deleted by implicit cleanup. Docker port publication bypasses parts of the normal host input firewall; design protection using the actual Engine/firewall backend and test coexistence rather than assuming host rules cover published traffic. Handle Docker's iptables user chain and nftables backend separately where available. Avoid editing Docker's generated rules directly or promising containment without tests.

**Acceptance:** deploy a standalone web container from a registry; configure environment, network and named volume; inspect it and open shell/log stream; route it through existing Caddy on a loopback port; recreate to a new image without losing named data; connect/disconnect a second network; preview prune; prevent accidental deletion of in-use data. Unrestricted host mounts/privilege flags remain owner-admin controls.

### Phase 15 — Compose applications, templates and deployments (P1, L)

| ID | Deliverable | Size |
| --- | --- | --- |
| 15a | Dedicated stack page and editor, normalized/redacted Compose config, validation, service dependency map, multi-file/override/profile support | L |
| 15b | Saved Compose + env revisions, change diff, image digest history, rollback/deployment outcome; never store secrets in plaintext revision history | L |
| 15c | Explicit external project adoption (import exact source only when accessible/authorized; verify project name, working directory, labels and mounts). Unmanaged stays read-only except existing permitted lifecycle | L |
| 15d | Remove stack safely: preview named volumes *and* project-relative bind directories; default preserve all data and configs; require separate deletion confirmation; document existing behavior for older installs | M |
| 15e | Deploy from Git URL (credentials, pinned ref/commit, checkout constraints, change preview), manual update first; optional webhook/polling auto-deploy with signature/approval/rollback | L |
| 15f | Per-service actions, scaling where supported, rebuild/pull separately, dependency/health display, deployment history | M |
| 15g | Application catalog: reusable parameterized templates, versioned sources, safe defaults, secret generation and domain/HTTPS setup; export/import templates | L |

**Acceptance:** import/build a three-service application with database storage; revise it without changing data; inspect deployment diff; rollback a failed deployment when prior images/spec remain available; remove the application without deleting persisted data unless explicitly confirmed. Git automation is opt-in and cannot deploy arbitrary untrusted repository changes under a restricted account.

### Phase 16 — Advanced VM devices, storage and hardware ownership (P2, XL)

| ID | Deliverable | Size |
| --- | --- | --- |
| 16a | Host inventory: physical disks/partitions, NICs, USB, PCI vendor/device IDs, IOMMU groups, GPUs, available capabilities, driver and usage | L |
| 16b | More virtual devices: controller types (SCSI/USB), video/audio, RNG, watchdog, TPM, serial/parallel, input, virtiofs and supported shared folders | L |
| 16c | Physical disk/partition attach using stable identities (e.g. by-id), exclusive ownership, mounted/boot/root/swap/RAID/LVM checks, read-only option and explicit detach; no writable dual use | XL |
| 16d | USB passthrough: select host device, persistent match option, conflict detection, unplug/replug reconciliation and hotplug where supported | L |
| 16e | PCI/VFIO passthrough: IOMMU group checks, host-critical device protection, managed binding, persistent assignments and recovery procedure; GPU and SR-IOV only after validation | XL |
| 16f | Container device access, GPUs and runtime integration (e.g., NVIDIA), cgroup restrictions, admin-only privilege controls; share ownership inventory with VMs | L |
| 16g | Pool lifecycle and additional backends: LVM/block, SMB-mounted paths first, iSCSI/ZFS/Ceph separately when support/tests exist; available/allocated/physical vs logical capacity | XL |
| 16h | VM disk import/export/conversion/clone between compatible formats, disk/pool transfer, offline migration first, live block migration only when supported; verify space and backing chains | XL |
| 16i | Physical disk health via optional SMART/NVMe tools; storage utilization alerts; advanced volume snapshots/clone where backend supports them | L |

Never attach a host-owned or mounted block device to a writable VM. Require a verified dependency graph and post-action reconciliation; fail closed if unsure. Never detach the management NIC, host boot disk, active storage controller or graphics device needed by the host. Do not assume arbitrary USB/PCI devices can safely hotplug. Explain IOMMU, driver and firmware prerequisites, and offer a recovery path before binding changes. Default unsupported driver/device operations to read-only inventory.

**Acceptance:** test on a dedicated sacrificial hardware host; demonstrate safe USB attach/detach, device assignment conflict rejection, block-device safety checks, freeing/reusing a device, importing a disk and protecting backing chains. A failed hardware operation must not silently orphan an assignment.

### Phase 17 — Unified networking, host and service management (P1/P2, XL)

| ID | Deliverable | Size |
| --- | --- | --- |
| 17a | Network topology: host interfaces, bridges, libvirt networks, Docker networks, guests/containers, addresses, routes, Caddy/proxy targets and port mappings | M |
| 17b | Shared IP/port inventory, overlap/conflict detection, MAC duplicates, available IP/port suggestions, DHCP and DNS management; include unmanaged objects as discovered | L |
| 17c | Host bridge/VLAN/bond configuration using supported network manager (start with netplan), preview, validate and timed rollback; adopt only explicitly, preserve SSH tunnel/recovery | XL |
| 17d | Unified firewall view for host, VM and container ingress/egress; explicit rule ownership, counters/logging, Docker backend capability, revision diff; no blanket claim for macvlan/host modes | XL |
| 17e | Extend Caddy routes for containers/stacks and safe stable service targets, route health, path/header/WebSocket options, multi-upstream load balancing and certificate lifecycle | L |
| 17f | DNS/IPAM improvements, DNS provider abstraction (Cloudflare remains existing), IPv6 public DNS/route checks, optional internal aliases and remote access policy | L |
| 17g | Host inventory and health, kernel/services/package versions, uptime, temperature, storage/NIC statistics, maintenance mode, explicit reboot/shutdown with active-workload impact | L |

Prioritize topology/conflict detection and published-port safety ahead of arbitrary host interface editing. Maintain existing nftables/Caddy ownership boundaries, validate generated rules, preserve existing apply/rollback confirmation behavior. Network adapters and routes from outside KVM Edge are never modified without explicit ownership/selection.

**Acceptance:** preview a route/network change, confirm and roll back over SSH and remote access; demonstrate rollback after a lost connection; verify VM forwarding, Docker networking and unrelated firewall/Caddy rules survive. Record externally managed networks and collisions without overwriting them.

### Phase 18 — Data protection and recovery (P1/P2, XL)

| ID | Deliverable | Size |
| --- | --- | --- |
| 18a | Workload-aware backup catalog: VM + container + stack, shared destinations/encryption, schedule/retention policy, progress and alert integration | L |
| 18b | Docker volume backup/restore (named volumes first), data manifests, UID/GID/mode/symlink handling, permitted bind mounts on explicit allowlisted paths, never arbitrary root archives | XL |
| 18c | Stack backup includes Compose revisions, image digests, configuration, chosen secrets encrypted, named volumes and selected bind data; optional image archive for offline portability | L |
| 18d | Consistency choices: stop/quiesce workload, app-aware database dump profiles or crash-consistent copy (clearly labeled); ensure resume/recovery on failure | L |
| 18e | Restore into new project/network or overwrite with strong preview/confirmation; map ports, network and volumes; verify checksum/authentication before changes; restore rehearsal | XL |
| 18f | Backup verification jobs, storage consumption/age dashboard, dependency-aware retention, cross-host export/restore manifests, alerts for missed/failed jobs | L |
| 18g | VM snapshot tree and backing-volume dependencies, disk-only vs memory choices when supported, delete/merge progress, guest-agent consistency and recovery reporting | L |
| 18h | Protect control-plane config and audit/settings, optional encrypted secret export, documented bare-host recovery and upgrade rollback | M |

Extend existing backup engine/destinations rather than duplicating transport/crypto code. Preserve compatibility with existing `.kvmbackup` format; new manifests need a type/version and old restores must continue to work. Never treat copying a running database's files as application-consistent. Registry images and container writable layers are not persistent-data backups; record digests, configuration and explicitly selected persistent data. Treat restore archives as untrusted and preflight path traversal, ownership, unsupported device files, size and target conflicts.

**Acceptance:** restore a database-backed Compose stack to an isolated alternate project and validate its data; verify encrypted remote backup; restore old VM backup unchanged; demonstrate truncated/tampered backup rejection, failed-restore preservation, retention safety and workload restart after quiesce failure.

### Phase 19 — Observability, administration and automation (P1/P2, L–XL)

| ID | Deliverable | Size |
| --- | --- | --- |
| 19a | Time-series host/VM/container CPU, memory, disk I/O, network throughput, capacity/latency where available; bounded retention/downsampling and honest missing-data states | L |
| 19b | Unified health checks, threshold alerts, maintenance silencing, notification channels/test/retries, events and logs; reuse existing alert module | L |
| 19c | Multi-user auth + RBAC: owner/admin, operator (restricted lifecycle/console), viewer, backup operator, optional scoped project roles; mandatory MFA for human accounts; migrations from current account | XL |
| 19d | Service accounts/API tokens, per-resource checks, token rotation/revocation, audit filtering and export | L |
| 19e | Infrastructure configuration export/import with redaction, typed templates, bulk operations, scheduled actions and signed webhooks; no unchecked root hooks | L |
| 19f | Optional OIDC/LDAP strategy after local RBAC; secrets and integrations management; validate issuer, callback and recovery behavior | L |
| 19g | Optional workload metrics exporter and documentation for Prometheus/Grafana, OpenAPI description of public API, client examples | M |

P0 parts of identity/authorization and audit from Phase 12 are required before releasing delegated roles or raw deployment APIs. RBAC role semantics are an authorization model, not merely hiding buttons. Every read, write, task, export and console endpoint must enforce resource scope; test horizontal/vertical privilege escalation, auth migration, session revocation and recovery. For roles that cannot run arbitrary root-equivalent workloads, do not expose raw Compose, unrestricted XML, exec-as-host, privileged mounts, or arbitrary image builds. If needed, move 19c/19d earlier as a dependency for delegated access.

**Acceptance:** observer cannot change host resources or see secrets; operator can perform only scoped allowed actions; denied requests are audited; a revoked session/token loses console/access; metrics remain bounded on a busy host; failed jobs alert without leaking secrets.

### Phase 20 — Multi-host control plane (P3, XL)

Separate major architecture gate; start only after single-host security, task persistence, restore and compatibility are stable.

- Host enrollment, explicit trust/pin or mutual TLS identity, revocation and rotation; no exposed raw Docker/libvirt sockets.
- Local agent remains authoritative. Optional controller with outbound agent connection or secured management channel, capability negotiation and version skew policy. Maintain standalone mode.
- Unique host-scoped resource IDs; host selection/global search, capability-aware fleet inventory, offline/unreachable states, jobs, heartbeat and health.
- Centralized task dispatch with host-scoped authorization, retries/idempotency and reconciliation; avoid claiming success for disconnected hosts.
- Secure remote console relay with per-host/VM/container, user-bound expiring tickets and revocation.
- Offline VM export/import/restore migration first: storage and network remap, MAC/IP collisions, firmware/TPM, image compatibility. Compose transfer via validated manifest and persistent-data restore.
- Live VM migration only for proven compatible libvirt/QEMU hosts, CPUs, network, disk/shared storage, transport encryption and passthrough state; preview downtime and error recovery. Docker standalone movement remains redeployment + persistent data restore, not live memory migration.
- Host maintenance/drain, project ownership, quotas, and scheduling only after security and resource model are proven.

**Acceptance:** enroll two test hosts; operate scoped workloads; revoke host identity; survive network interruption without duplicate mutations; remote console works and closes on revocation; safely migrate offline and restore. The controller never compromises standalone functionality.

### Phase 21 — Optional enterprise extensions (P3, separate decision)

- High availability/quorum/fencing, scheduler/placement, anti-affinity, replication and DR orchestration.
- Shared-storage cluster management and advanced live migrations.
- Docker Swarm management (services, replicas, rolling updates, node drain) only after deciding whether target users need it.
- Kubernetes as a separate provider, not disguised as standalone Docker containers.
- VM TPM/GPU/SR-IOV advanced scheduling, multi-tenancy and organization/project quotas with verified isolation.

**Gate:** formal design and failure-mode testing first. Do not implement automated failover without robust fencing, quorum and storage consistency; do not describe two hosts as an HA cluster without those properties.

## 5. Delivery sequence and dependency graph

| Release train (illustrative) | Scope | Exit milestone |
| --- | --- | --- |
| Foundation | Phase 12; early exposure/data-deletion safety from 14j/15d | Safe jobs, capability and regression baseline |
| Virtualization essentials | 13 | Full everyday VM device/media/console workflow |
| Container essentials | 14, then 15 | Standalone containers + Compose deployment lifecycle |
| Advanced infrastructure | 16 and 17, delivered as separate PRs | Safe storage/hardware and network visibility |
| Recovery & operations | 18 and 19; pull forward identity work if required | Verified backups/restores, role-scoped access and history |
| Fleet | 20 | Optional secure multi-host management |
| Enterprise | 21 | Only if separately approved |

Some phases can overlap after foundation: for example core VM hardware/media and Docker create/network/volume can be developed independently. Container backup depends on accurate mount/volume/stack inventory; network changes rely on safe task/rollback support; hardware passthrough depends on inventory/ownership; multi-host depends on host-scoped identities, RBAC, idempotent tasks and tested recovery. Treat opening raw workload creation to non-admins as blocked until restricted deploy policies are enforced.

### First actionable implementation backlog (ordered PRs)

1. **12a capabilities** — introduce capability report and UI visibility, mock older and modern libvirt/Docker versions.
2. **12b jobs contract** — shared job metadata/locks, adapt one existing storage task, then Docker and backup.
3. **12c audit and redaction** — attach actor/correlation ID at API boundary, record structured outcomes in agent/UI without inherited secrets.
4. **14j + 15d safety** — improve container exposure detection/default binding and separate stack removal from data deletion; regression test existing stacks.
5. **13a VM detail/device model** — configured vs running state and common confirmation.
6. **13f media management** — ISO library filters, multi-CD-ROM UI and set install boot.
7. **13e disk settings** — constrained bus/cache/discard/read-only settings and safe detach; preserve existing APIs.
8. **13g adapter settings** — model, MAC, link status, capability-aware editing and network warnings.
9. **13b/13c console and boot settings** — pop-out, clipboard strategy, boot sequence and recovery workflow.
10. **14a/14b container detail and create** — use existing Docker API helper, typed validated spec and owner-admin gate.
11. **14c container recreation** — diff, mount/port mapping, previous config/digest, convergence failure handling.
12. **14e/14f Docker networks and volumes** — visibility, safe mutation, in-use protections.
13. **14d logs and terminal** — authenticated bounded streaming and cleanup.
14. **14g/14h images and private registries** — redaction, cleanup preview, login and pull.
15. **15a–15f Compose revisions/deployment** — preserve data, validate/diff, adopt and Git-linked projects.
16. **18a–18e container recovery** — shared backup destination support, verified alternate restore.

Each PR includes implementation, tests, documentation, compatibility/migration notes and acceptance criteria. Larger items should be split further; no speculative cross-cutting rewrite.

## 6. Release quality and validation

### Automated checks

- Continue `python3 -m unittest discover -s tests` (see [RELEASING.md](RELEASING.md)).
- Extend existing fake host/libvirt/Docker engine tests, test invalid input, authorization, filesystem boundaries and redaction.
- API contract tests, browser flows for critical workflows, WebSocket disconnect/revoke/origin tests; check accessibility/keyboard use and no stale state on polling.
- Real integration test hosts for supported Ubuntu/Debian versions, with actual libvirt Docker/Compose and Caddy/nftables; do not infer real hardware behavior from fakes.
- Test rootful Docker across supported API versions; rootless/Podman compatibility only if separately detected/tested (unsupported otherwise).
- Exercise race conditions, out-of-space, reboot/agent crash, stale resources, missing packages, interrupted backup/restore and operation cancellation.
- Audit third-party vendored assets and optional dependencies, license/provenance and update policy.

### Upgrade and data integrity gates

- Preserve Ubuntu LTS/Debian support documented by current project; probe actual tool versions instead of assuming capabilities from distro names. Test installer options `--no-kvm`, `--no-docker`, `--no-caddy`, `--no-packages`.
- Validate backward compatibility with old configuration, revisions, auth account, root-owned agent records, backup manifests and managed Compose files.
- Back up state before schema migration; atomic migrations and rollback compatible with existing updater behavior. Test install/upgrade/rollback across released versions.
- Never take an existing live workload down unexpectedly on upgrade. If unavoidable, report the exact operation and require scheduled maintenance.
- A release candidate is not done until tests, real-host smoke flows, recovery rehearsal, security checks and README/release notes pass.

### End-to-end release scenarios

1. Fresh install and upgrade over host with existing VMs, Docker/Compose and independently managed Caddy sites.
2. Create Linux and Windows-profile VMs; console, ISO swap, device change, reboot and snapshot/backup/restore.
3. Create a web and database container; volumes and private publish, Caddy HTTPS, logs/exec, update and rollback.
4. Adopt an external project without deleting its data; remove managed project with preservation.
5. Verify firewall rules and connectivity over SSH, routed and bridged VM networks, Docker networks and IPv6 where available; apply/confirm and timed rollback.
6. Kill the agent during a job; reconcile state, show interrupted status, avoid data loss. Validate insufficient-space and tampered archive behavior.
7. Run roles, sessions, API tokens and console isolation tests. Do not release multi-user mode if any resource endpoint bypasses checks.
8. Restore backups on a clean host; validate volume permissions, database data and config; confirm previous release backup compatibility.

## 7. Open product decisions

These are recommendations, not assumptions of approval.

| Decision | Recommended default |
| --- | --- |
| Primary target | Single-server Linux administration before centralized fleet |
| Tech stack | Existing Python stdlib, vanilla JS, systemd; additive modules |
| Data persistence | Keep compatible JSON configs; evaluate stdlib SQLite for task/audit/metrics history |
| Feature priorities | Core VM hardware/media/console and Docker creation/network/storage before passthrough, clustering |
| Physical devices | Stable-ID, exclusive assignment; no generic uncontrolled host-device mount |
| Container access | Owner/admin for root-equivalent deployment, narrowly enforced restrictions for delegated use |
| Host network configuration | Read-only discovery initially; explicit managed edit with timed rollback |
| Backups | Preserve existing VM backup engine; extend with typed container/stack manifests |
| SPICE, Swarm, Kubernetes | Optional, capability/need driven; not release blockers |
| Multi-host | Optional controller + secure agent enrollment, no raw socket exposure |
| License | Confirm desired project licensing and contribution terms before wider distribution |

This plan does not automate issue creation, set release dates, change main, alter the version, or modify running infrastructure. A follow-up can turn approved phase items into GitHub issues/milestones and implementation PRs. Keep ROADMAP.md as the historical record and link this continuation there when approved.
