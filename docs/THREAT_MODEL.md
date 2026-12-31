# KVM Edge threat model

This is the review Phase 12e of [FEATURE_EXPANSION.md](FEATURE_EXPANSION.md) asked for. It covers privileged commands, browser access and console tickets, paths and outbound requests, secrets, and Docker exposure. Each area lists what is at stake, the controls that are in place (with the code that enforces them), and what the review changed. It ends with the risks that are accepted, so that a later change doesn't weaken a control without saying so.

Reviewed in December 2026, against the code on `phase-12e-ci`. Review it again when a phase adds a command to the agent, a new kind of outbound request, a new file the agent reads from the UI's state, or a new way in from the network.

## The parts and who trusts whom

| Part | Runs as | Reachable from |
| --- | --- | --- |
| Browser | the administrator | — |
| UI (`app.py`) | the `kvm-edge` user, in a systemd sandbox ([kvm-edge-ui.service](../deploy/systemd/kvm-edge-ui.service): no capabilities, `ProtectSystem=strict`, `PrivateDevices`, `RestrictNamespaces`) | `127.0.0.1` only. That covers the SSH tunnel and local users. Caddy is in front for remote access. |
| Agent (`kvmedge/agent.py`) | root ([kvm-edge-agent.service](../deploy/systemd/kvm-edge-agent.service): `ProtectHome`, `ProtectSystem=full`, `PrivateTmp`) | a Unix socket, mode `0660`, group `kvm-edge` |
| libvirt, nftables, Caddy, Docker | root | the agent, and libvirt's read-only socket for the UI |
| The internet | — | the agent fetches downloads and cloud images, talks to backup destinations, alert webhooks and mail servers, Cloudflare's API and GitHub's releases |

**The agent's socket is as good as root.** Its commands include saving and starting Compose stacks, which can mount any host path. They also include opening a shell in any container, defining storage pools and attaching their files to VMs. Anyone who controls the UI process, or is in the `kvm-edge` group, can do what root can. The controls below therefore aim at two things: keeping everyone but the administrator out of the UI, and making each agent command do only the one thing it names. They don't try to make a taken-over UI harmless, and that isn't possible while one administrator can run Compose.

The attackers considered are:
- another website the administrator visits;
- someone on the network who reaches remote access;
- a local user on the host who isn't the administrator;
- a VM guest or container writing files the host later reads;
- a download server, backup destination, webhook or DNS answer that is malicious or compromised.

## 1. Privileged commands

At stake: root on the host.

Controls:
- **Fixed commands.** The agent takes only the commands in `COMMANDS`, each with an exact set of argument names (`Agent.handle`). There is no way to pass a command line, a file path to act on outside a pool or destination, an HTTP method, or libvirt XML through to root. A request is at most 16 KiB.
- **Arguments checked by the agent.** The UI checks each field's JSON type (`FIELD_TYPES` in `app.py`) to give a useful error. The agent checks every value again itself: names against patterns, paths against `pool_dir` and `check_directory`, and choices against their tables.
- **The saved configuration is read untrusted.** `read_saved` opens it with `O_NOFOLLOW` and refuses anything but a regular file under 2 MiB. Then it validates the configuration fully. The upload directory is checked the same way: `import_upload` refuses links, other owners and files with more than one hard link.
- **Locks.** Tasks hold resource locks (`kvmedge/tasks.py`), so a delete can't race a backup, a resize or a restore of the same VM.
- **Reviewed changes** (12d). Deleting a VM or a volume, reverting a snapshot, Docker prune and removing a stack need a confirmation. It is bound to the session, the exact arguments and the preview's digest, and the agent rechecks it just before acting.
- **Audit** (12c). Every change is recorded with who asked and how it went.
- **Alerts** (19b). The web UI decides what to alert on, but never holds the webhook's URL or the mail password: it asks the agent's `alert-send` to send titles and details, which the agent checks for type and length. A compromised UI could send misleading messages to the user's own channels. That's no more than it could do through the agent already, and the agent refuses more than 60 messages an hour. Alert texts are built from health checks, live status and usage, which the page already shows, never from secrets.
- **Usage over time** (19a) only reads. The agent's `container-usage` takes no arguments. It reads fixed files in each running container's cgroup, under a path built from a 64-hex-digit container ID, plus `/proc/PID/net/dev` for a PID listed in that cgroup. The UI keeps at most 300 objects in fixed-size rings, so a host with many containers can't make it grow without bound. Container names become keys only if they match a fixed pattern.

The review changed:
- **Malformed values no longer crash the agent.** A list or an object where text was expected raised a Python error inside the agent instead of an error reply. That happened for the command name, a VM's power action, backup destination and schedule IDs, a webhook's format, an email server's security setting, an SFTP or FTP directory, and an S3 region and prefix. The connection was dropped and nothing changed, but those checks relied on the UI. Each now refuses the value.
- **New test** [tests/test_hostile_requests.py](../tests/test_hostile_requests.py). It sends every command about 2,500 malformed requests, plus about 1,800 with the fields inside objects malformed one at a time: destinations, schedules, alerts, a new VM's disk and installer, audit filters and previews. Every one must get an error reply, or an ordinary answer, and nothing on the host may change.
- **Since the review (12f):**
  - **`health` only reports.** It reads free space for KVM Edge's directories, running pools and local backup destinations, and the release's version. It takes no arguments.
  - **`maintenance` can hold new tasks and applies back for up to a day.** Anyone who can do that can do far more through the agent, so the risk is only to availability. It's in memory, so a restart ends it. Each change is in the audit log as `agent.maintenance`, with the actor, and the Overview shows it while it lasts. The UI doesn't offer it; only the `kvm-edge` command uses it.
  - **`host-hardware` only reads (16a).** It reads sysfs, `/proc`, udev's records and `/dev/disk` as root, following links only inside the tree, and the VMs' definitions. It takes no arguments. What it returns, such as serial numbers and MAC addresses, goes only to signed-in users, who can already do far more.
  - **`host-power` restarts or shuts down the host (17g).** It's a reviewed change, like deleting a VM, so it needs a confirmation bound to the session, the exact arguments and the preview's digest. The preview refuses unless:
    - the request's `hostname` is the host's own name;
    - no task is queued or running;
    - no applied network change is waiting to be confirmed.

    It lists what stops and what comes back, and it's checked again just before acting. `systemctl` runs a few seconds after the answer, so the request is in the audit log as `host.power`. The risk is to availability, and a shutdown can only be undone at the machine.
  - **`host-disk-health` only reads (16i).** It runs `smartctl --json -a -n standby` on the physical disks 16a lists, by their kernel names, as root. It takes only `refresh`, and a refresh within a minute of the last reading gets the last, so it can't be used to keep disks busy. It never wakes a sleeping disk or starts a self-test.
  - **`vm-device` changes a VM's other devices (16b).** It builds the XML itself from fixed choices. A shared folder gives the VM read-write access to a host directory as the files' owners, through `virtiofsd`. So the directory must pass the same checks as a pool's: no system, home or KVM Edge directories, nothing too broad, after following links. It also can't hold or sit inside a storage pool, or a VM could change other VMs' disks.
  - **`kvm-edge check` runs as root and reads every file KVM Edge keeps.** It only reads them. It opens them with `O_NOFOLLOW` and reads regular files of up to 64 MiB. It prints what's wrong with each file, and a summary such as the account's user name, but never a password, token or passphrase.

## 2. Browser access, sessions and console tickets

At stake: everything the UI can do (see above).

Controls:
- **DNS rebinding.** Only a loopback `Host` name, or a hostname configured for remote access, is answered (`Handler.begin`).
- **Cross-site requests.** Every write must send the UI's own `Origin` and `Content-Type: application/json` (`json_body`), which another site's form can't. Uploads need `application/octet-stream` and the same `Origin`. Responses carry no CORS headers, so another site can't read them.
- **Cookies and page.** The session cookie is `HttpOnly; SameSite=Strict`, and `Secure` over remote access. The CSP is `default-src 'none'` with scripts and styles from the UI only, and `frame-ancestors 'none'`. The page loads nothing from elsewhere ([tests/test_project.py](../tests/test_project.py) checks this).
- **Remote access** needs an account with two-factor sign-in before Caddy's hostname is answered at all. Sign-in is throttled: 5 failures per address and 30 overall in 15 minutes. Behind Cloudflare, the visitor's address is taken from `CF-Connecting-IP`, and only when the connection came from Cloudflare.
- **Sessions** end after 12 hours idle and 7 days in all. Changing the password, or moving two-factor sign-in to a new phone, signs out every other session.
- **Console and shell tickets** (`kvmedge/tickets.py`) work once, for 30 seconds, only for the VM or container they were issued for, and only for the session that asked. At most 8 consoles are open at a time. The WebSocket must send the UI's own `Origin`. An open console checks the session every 15 seconds and closes within 15 seconds of a sign-out. A text console opened in a second tab takes over from the first. Browser frames must be masked and are at most 1 MiB.

The review changed nothing here. Two behaviours were checked and kept:
- A console ticket is in the WebSocket's URL. Python's request log could record it, but by then it has been used. It works only once and only for its session.
- An open console keeps its session from going idle, as an open page polling for status already does. The 7-day limit still applies.

## 3. Paths, archives and outbound requests

At stake: host files, and the services on the host's network that the root agent can reach.

Controls:
- **Pools** (`pool_dir`) must be absolute and plain: no `..`, no hidden directories, checked again after following links. They can't be in or above system trees, home directories or KVM Edge's own state, and they can't overlap another pool. Backup work directories and local destinations follow the same rules (`check_directory`).
- **qcow2 backing chains.** A disk given to a VM must keep its whole backing chain inside storage pools (`Machines.check_chain`). A downloaded image, or a raw disk a guest wrote a qcow2 header into, can't make qemu read `/etc/shadow` or a host disk.
- **Archives.** A release tarball is unpacked as plain files and directories only, with no absolute paths, no `..`, and every path checked to be inside its directory (`Updater.unpack`). A backup archive restores only the files its index lists, with `O_EXCL | O_NOFOLLOW` (`Backups.read_archive`). Its HMAC, keyed from the passphrase, is checked before the VM is defined. Someone who can write to a backup destination but doesn't know the passphrase can't get a definition of theirs restored.
- **Downloads** must be `https://`, up to 64 GiB, optionally checked against a SHA-256. Cloud images are checked against the distribution's checksum list.

The review changed:
- **Downloads go only to public addresses, after DNS and after redirects.** Before, only an address written as an IP was checked. A hostname that resolved to `127.0.0.1`, the LAN or `169.254.169.254` was fetched, and so was `https://2130706433/`. A redirect to an HTTPS address on the LAN was followed. The agent runs as root on the administrator's network, so a pasted link could make it fetch from services only the host can reach. Now `kvmedge/safehttp.py` checks the address each connection actually reaches, before TLS starts. That covers resolution, rebinding between a check and the connection, and every redirect. Through a configured proxy, the proxy decides.
- **API keys never follow a redirect.** urllib sends a request's `Authorization` header on to wherever a redirect points. Requests to Cloudflare and to S3 storage now refuse redirects. An S3 "wrong region" answer is reported as the error it is.
- **Webhooks never go from `https://` to `http://`** on a redirect, where the alert's text could be read on the way.
- **Git** (stacks from a repository, 15e) runs with only `https` allowed: no `file://`, `ext::` or other transports, and no redirects. There are no prompts, no system or user settings, and hooks are pointed at nothing. A token reaches git as an HTTP header through its environment, never on a command line or in a URL, and is kept encrypted like a history's `.env`. Reviewing fetches into a directory of its own; deploying checks out the reviewed commit by its ID only.
- **Registry requests** (listing tags, 14h) are HTTPS only, with the certificate checked, and never follow a redirect. A registry's sign-in challenge is followed only to an `https://` auth server, which is sent the login kept for that registry, as Docker does.
- **Docker socket leak.** A Docker socket that couldn't be connected to, such as one the user may not open, leaked its file descriptor. It's closed now.

## 4. Secrets

At stake:
- the backup passphrase, and destination passwords and keys;
- the Cloudflare token;
- the sign-in password hash and TOTP secret;
- origin certificate keys;
- Compose environment values;
- registry logins (passwords or access tokens).

Controls:
- **Where secrets live.** The agent's records, including the backup passphrase, destination passwords, S3 secret keys and SFTP keys, are in `/var/lib/kvm-edge-agent` (mode `0700`, root). The UI's are in `/var/lib/kvm-edge` (mode `0700`, the `kvm-edge` user). Files with secrets are written `0600` through a temporary file and a rename (`auth.json`, `dns-provider.json`, `backups.json`). Origin certificate keys are `0640`, group `caddy`, so Caddy can read them.
- **Secrets never go back to the browser.** Destinations report `passwordSet` or `secretKeySet`, and alerts report only the webhook's host and whether an email password is set (`public_destination`, `public_alerts`). A saved secret is kept when a form sends an empty field.
- **The audit log** keeps only the fields listed for each request, and redacts any key that looks secret. It removes private key blocks, a URL's user name and password, and its query (`kvmedge/audit.py`). It never records passwords, passphrases, tokens, Compose files or environment values.
- **Registry logins** are kept where Docker's client keeps them, `docker-config/config.json` in the agent's state (`0600`, written through a temporary file), so Compose reads them too. Docker checks each one with the registry before it's kept. The browser sees registries and user names only, and the audit log keeps the user name, never the password (`kvmedge/registries.py`). They're base64 in that file, as `docker login` leaves them: anyone who can read root's files can read them. Access tokens with only the rights needed limit what one can do.
- **Stack history** never keeps a `.env` as text. Its values are encrypted by openssl with a random key in `stacks/.history.key` (`0600`, root), authenticated with an HMAC, and compared by HMAC to show which changed (`kvmedge/stackhistory.py`). The key is beside the stacks, so this protects copies of the history, not a root who can read both.
- **Backups** are encrypted before they leave the host (AES-256-CBC, PBKDF2) and authenticated with an HMAC over the encrypted stream.
- **Exports of KVM Edge's settings** (18h, `kvmedge/selfbackup.py`) are made by root on the command line, never through the UI.
  - **Encryption.** They're always encrypted with a passphrase of their own. An HMAC over the header and ciphertext is checked before decrypting.
  - **Secrets** go in only with `--secrets`. Without it, the backup passphrase, destination passwords and keys, and alert credentials and webhooks are taken out.
  - **What a restore writes.** It writes only paths in a fixed catalog, only plain files the manifest lists with matching SHA-256s, and only settings this release reads as valid. It writes through `O_NOFOLLOW` directory handles, so a link planted in `/var/lib/kvm-edge` (which the UI's own user owns) can't redirect a write made as root.
  - **It never changes the host directly.** The restored configuration is applied through Deployments, with its review and confirmation.
  - **The installer's copies** in `/var/backups/kvm-edge` are plain tar files with secrets in them. They're root's alone, and a health check says if they aren't. A rollback checks a copy's members as strictly as an export's.
- **Restoring a volume** (18b) treats the archive as hostile, even with a good HMAC:
  - **Only into a new volume.** It never writes over an existing one, and the new volume is deleted on any failure.
  - **Names** must be plain paths under the volume's prefix.
  - **Every directory** is opened with `O_NOFOLLOW` from the volume's own descriptor, so a symbolic link in the archive can't redirect a later entry. Files are created `O_EXCL`.
  - **Allowed entries:** only files, directories and links, so device files are refused. Setuid and setgid bits are dropped.
  - **Owners** are restored by number, since the containers using the volume expect them. A volume's files are as trusted as the containers that wrote them.
  - **Backing up** reads only plain local volumes in Docker's own directory, without following links.
- **Restoring a stack as a new one** (18e) writes only what's new: a stack name, a Compose project and volumes that don't exist yet, and files under the new stack's directory. It never writes over the original's files, volumes or bind mounts, even for a bind mount outside the stack's directory, whose data goes in `restored-binds/`.
  - **The whole backup is verified first** (its HMAC, and every tree against its manifest), then read again to write, and the HMAC checked again. Volumes and bind mounts are written with the same extractor as a volume restore (below). Dump names are plain names, created `O_EXCL`.
  - **A preview reads the start of the backup** before its HMAC can be checked. It only reads: its files go through `docker compose config`, as a new stack's would, and nothing is written.
  - **The restored stack's files go through the same checks as a new stack's**, so ports that would be reachable from other networks must be accepted again.
  - **Verifying** writes nothing; it reads the backup as a restore would.
- **Replacing a stack with its backup** (18f) is the one restore that writes over a workload, so it asks for the stack's name typed, as an owner (backups need the owner role), and it's in the audit log.
  - **It writes only what the stack owns:** its files, its own Compose volumes, and the bind mounts it has now that could be backed up (the same checks as choosing them). A bind mount the backup names but the stack no longer has goes under its directory instead, so an old backup can't be used to write over a host path.
  - **New data is written beside the live data** with the hostile-archive extractor, and swapped in by rename only once it's all written and checked. The swaps are recorded with the task, so a restart undoes them. A symbolic link where a bind mount was is refused.
- **Rehearsals** (18f) restore as a new stack with every published port removed, and are refused if anything would still be reachable (host networking, say). They're deleted whether or not they pass, and after an agent restart.
- **Database dumps** (18d) run fixed commands in the database's own container. Credentials come from that container's environment variables, never from a request, so a stack's settings can only choose which service and which profile. A dump runs with whatever the container's credentials allow. Stopping a stack for its backup always starts it again, including after an agent restart.
- **Bind-mounted data in a stack's backup** (18c) is only what was chosen, from the stack's own bind mounts, and checked again at each backup. A Compose file can mount anything, so the choice is limited:
  - **Refused:**
    - system trees and KVM Edge's directories;
    - Docker's directory and sockets;
    - directories as broad as `/srv`.
  - **Allowed:** the stack's own and project directories.
  - **How it's read:** links aren't followed.
  This keeps a backup from becoming an archive of the host, even for someone who can edit a stack.
- **A stack's backup** (18a) holds its `.env` in the clear inside that encryption, so a restore on another host can use it. Anyone with the passphrase can read the stack's secrets, as they can a VM's disks. A Git token is left out: it's sealed with this host's key and would be useless elsewhere.

The review changed nothing here.

## 5. Docker exposure

At stake: services published to the internet, and the host, through containers.

Controls:
- **Published ports.** Each port shows who can reach it (`docker.reach`): `local`, `lan` (RFC 1918, CGNAT, link-local and unique local addresses), `public` (any other address), or `everywhere`. This matters because Docker's NAT rules skip the host's input firewall. KVM Edge's own rules in Docker's `DOCKER-USER` chain only let VM traffic through. Containers on the host network and on macvlan/ipvlan networks are shown too.
- **Stacks** run `docker compose` with a fixed set of subcommands, always naming the project, its directory and its file. Compose files are checked with `compose config` before they're saved, and kept readable by root only. Projects started outside KVM Edge are listed but never changed.
- **Acting on one service** (15f) uses the stack's saved files as they are, so it can't open anything new. Scaling a service publishes no new kind of port: more containers of a random-port service get more random ports on the address already accepted. A fixed host port or container name keeps a service to one container.
- **Opening a stack to other networks needs acceptance.** Saving reads Compose's normalized configuration (`compose config --format json`). Any port on every address, a public address or a random port, `network_mode: host`, or a macvlan/ipvlan network must be accepted by name (`stacks.exposures`), or the save is refused. The UI offers to publish on 127.0.0.1 instead. Acceptances are kept per stack, so a new opening asks again. A Compose too old for `--format json` saves with a note that the ports weren't checked.
- **Removing a stack keeps its data by default.** Its directory, with any bind-mounted data in it, is moved to `stacks/.removed/NAME.TIME`, and named volumes stay. Deleting either is asked for separately, and so is deleting a kept directory later. Both are reviewed, and the UI asks for the stack's name. Bind mounts outside the stack's directory are listed and never deleted. Kept IDs are matched against a fixed pattern, so a request can't name a path.
- **Shells** open only in a running container, through a console ticket (section 2).
- **Standalone containers** (Phase 14b) come from a typed spec that `kvmedge/containers.py` checks field by field.
  - **No escape hatches:** unknown fields are refused, so privileged mode, capabilities and devices can't be asked for.
  - **Host paths:** they must exist, and neither the path nor its resolved target may be a system directory, Docker's, containerd's or libvirt's data, or `/var/run` with Docker's socket.
  - **Ports:** published on 127.0.0.1 by default. A port on every address or a public one, or the host's network, must be accepted by key, as for stacks.
  - **Why it still matters:** a host path outside those trees can still hold anything the administrator points at.
- **Adopting a Compose project** reads only the files its containers' labels name, and only when asked, after a review whose digest covers the files. The agent's sandbox keeps home directories and `/root` out of reach, and the originals are never written (`kvmedge/adoption.py`).
- **A stack's page** shows Compose's reading with environment values, build arguments, secret-looking labels and inline secret contents hidden. Interpolation puts `.env` values in it. The files themselves, `.env` included, are shown only to edit them, as before.
- **A container's detail** leaves environment values out, and masks secret-looking labels and arguments. Values come only from a separate agent command behind its own path, which the audit log records (`container.reveal`).

The review changed nothing here. Phase 14j/15d then added the exposure classes, acceptance of open stacks, and data kept on removal. Phase 14a/14b added the container detail's redaction and checked standalone containers.

## Accepted risks

- **Compose, container shells, pools and VM disks are root's to give.** Owners and admins can use all of them. Operators, backup operators and viewers can't reach them: the server checks each request's route, and its action where that matters, against the role (19c). A route not in the role table is for admins.
- **A sign-in provider stands in for the password, not the code** (19f). KVM Edge accepts an identity only when it's linked to an account. It still asks for its own authenticator code, so someone who controls the provider still needs a person's phone. KVM Edge trusts the provider's HTTPS certificate as the system does, and checks the ID token's signature, issuer, audience, expiry and nonce. The state is bound to the browser by a cookie, against sign-in CSRF.
- **Without an account, anyone who reaches `127.0.0.1` is the administrator.** That includes other local users of the host, not just the SSH tunnel. Create an account on a host other people can log in to; then every visit needs a password and a code.
- **Releases are trusted on GitHub's TLS and the repository's account.** `kvm-edge update` doesn't check a signature. Signed releases would need a key kept outside GitHub.
- **Docker logs and `inspect` data** can hold secrets an image prints or sets. They're shown to the administrator, never recorded in the audit log, and never sent elsewhere.
- **Outbound requests to private addresses** are allowed where that's the point: backup destinations and webhooks on the LAN, a mail server, SFTP host key scans, registries and Git servers on the LAN. The administrator chose them, and only plain `http://` is limited to private addresses.

## How this is tested

- **[CI](../.github/workflows/ci.yml)** runs the tests on every pull request. The tests run as an ordinary user on Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13, each with its own Python (3.10 to 3.14). On releases with a Caddy package, Caddy checks the generated Caddyfiles. CI also checks JavaScript syntax, runs shellcheck on `install.sh`, compiles everything on Python 3.10, and runs [the browser tests](../tests/browser/test_browser.py) in Chromium against the real UI and agent with libvirt faked.
- **[tests/test_project.py](../tests/test_project.py)** checks project rules on every run:
  - what runs on the host imports only Python's standard library;
  - noVNC is the only vendored code;
  - every frontend import is exported by its module;
  - the page loads only its own files.
- **The security tests by area:**
  - [tests/test_hostile_requests.py](../tests/test_hostile_requests.py): privileged commands;
  - [tests/test_safehttp.py](../tests/test_safehttp.py): outbound requests;
  - [tests/test_app_auth.py](../tests/test_app_auth.py): sessions, origins and remote access;
  - [tests/test_console.py](../tests/test_console.py): console tickets;
  - [tests/test_audit.py](../tests/test_audit.py): redaction;
  - [tests/test_previews.py](../tests/test_previews.py): reviewed changes.
- **Fakes don't stand in for hosts.** Real hosts with libvirt, Docker and Caddy remain a release step ([RELEASING.md](RELEASING.md)).
