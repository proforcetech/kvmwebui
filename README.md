# KVM Edge

KVM Edge is a web UI for KVM guest networking on an Ubuntu LTS server, and for the VMs themselves: starting and stopping them, changing their CPUs and memory, and watching what they use. It sets up a NAT, isolated, routed, or bridged network for your VMs, gives guests fixed addresses, forwards TCP and UDP ports to them, and serves many HTTPS websites from one public IP address. It checks your settings against what's actually on the host, shows exactly what will change, and applies it, with a confirmation step that rolls back automatically if a change locks you out. Afterwards it keeps checking that your VMs, port forwards, and websites answer, and tells you if someone changed the host behind its back. See [docs/ROADMAP.md](docs/ROADMAP.md) for planned work.

## Install

KVM Edge is made for **Ubuntu LTS** servers: 22.04, 24.04 and 26.04. Debian 12 and 13 work too. On the server, download the newest release from the repository's Releases page, unpack it, and run the installer from it:

```sh
tar -xzf kvmwebui-1.0.0.tar.gz && cd kvmwebui-1.0.0
sudo ./install.sh --check    # what it finds and would install; changes nothing
sudo ./install.sh
```

Or let the installer fetch the newest release itself: `curl -fsSL https://raw.githubusercontent.com/proforcetech/kvmwebui/main/install.sh | sudo bash`. A checkout of the repository works the same way, and installs whatever is checked out.

The host can be a fresh server or one that already runs VMs or containers. The installer:

- **installs what's missing**:
  - KVM: `qemu-system-x86`, `qemu-utils`, `ovmf`, `libvirt-daemon-system`, `libvirt-clients` and `dnsmasq-base`, plus `swtpm` for Windows 11's TPM;
  - Docker: Ubuntu's own `docker.io` and `docker-compose-v2`;
  - Caddy, for websites, from Caddy's own package source, added to `/etc/apt/sources.list.d/caddy-stable.list`. Ubuntu 22.04 has no Caddy, and the Caddy 2.6 in later Ubuntu and Debian releases can't serve websites [behind Cloudflare's proxy](#behind-cloudflares-proxy). For the same reason, a Caddy package older than 2.10 that's already installed is upgraded from there, keeping your Caddyfile; a Caddy that isn't from a package is left alone. If Caddy's source can't be added, the system's own Caddy is installed instead, with a warning. Its signing key is only trusted if its fingerprint is Caddy's, `6576 0C51 EDEA 2017 CEA2 CA15 155B 6D79 CA56 EA34`;
  - `nftables`, `iproute2`, and the tools backups use (`openssl`, `zstd`, `openssh-client`).

  It only installs packages that aren't there, and never upgrades or replaces ones that are. apt keeps them updated as usual.
- **leaves what's already there**:
  - an existing libvirt with its VMs and networks;
  - Docker from any source: Docker's own `docker-ce`, the snap, or Podman's `docker` command, which is never installed over. Only a missing Compose v2 is added, from the same place the engine came from (`docker-compose-v2` with `docker.io`, `docker-compose-plugin` with `docker-ce`);
  - an existing Caddy, with its sites.
- **tells you what may get in the way**:
  - a CPU or VM without hardware virtualization;
  - VirtualBox or VMware loaded, whose VMs can't run alongside KVM's;
  - LXD's or Incus's bridges, and every bridge's subnet, which KVM Edge's networks must avoid;
  - ufw or firewalld dropping forwarded traffic;
  - another web server on ports 80 and 443. Caddy is still installed, but kept stopped rather than failing to start. Websites need those ports, while port forwarding works without them; once they're free, `sudo systemctl enable --now caddy`.
- **stops before changing anything** if the UI's port is taken, or a package it needs isn't in the host's package sources. Ubuntu keeps some in its universe component: `sudo add-apt-repository universe`.
- **remembers your choices** in `/etc/kvm-edge/install.conf` for the next run and for updates.
  - Skip parts with `--no-kvm` (just libvirt, for networks and containers), `--no-docker`, `--no-caddy`, or `--no-packages` (install nothing).
  - `--with-kvm`, `--with-docker` and `--with-caddy` undo them later.
  - `--port` chooses the UI's port.
- copies KVM Edge to `/opt/kvm-edge`, creates a `kvm-edge` system user, and adds the `kvm-edge` command;
- turns on IPv4 forwarding in `/etc/sysctl.d/90-kvm-edge.conf`;
- adds one line, `import /etc/kvm-edge/caddy/*.caddy`, to `/etc/caddy/Caddyfile` (after backing it up), so KVM Edge's websites sit alongside any sites you already have;
- moves Caddy's admin API off TCP:
  - By default it listens on `localhost:2019` with no password, so any program on the host could rewrite what Caddy serves, including the sites in front of KVM Edge.
  - The installer adds `admin unix//run/caddy/admin.sock` to the Caddyfile's global options, after backing it up, and only if Caddy accepts the result.
  - It also adds a systemd drop-in, `/etc/systemd/system/caddy.service.d/kvm-edge.conf`, that keeps `/run/caddy` private to the `caddy` user.
  - Caddy restarts once for this, so its sites pause for a moment.
  - If your Caddyfile already sets `admin`, it's left alone.
  - `systemctl reload caddy` keeps working, and the Overview warns while the admin API still answers on port 2019.
- installs and starts three systemd services:
  - **kvm-edge-ui**: the web UI, run as the unprivileged `kvm-edge` user on `127.0.0.1:8080`;
  - **kvm-edge-agent**: a small root service that applies changes; only the UI's group can reach its socket at `/run/kvm-edge/agent.sock`;
  - **kvm-edge-firewall**: reloads KVM Edge's firewall rules at boot (including its rules in Docker's firewall), after the host firewall and Docker, and before VMs start.

If you used KVM Edge from a checkout before, the installer copies your `state/` directory, so your configuration and history carry over. `sudo ./install.sh --uninstall` removes the services, program files and command, keeps your configuration, and lists what it left in place. KVM, Docker and Caddy stay installed.

### Updating

```sh
sudo kvm-edge update            # install the newest release
sudo kvm-edge update --wait     # let what's under way finish first
sudo kvm-edge update --check    # only say whether there's one
sudo kvm-edge update --version v1.2.0
sudo kvm-edge check             # can this release run here, and read KVM Edge's data?
kvm-edge version
```

An update downloads the release from GitHub and runs its installer with the choices saved at install time. Running a newer release's `install.sh` yourself does the same, and so does `git pull && sudo ./install.sh` in a checkout.

Each update:

- checks first, with the new release's own code, and changes nothing if a check fails (see below);
- backs up KVM Edge's configuration and records to `/var/backups/kvm-edge/` (the five newest are kept);
- installs anything new the release needs;
- restarts the services, then waits up to 30 seconds for them and the UI to answer.

If they don't, the previous version and its configuration are put back, and the failed one is kept in `/opt/kvm-edge.failed` for a look.

The restart would interrupt anything the agent is doing, so `update` refuses while work is under way, as [`restart`](#starting-and-stopping) does, and lists it:

- a task that's running or waiting would be interrupted, and cleaned up after when the agent starts again (see [Tasks](#tasks));
- an apply waiting for confirmation would roll back.

`--wait` downloads the release, then lets that work finish before installing. Meanwhile new tasks and applies are refused, and scheduled backups wait and run once the update is done. It waits up to 60 minutes, or as many as you give (`--wait 120`). If the work hasn't finished by then, or the update fails, nothing is installed and new tasks can start again. `--force` updates at once, interrupting whatever is under way; it also reinstalls the release that's installed. To reinstall without interrupting anything, name the installed release: `sudo kvm-edge update --version v1.2.0 --wait`. Consoles and shells disconnect either way.

#### Checks before an update

Before it changes anything, the installer runs the new release's `kvm-edge check`. It reads, without changing them, every file KVM Edge keeps, the way the new release will:

- the configuration, and the earlier revisions you can restore;
- the account, the DNS provider settings, the agent's applied and pending changes, backup settings, tasks and stacks.

It also checks that the host's Python is new enough, and that there's room for the new release, the backup of your data, and the records KVM Edge writes. A file this release can't read, as after going back to an older release, stops the install: nothing is changed, and the check says what's wrong and where the backups are. Work that a restart would interrupt, and old revisions that can't be restored, are only warnings. `kvm-edge check` checks the installed release. To check a new one before updating, run `sudo ./install.sh --check` in its unpacked directory, which also lists the packages it would install. `--skip-checks` (for `update` or `install.sh`) installs anyway.

KVM, Docker and Caddy themselves are updated by apt, as usual.

### Starting and stopping

```sh
kvm-edge status                 # running? answering? doing anything? healthy?
sudo kvm-edge stop
sudo kvm-edge start
sudo kvm-edge restart
sudo kvm-edge restart --wait    # once what's under way has finished
```

These start and stop the agent and the web UI only. VMs, containers and websites carry on, and so do port forwards and KVM Edge's firewall rules: `kvm-edge-firewall` stays loaded, and a restart leaves it alone. Stopped services start again at boot.

Stopping or restarting interrupts the agent, as an update does. So `stop` and `restart` first ask the agent what it's doing, and refuse while any of these are under way, listing them:

- a [task](#tasks) running or waiting: a backup or restore, a download or upload into a storage pool, an image pull or a stack action;
- a change waiting to be confirmed, which would roll back.

Add `--force` to go ahead anyway, or `--wait` to let the work finish first, holding new tasks back meanwhile, as [an update](#updating) does. Consoles and shells disconnect either way. `start` and `restart` wait up to 30 seconds for the UI to answer, and say where to look if it doesn't. `status` exits 0 when KVM Edge is running and answering, and 3 when it isn't. As root it also shows the [health checks](#what-this-host-can-do) that need a look, and whether new tasks are being held back. Without root it can't open the agent's socket, so it doesn't show what the agent is doing.

### Exporting, restoring and rolling back

```sh
sudo kvm-edge export                       # KVM Edge's settings, to one encrypted file
sudo kvm-edge export /mnt/nas/edge.kvmedge --secrets
sudo kvm-edge restore edge.kvmedge         # put them back, here or on a new host
sudo kvm-edge restore edge.kvmedge --list  # only say what's in it
sudo kvm-edge rollback                     # undo the last update: its release and settings
sudo kvm-edge rollback --list
```

**What an export holds.** It's KVM Edge's own settings, in one file encrypted with a passphrase you choose (at least 12 characters):

- the configuration and its revisions;
- both audit logs;
- the backup destinations, schedules and alerts;
- the installer's choices.

**Secrets** are added only with `--secrets`:

- the sign-in account and the Cloudflare token;
- the backup passphrase, and destinations' passwords and keys;
- alert passwords and webhooks;
- registry logins;
- origin certificates and their keys.

Without `--secrets`, the export is still encrypted, because the configuration and audit log say a lot about the host. With no file named, it goes in `/var/backups/kvm-edge/`, which keeps the ten newest. Copy it off the host: an export kept only there is lost with the host. `--passphrase-file FILE` reads the passphrase from a file only you can read, for a cron job. The Host page shows when you last exported.

**What's not in it.** VMs and stacks are in their [backups](#backups). Neither is what this host has applied: the firewall rules and website configuration are made again from the configuration when you apply it.

**A restore** reads the whole export before it changes anything. It refuses the file if:

- the passphrase is wrong;
- the file has been changed or cut short, which an HMAC over it shows;
- it holds anything KVM Edge doesn't keep;
- it holds settings this release can't read.

Then it lists what it would write, and asks. When you say yes, it stops the agent and web UI and copies what it replaces to `/var/backups/kvm-edge/`. It writes the files, then starts both again. If they don't come up, the copy goes back. What it keeps of this host:

- **A host that already has a configuration** keeps its own revisions. The restored configuration becomes a new revision, marked "Restored from an export".
- **A new host** gets the revisions back as they were.
- **Audit logs and secrets:** this host keeps its own, unless it has none or the export has them.
- **Backup secrets missing from the export:** a destination's password, for example, is taken from this host when it has the same destination.

The restore says what's left to enter again.

**Nothing on the host changes until you apply.** The networks, firewall rules and websites the restored configuration describes appear as changes waiting on the Deployments page. Apply them there, reviewed as any change is. `--extract DIRECTORY` only decrypts the files into a new directory, for a look.

**A rollback** undoes the last update. It puts back the copy the installer made before that update, then reinstalls the release that was installed then, downloaded from GitHub as an update is. `--to COPY` picks another copy, such as the one a restore made; `--list` names them. A copy made with the release that's installed now puts back only the files. Settings saved since the copy are replaced, but a rollback first makes a copy of its own, so it can be undone too. Restores and rollbacks refuse to interrupt work under way, as [`restart`](#starting-and-stopping) does, and take the same `--wait` and `--force`.

How to rebuild a lost host from an export and backups: [docs/RECOVERY.md](docs/RECOVERY.md).

## Open the UI

The UI listens on `127.0.0.1` only, and never on a network interface. **Reach it from your workstation through an SSH tunnel.** The tunnel reuses your existing SSH login and keys, encrypts the session, and keeps the management UI off the network entirely:

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:8080 admin@debian-host
```

Then open `http://127.0.0.1:8080` on your workstation.

The first port is your workstation's, and can be any free one: `-L 127.0.0.1:9090:127.0.0.1:8080` opens on `http://127.0.0.1:9090`. Without `ExitOnForwardFailure`, ssh only warns when that port is taken and stays connected, and your browser reaches whatever already holds the port. That might be another KVM Edge, such as one running on your workstation.

Browsers share sign-in cookies across all ports of `127.0.0.1`. So if you use two KVM Edges this way, signing in to one signs you out of the other. Keep the tunnel as your normal way in. [Remote access](#sign-in-and-remote-access) lets you skip SSH, but it adds an exposed service to secure and maintain, so prefer the tunnel when it's enough.

### Without installing

To try KVM Edge or to export files only, run it from the checkout as a regular user. It needs Python 3.10 or newer and only the standard library:

```sh
python3 app.py
```

Without the agent, the Deployments page offers the generated files as a download instead of applying them. See [Apply by hand](#apply-by-hand). Configuration lives in `state/` (`--state-dir` changes it): `config.json` holds the current revision and `revisions/` keeps the history.

Run the checks with `python3 -m unittest -v`.

## Sign-in and remote access

Out of the box KVM Edge has no accounts: it only answers on `127.0.0.1`, so whoever can open the SSH tunnel can use it. Under **Remote access** you can add sign-in, and then reach KVM Edge from a browser without SSH.

1. **Create an account,** through the tunnel. Two-factor sign-in is part of every account: after choosing a username and password, scan the QR code with an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, and so on) and enter the code it shows. The account only exists once that code works.
2. **Save the eight recovery codes** somewhere safe, such as your password manager. Each one signs you in once if you don't have your phone. From now on, every visit needs your password and a code, including through the tunnel, which also keeps out other users of the host.
3. **Choose how to reach it,** then save and apply as usual:
   - **Public hostname**, such as `https://kvm.example.com`. Caddy gets a certificate from Let's Encrypt. Create a DNS `A` record pointing at this host (the page checks it), and make sure TCP 80 and 443 reach the host. If the hostname goes through Cloudflare's proxy, tick **Behind Cloudflare's proxy**: see [Behind Cloudflare's proxy](#behind-cloudflares-proxy).
   - **LAN address**, such as `https://192.168.1.5:8443`, for use inside your network only. Caddy uses a certificate from its own local authority, so browsers warn until you trust it: copy `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt` to your workstation and add it to the system's or browser's trusted certificates. Allow the port in the host's firewall if it has one.
4. **Optionally, allow only some addresses.** Under **Allow only from**, list IPv4 addresses or subnets, such as `203.0.113.7, 198.51.100.0/24`. Caddy answers anyone else with 403 before KVM Edge sees the request, judging by the address that actually connected, which a visitor can't fake with a header. (Behind Cloudflare's proxy, that's always Cloudflare, so KVM Edge checks the visitor's own address instead: [see below](#behind-cloudflares-proxy).) KVM Edge refuses to save a list that leaves out the address you're saving from, and the SSH tunnel never goes through Caddy, so it always works. A public hostname is still published in Certificate Transparency logs when Let's Encrypt issues its certificate, so expect scanners to find it; the list and two-factor sign-in are what keep them out.
5. **Optionally, limit remote sessions.** These apply only to browsers that signed in through remote access, and take effect for sessions already open:
   - **Sign out when idle for** (5 to 720 minutes) and **Sign in again after** (1 to 168 hours). Neither can be longer than the tunnel's 12 hours and 7 days.
   - **View only**: remote access can look at everything, but every change is refused, and so are consoles and shells, which need a change to open. Signing in and out still work. Turn it off, like any other change, through the SSH tunnel.

KVM Edge itself still listens only on `127.0.0.1`; Caddy proxies the hostname or address to it. Requests that arrive that way are refused until an account exists. Sign-in is rate-limited, and changing your password or moving to a new phone signs out your account's other browsers. Sessions are kept only in the UI's memory, never on disk: they end after 12 hours without use (7 days at most), and restarting the UI signs everyone out. The accounts live in `/var/lib/kvm-edge/auth.json`, readable only by the `kvm-edge` user; they're never part of a revision or a downloaded bundle.

Applying a change that turns off or moves remote access cuts off a browser that's using it, before you can keep the change. The apply dialog warns you: keep it from the new address or through the SSH tunnel, or it rolls back by itself.

**New phone?** Under Remote access, choose **Move to a new phone**; your old phone keeps working until the new one has produced a code. Two-factor sign-in can't be turned off.

### Several accounts and roles

The first account is the **owner**. Under Remote access, an owner can **Invite someone**: choose their username and role, and send them the link KVM Edge shows once. It works once, for three days. The person it's for chooses their own password and sets up their own authenticator app, so every account has two-factor sign-in, and the audit log says who did what.

| Role | Can |
|---|---|
| Owner | Everything, and the accounts |
| Admin | Everything but the accounts |
| Operator | Start, stop and restart VMs, containers and stacks; open VMs' consoles; take snapshots |
| Backup operator | Take, check and cancel backups (restores are for admins) |
| Viewer | See what the pages show, without secrets such as environment values, websites' password hashes, exports or the audit log |

KVM Edge checks the role for every request, not just which buttons it shows. Anything that can run code as root on the host is for admins: Compose files, VM definitions and devices, image builds, container shells and privileged containers. Changing someone's role or removing them signs them out everywhere. There's always an owner: make someone else an owner before stepping down.

**API tokens** are for scripts and services. Under **Remote access → API tokens**, an owner makes a token with a role. It can also be limited to some VMs and stacks: it then reaches only those, and lists show only those. The token is shown once, and only a hash of it is kept. Rotating it gives a new secret, and the old one can keep working for a while so whatever uses it can switch. The audit log names the token, and the list shows when and from where each was last used. See [the API guide](docs/API.md#reaching-it).

**A sign-in provider** (OpenID Connect: Authentik, Keycloak, Google, Entra ID and others) can stand in for passwords. An owner sets it up under **Remote access → Sign-in provider**: make a client for KVM Edge in the provider (the authorization code flow), register the redirect URI KVM Edge shows, and enter the issuer URL, client ID and, if there is one, the client secret. Then each person links it to their own account under Remote access, and **Sign in with …** appears on the sign-in page.
- **Who gets in:** someone the provider signs in, but whose identity isn't linked to an account, is refused. Roles stay the ones an owner chose in KVM Edge.
- **Codes:** KVM Edge still asks for its own authenticator code after the provider.
- **The checks:** the flow uses PKCE, a nonce, and a state bound to the browser. The ID token's issuer, audience, expiry and signature are all checked, with RS256 against the provider's keys or HS256 with the client secret.
- **Turning it off:** removing the provider stops it, and everyone can still sign in with their password.

**Locked out?** If someone else is an owner, they can remove your account and invite you again. If you're the only owner and you lose your password, or your phone and your recovery codes, remove every account on the host and restart the UI:

```sh
sudo -u kvm-edge python3 /opt/kvm-edge/app.py --state-dir /var/lib/kvm-edge --reset-sign-in
sudo systemctl restart kvm-edge-ui
```

This removes the API tokens too; the sign-in provider's settings stay, but nothing is linked to them. KVM Edge then answers only through the tunnel again, without sign-in, until you create a new owner account and invite the others again. Remote access stays configured but refuses every request in the meantime.

## Live status

While you use KVM Edge, it checks every minute (or when you choose **Check now** on the Overview):

- **VMs:** whether each one is running in libvirt and answers at its address with its own MAC, which also catches two machines using the same address.
- **Port forwards:** whether the VM accepts connections on the forwarded TCP port. The check goes to the VM directly, because a host can't use its own port forwards; test from another machine to check the whole path. UDP can't be checked this way.
- **Websites:** whether the VM's web server answers the way Caddy reaches it (plain HTTP, or HTTPS when the website is set to connect that way), and the certificate Caddy presents for the hostname: valid, not trusted, missing, or due for renewal. When there's no valid certificate, the agent reads Caddy's log (`journalctl -u caddy`) for the reason Let's Encrypt gave, such as "couldn't connect to this host from the internet" or "couldn't find the name in DNS", and says what to check and when Caddy tries again. Caddy retries on its own, backing off so it stays within Let's Encrypt's limits, so there's no button to force it. It also notices when Caddy isn't running.
- **Changes made outside KVM Edge:** the agent compares the host with the applied revision, for example after someone flushes the firewall or edits the libvirt network by hand. The revision badge and the Overview say so, and Deployments lists what differs; applying again puts it back.

Problems show beside each VM, port forward, and website, and on the Overview under **Needs attention**. These checks run as the UI's unprivileged user and only open connections; they change nothing.

## Tasks

The agent does slow work in the background, so it carries on when you close the browser: image pulls, stack actions, downloads and uploads into storage pools, and backups and restores. The **Tasks** page lists them all, running and waiting first, then the last 200 finished, with their progress and how they ended. Each can be cancelled there, as on its own page:
- **A pull:** Docker stops pulling.
- **A stack action:** Docker Compose is stopped, leaving the stack as far as it got.
- **A download or upload:** the part written is removed.
- **A backup or restore:** a waiting one never starts, and a running one is stopped, with what it wrote removed.

The list is kept in `/var/lib/kvm-edge-agent/tasks.json`, readable by root only. When the agent starts after a restart, crash or update, the tasks it was doing are marked **Interrupted**, and it cleans up after them:
- **Download or upload:** the part written is removed.
- **Running VM's backup:** libvirt's copy of its disks is stopped. The agent then deletes that copy, and the checkpoint it set if no backup holds it.
- **Restore:** the disk files it had begun writing are removed, unless a VM uses them.
- **Stack action:** says to check the stack.

Each interrupted task says what was done and what to do next. An interrupted backup also shows in the Backups page's history, and a scheduled one sends a failure alert, if alerts are set up.

A task also holds what it works on, so nothing can change it underneath:
- **While a backup or restore of a VM is waiting or running:** the VM can't be deleted, its snapshots can't be taken, reverted or deleted, and its disks can't be added, resized or detached. Starting or stopping it is allowed; a backup cut short that way fails and says why.
- **While a restore replaces a VM's disks:** the VM can't be started, changed or backed up.
- **While anything is downloaded, uploaded or restored into a storage pool:** the pool can't be removed.
- **The same file, image or stack:** only one task at a time works on it.

What's refused says which task is in the way. Each task also shows who started it: you, or a backup schedule.

## Alerts

The **Alerts** page sends a message when something on this host needs you, and another when it's fixed. The web UI checks once a minute, and the number of alerts firing shows beside **Alerts** in the menu. It watches:

- **Health checks:** the checks on the Host page, such as the agent, disk space, disk health and KVM Edge's own files. By default only problems alert; warnings can too, or neither.
- **Reachability:** VMs, port forwards and sites that stop answering, as the Overview checks them. They're checked every five minutes, and alert after two failed checks in a row, so one lost probe isn't an outage. Caddy not running counts too.
- **[Scheduled actions](#scheduled-actions)** that failed or were skipped, until the next run works. These alert unless health checks are off.
- **Thresholds on [usage](#usage):** CPU, memory, disk or network of the host, a VM, a container, every VM or every container. Each has a level and a number of minutes, such as "CPU of every VM above 90% for 10 minutes". An alert waits until the level is passed at that many checks in a row. CPU and memory are percentages; disk (read and written together) and network (received and sent together) are in MiB/s.

How alerts behave:

- **One message for each change.** An alert sends one message when it fires, and one when it resolves; alerts that change in the same minute share a message. One that goes away before it fires sends nothing.
- **Where they go:** the webhook and email set up under **Where alerts go**, which are the same as for [backup alerts](#backups) (Slack or Mattermost, Discord, ntfy, plain JSON, or SMTP email). The agent keeps them and does the sending, so the web UI never sees a webhook's URL or the mail password.
  - A message that can't be sent is tried again after 1, 5, 15 and 60 minutes, then given up. The agent sends at most 60 messages an hour.
  - With no webhook or email set up, alerts are still tracked on the page.
  - **Sign each message**, for a receiver of your own, adds two headers: `X-KVM-Edge-Timestamp` (Unix seconds), and `X-KVM-Edge-Signature`, which is `sha256=` and the HMAC-SHA256 of the timestamp, a dot and the request body. The secret is made on the host and shown once when signing is turned on or **Make a new signing secret** is chosen. Check the signature with it, and refuse timestamps more than five minutes old.
- **Silences and maintenance:**
  - **Silence all for** an hour, 4 hours or a day; or **Silence 1 day** on one alert.
  - While a silence lasts, or maintenance is on (as while `kvm-edge update --wait` lets work finish), alerts are still tracked, but none is sent as firing. One still firing when it ends is sent then. One that went away in the meantime never is. An alert sent before the silence still sends its resolution.
- **What happened** lists the last events: alerts firing and resolving, messages sent or not, silences and setting changes.

The settings and the alerts' state are kept in `alerts.json` in the web UI's state directory, so a restart doesn't send them again. Without the agent, alerts can't be sent; they wait, and go out when it's back, up to the last retry.

## Scheduled actions

**Scheduled actions**, in the menu, starts, stops or restarts a VM or a stack at set times:
- **What they can do:** a VM can be started, shut down or rebooted. A stack can be started, stopped, restarted, or updated (pull its images, then start).
- **When:** a time of day, and the days of the week it's on, in the host's time zone.
- **Nothing else runs:** only those actions can be scheduled. No command or script of anyone's choosing ever runs.
- **How they run:** the web UI checks every 30 seconds and asks the agent for each action, as you would. The agent checks the request again, and the audit log records it with the schedule as the actor.
- **Timing:**
  - A schedule that's added or changed runs from its next time on.
  - One that came due while the web UI wasn't running is run when it starts, if that's within 15 minutes. Later than that, it's skipped and marked missed, so a VM doesn't start hours late.
- **Results:** the page lists each schedule's next run and what the last one did. **Run now** tries it at once.
- **Alerts:** a schedule that fails or is skipped is an [alert](#alerts), until it next runs.
- **Storage:** schedules are kept in `schedules.json` in the web UI's state directory.

Backups have their own schedules, under [Backups](#backups).

## API and metrics

Scripts can use the same JSON API as the web UI's pages:
- [`docs/openapi.json`](docs/openapi.json) describes every route;
- [`docs/API.md`](docs/API.md) shows signing in, reading and changing things with curl and Python, and the rules for writes.

**Metrics for Prometheus.** `GET /metrics` gives the usage figures, VMs' states, alerts, health checks, scheduled actions and revisions in Prometheus' format. **Make a token** under **Host → Usage** gives a token that opens `/metrics` and nothing else, for Prometheus to send as a bearer token. [`docs/API.md`](docs/API.md#metrics-for-prometheus) has a scrape configuration.

## Audit log

The **Audit log** page lists who changed what on this host, and how it went, newest first. You can filter it by words, by who, by result and by date, and export it as CSV or JSON lines. It records:
- **Every change asked of KVM Edge:** saving, applying and rolling back the configuration; VMs, storage, backups, containers, DNS and the router; and opening a console or shell.
- **Sign-ins:** each attempt, and changes to the account.
- **Downloads:** of the configuration bundle, and of the log itself.
- **Each background task's end,** including the ones a restart interrupted, and rollbacks the agent does itself, after a restart or when nobody confirmed in time.

Each event says:
- **Who:** your username, with remote access's address, or the **local address** before an account exists. The local address is the SSH tunnel, or someone on the host itself.
- **What, on which resource, and the result:** done, refused, denied or failed, with KVM Edge's reason.
- **A request ID:** the UI's replies carry it as `X-Request-Id`. A change that started a task names the task, and the task's own event names the request. **Related** shows both.

Events keep names, IDs and a few chosen settings. They never keep passwords, passphrases, private keys, tokens, alert settings, Compose files or environment values. A download URL is kept without its user name, password or query.

Reads aren't recorded. Neither are requests without a signed-in session, apart from sign-in attempts, or attempts refused for being too many: anyone could send those by the thousand, and push older events out of the log.

The UI keeps its events in `audit.jsonl` in its state directory, and the agent its own in `/var/lib/kvm-edge-agent/audit.jsonl`, both readable only by their owner. Each file is moved aside to `audit.jsonl.1` at 2 MiB, replacing the one before, so each log stays under 4 MiB.

## What this host can do

The **Host** page starts with the host as a system:
- its name, release, kernel, uptime, load, CPU, memory and swap;
- updates waiting, on Ubuntu, and whether it needs a restart to finish installing them, with the packages that asked;
- its temperature sensors, with those within 5 °C of their limit marked **Hot**;
- the services KVM Edge works with (its own, libvirt, libvirt-guests, Docker, Caddy, nftables and SSH): running or not, and whether each starts at boot;
- the versions of their packages.

The UI reads this itself, from `/proc`, `/sys`, `systemctl show` and `dpkg-query`.

**Restart…** and **Shut down…** are reviewed first. The review lists what stops, and what comes back by itself:
- **Running VMs:**
  - With libvirt-guests enabled, each VM is saved to disk or shut down, as its settings say, and started again if it's set to.
  - Without libvirt-guests, VMs lose power, and the review says how to enable it.
- **Running containers:** each says whether its restart policy brings it back.

To go ahead, type the host's name. The change is refused while a task is running, or while an applied network change is waiting to be confirmed. It's checked again just before it's made. A shut-down host can only be started again at the machine, or through its management controller.

It then shows how KVM Edge itself is:

- whether the agent answers, and whether it runs the same release as the web UI (after an update that restarted only one of them, it doesn't);
- room on the disks KVM Edge writes to: its own records, each running storage pool kept in a directory or on NFS, the backup work directory, and each backup destination on this host. KVM Edge's records need a few hundred MiB; for pools and backups it's judged by share and amount, so a large disk with plenty free isn't flagged;
- while an update, stop or restart is waiting for work to finish, that new tasks and applies are held back, and what it's waiting for. This also shows on the Tasks page;
- whether KVM Edge's own files are private. It's a problem if any of these are true:
  - others can open the agent's records, the web UI's, or the copies made before updates;
  - others can change `/etc/kvm-edge`;
  - anyone can read an origin certificate's key.

  The fix is the `chmod` to run.

Problems and warnings show on the Overview, under **Needs attention**, and in `sudo kvm-edge status`.

Below that, **KVM Edge's own settings** shows when they were last [exported](#exporting-restoring-and-rolling-back), and lists the copies in `/var/backups/kvm-edge/`. The installer makes one before each update, and a restore or rollback makes one before it changes anything.

It then lists what KVM Edge relies on, with each version and, for anything missing, the command that installs it:

- **Virtualization:**
  - KVM acceleration, libvirt and QEMU;
  - UEFI firmware, Secure Boot and an emulated TPM, which Windows 11 wants;
  - IOMMU device groups, for passing devices through to VMs later (see [Hardware](#hardware)).
- **Storage:** NFS pools, which need libvirt's support and an NFS client, and the pool types libvirt here supports.
- **Backups:** whether libvirt can back up a running VM (otherwise it has to be shut off, and every backup is full), and the tools backups use.
- **Containers:** Docker Engine and its API version, and Docker Compose.
- **Networking:** nftables, and whether Docker's port rules use iptables through nftables or legacy iptables.
- **Websites:** Caddy, and whether it's new enough for websites [behind Cloudflare's proxy](#behind-cloudflares-proxy).

The agent gathers this as root, mostly from libvirt itself (`virsh domcapabilities` for the q35 machine type, and `virsh pool-capabilities`), and keeps it for five minutes; **Check again** reads the host afresh. Other pages use it:
- **New VM page:** UEFI is only offered where there's UEFI firmware, and the Windows choice says if Secure Boot or a TPM is missing.
- **Storage page:** a new pool can only be an NFS share where the host can mount one.
- **Backups page:** says when running VMs can't be backed up.

Anything that can't be told, for example without the agent, is offered as before: only something known to be missing is held back.

### Usage

The Host page's **Usage** tab charts CPU, memory, disk and network over the last hour, 6 hours, day, week or 30 days. It covers the host, each running VM and each running container. Below the charts, **Now** lists them all with their current figures; **Show** charts one. Each VM's page links to its own charts with **Over time**.

- **What's measured:**
  - **The host:** CPU busy time, from `/proc/stat`, and memory in use (total less what's available). Bytes read and written by its physical disks, not partitions or loop devices. Bytes through its physical network interfaces, not bridges or VMs' interfaces.
  - **VMs:** what the VM list shows, from libvirt. CPU is the share of the VM's own vCPUs. Memory is the guest's own count when its balloon driver reports one, else what the VM holds on the host.
  - **Containers:** read by the agent from each container's cgroup, which is cheaper than Docker's own statistics. CPU is a share of the host's CPUs. Memory leaves out what the kernel can drop at once, as `docker stats` does. Disk is block I/O. Network is traffic in the container's own network: a container on the host's network has none of its own.
- **How it's kept.** The web UI takes a sample every 15 seconds, and averages them:
  - into 15-second points for the last hour;
  - into 5-minute points for the last day;
  - into hourly points for 30 days.

  Memory stays bounded however long KVM Edge runs: about 40 KiB for each host, VM or container, and at most 300 of them. The 5-minute and hourly points are saved to `metrics.json` in the UI's state directory every ten minutes, and when the UI stops. A VM or container gone for 30 days is forgotten. Containers are kept by name, so one that Compose recreates keeps its history.
- **Missing is never zero.** A gap in a chart is a time nothing was sampled: KVM Edge wasn't running, or the VM or container was off. The first sample after a start has no rates yet, since rates need two readings. When VMs or containers can't be read, the tab says why: libvirt not answering, no agent, Docker not running, or a host on cgroup v1.

Hover over a chart, or focus it and use the arrow keys, to read every line's value at that time. **The numbers** below each chart lists them as a table.

### Hardware

The Host page's **Hardware** tab lists what's in the host, and what uses each part. It only reads: nothing on it changes the host.

- **Disks and their partitions:** type (SSD, HDD, NVMe, USB), size, model and serial, filesystem, and the stable name to give a VM, from `/dev/disk/by-id`. That name stays the same when disks are added, unlike `sdb`.
- **Disk health:** each disk's SMART or NVMe health, read with `smartctl` when smartmontools is installed (`sudo apt install smartmontools`). It shows Healthy, Warning or Failing, with the temperature, hours powered on and wear, and what's wrong: reallocated or unreadable sectors, a failed self-test, attributes below their threshold, NVMe critical warnings, media errors and worn-out spare blocks. A disk that's spun down isn't woken; it says it's asleep. The reading is kept for six hours, and **Read again** reads it now. A disk that warns or fails also shows in the Overview's health checks.
- **Network interfaces:** physical ports, bridges, bonds and VLANs, taps and Docker's and libvirt's bridges, with their MAC, addresses, driver, link state, and traffic and errors since boot.
- **PCI devices:** each with its vendor and device, driver, and IOMMU group, and whether the IOMMU is on, with how to turn it on if not.
- **USB devices:** with their vendor and product IDs, and what kind of device each is.

Each one says who has it:
- **Host:** the host needs it, and why. That covers:
  - a disk with a filesystem that's mounted, swap, or an LVM, RAID or encrypted volume built on it, followed down to what it holds (for example, `sda3: LVM volume vg0-root: the root filesystem`);
  - the interface that carries the default route, which your connection to KVM Edge uses, and the ports of a bridge or bond it's built on;
  - the disk and network controllers behind those, the display the host boots with, PCI bridges, USB hubs, and the USB device a mounted disk is on.
- **VM:** the VMs whose saved or running definitions use it. This covers a disk by any of its names, a PCI or USB device given to a VM, a tap, a bridge with VMs on it, or an interface a VM uses directly.
- **Free:** neither. If libvirt doesn't answer, it says so, and nothing is called free.
- **IOMMU groups:** a PCI device can only go to a VM with the other devices in its IOMMU group, bridges aside. A device whose group holds one the host needs says so.

The agent reads this as root from sysfs, `/proc`, udev's records and `/dev/disk`, names PCI devices from `pci.ids` when it's installed, and adds addresses from `ip -j address`. **Check again** reads it afresh.

#### Giving a VM one of the host's disks

On a VM's Hardware tab, **Add host disk** gives it a whole disk or a partition, with nothing copied: the VM writes straight to it. Every disk and partition is listed, and the ones that can't be given say why.
- **Refused:**
  - **The host uses it:** it's mounted, swap, or under an LVM, RAID or encrypted volume, for example the root filesystem. This includes a disk with such a partition.
  - **Another VM has it:** this includes the disk under a partition a VM has, and a partition of a disk a VM has. A disk goes to one VM at a time, even read-only.
  - **libvirt doesn't answer:** nothing is called free.
  - **No stable name:** `/dev/sdb` can be another disk after a reboot.
- **How it's given:** by its `/dev/disk/by-id` name (or by-path), raw, with no host cache, and read-only if you choose.
- **Warnings:** a file system already on it, which the VM gets as it is, and an LVM, RAID, LUKS or ZFS signature nothing uses yet, which the host could start using at boot while the VM writes to it.
- **What leaves it alone:**
  - KVM Edge never formats, partitions or wipes it.
  - Deleting the VM never deletes it.
  - Backups leave it out (back up what's on it from inside the guest).
  - A restore won't write over it.
  - Snapshots refuse a VM with a writable host disk.
  - **Detach** gives it back as it was.

#### Giving a VM a USB device

**Add USB device** on a VM's Hardware tab lists what's plugged into the host.
- **Refused:**
  - **What the host needs:** hubs (give the devices behind them instead), and a USB disk the host has mounted.
  - **Another VM has it:** a device goes to one VM at a time.
  - **libvirt doesn't answer:** nothing is called free.
- **Matching it:**
  - **By its vendor and product IDs (the default):** it's found wherever it's plugged in.
  - **Only in the port it's in now:** needed when two of the same device are plugged in, since their IDs don't say which. Then it isn't found if it's moved to another port.
- **While the VM runs:**
  - **Hotplug:** it's attached at once, and saved for the next start.
  - **Unplugged:** the VM still starts without it, and its row says it's not plugged in.
  - **Plugged in again:** choose **Reconnect**, or restart the VM.
- **Remove** gives it back to the host.

#### Giving a VM a PCI device

**Add PCI device** on a VM's Hardware tab gives it a PCI device, such as a GPU, a network card or a controller, through VFIO. The IOMMU has to be on; the Hardware tab says how to turn it on if it isn't.
- **IOMMU groups:** a device goes with the rest of its IOMMU group (bridges aside), since the devices in a group can't be kept apart. A GPU takes its audio device with it, for example. Removing one removes the group.
- **Refused:**
  - **What the host needs, and any group holding one:** the display the host boots with, the controller of a disk it has mounted, the network card behind the default route, and PCI bridges.
  - **A controller of something a VM has:** for example, an NVMe drive given to a VM as a disk, or a USB controller with a VM's USB device on it.
  - **Another VM's device, or one in a group another VM has.**
  - **libvirt doesn't answer:** nothing is called free.
- **When it takes effect:** at the VM's next start, never while it runs. libvirt moves the device from the host's driver to `vfio-pci` when the VM starts, and gives it back when the VM stops.
- **Warnings:** the dialog says when the host is using the device now (its driver, or a network interface that's up), and that GPUs may need their ROM, a reset quirk or vendor settings.

**If something goes wrong:**
1. **A device the host needs is left on `vfio-pci`** (for example, after a VM crashed): choose **Give back to the host** on its row in the Host page's Hardware tab. That runs `virsh nodedev-reattach`. It's refused while a running VM has the device.
2. **The VM won't start, or the host hangs when it does:** restart the host. libvirt doesn't move a device before a VM starts, so the host comes up with its own drivers. Then **Remove** the device from the VM before starting it again.
3. **No way into the page:** remove it with `sudo virsh edit VM`. Delete the `<hostdev type='pci'>` elements.

### Network map

The Host page's **Network map** tab shows every network on the host in one place, and where they collide. It only reads: networks KVM Edge doesn't manage are shown as found, and never changed.

- **Networks:** KVM Edge's own, libvirt's, Docker's, and the host's interfaces that have addresses, with their subnets and bridges. Each lists what's on it:
  - VMs, with the address reserved for them;
  - reservations for VMs that don't exist yet;
  - containers, with their addresses;
  - containers that share the host's network.

  The interface with the default route is marked.
- **Published ports:** everything reachable from outside the host, and where it leads:
  - port forwards;
  - Caddy, for websites and remote access;
  - containers' published ports;
  - other services listening on the host. The ports Docker and Caddy listen on themselves count as theirs.
- **Conflicts:**
  - subnets that overlap across networks, including routes the host has elsewhere, such as through a VPN;
  - a port two owners claim on the same address;
  - a MAC address on two VMs;
  - an IP address used twice, for example by a container and the host.
- **Free:** subnets nothing uses (Docker's networks included), and free TCP ports, for something new.

If Docker or libvirt doesn't answer, the page says what's missing.

## Security

The UI runs as its own unprivileged user, and only on `127.0.0.1`. Everything that needs root goes through the agent's fixed list of commands, which checks every value itself. Through Compose, container shells and storage pools, those commands can still do what root can, so whoever can use KVM Edge can. Without an account, that is anyone who reaches `127.0.0.1` on the host. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) describes:
- who is trusted with what;
- the controls for each kind of access;
- the risks that are accepted.

The tests run on every supported release in CI.

## What KVM Edge reads from the host

To fill in settings and spot mistakes, the UI runs read-only commands as the user who started it: `ip -j` (interfaces, bridges, addresses, routes, and the neighbour table), `ss -tuln` (listening ports), `systemctl is-active caddy`, `caddy version`, and `virsh -r -c qemu:///system` (libvirt networks, VMs, their definitions and `domstats` counters, storage pools and their volumes, through libvirt's read-only socket, which Ubuntu and Debian open to local users). None of these change anything, and the UI works without them; you simply get fewer suggestions. It also looks up the DNS records of your routed hostnames using the host's resolver. If you connect Cloudflare, the UI also calls Cloudflare's API (see [DNS](#dns)).

## Set up your network and VMs

1. **Get started.** On first launch, KVM Edge proposes settings: the interface with the default route and its address, plus a libvirt network name, bridge, and private subnet that don't collide with anything on the host. Choose a [network type](#network-types) (NAT unless you have a reason not to), review the settings, and save. If the host's address is private because it sits behind a home router, KVM Edge finds your public address itself; see [Behind a home router](#behind-a-home-router).
   You can add more networks later under **Network settings**; see [Several networks](#several-networks).
2. **Add a VM.** To make a new one, see [Create VMs](#create-vms): KVM Edge reserves its address for you. For a VM that already exists, choose **Add existing VM** in **Virtual machines**. If libvirt is readable, pick the VM from the list and its name and MAC address fill in. Otherwise paste the MAC from `virsh domiflist VM`, or select **Generate** and use that MAC when you create the VM. The next free address is suggested. Attach that interface to the KVM Edge network (with several networks, choose which one in the dialog): for a VM picked from libvirt, the dialog offers to do it for you; otherwise change it in the VM's settings. Set the guest to use DHCP. The network has no dynamic pool, so only reserved MACs get addresses. On a bridged network, enter the address the VM uses on your LAN instead.
3. **Expose a service.** On a VM's card, choose **Expose a service**:
   - **Website**: give the VM's web server its own hostname, such as `app.example.com` → port 8080 and `docs.example.com` → port 8000 on another VM. Every hostname shares the host's ports 80 and 443, and Caddy obtains HTTPS certificates automatically. Point each hostname's DNS `A` record at your public address, or [connect Cloudflare](#dns) and KVM Edge does it for you. The Domain routes page shows whether each record is correct, and flags `AAAA` records unless this host has a [public IPv6 address](#dns). Under **Options**, a website can also:
     - **connect to the VM over HTTPS**, for web servers that only offer HTTPS, such as Proxmox or Cockpit. Caddy accepts the VM's own certificate, even a self-signed one: the connection stays on this host's network, so it's no weaker than the plain HTTP used otherwise.
     - **redirect the www name**: `www.example.com` redirects to `example.com`, or the other way round when the website is `www.example.com`. The other name needs its own DNS record, which the Domain routes page checks too.
     - **require a password** (HTTP basic authentication) before visitors reach the site. Caddy itself hashes the password with bcrypt (`caddy hash-password`), and only the hash is saved in revisions and the Caddyfile.

     Under **Routing**, a website can also:
     - **serve only part of the site**, such as `/api` and everything under it. Another website for the same hostname can take the rest; without one, the rest answers 404. The longest path wins. **Send it without the path** passes `/users` for `/api/users`. Websites for one hostname share its certificate, so they share the Cloudflare proxy and www redirect settings too.
     - **share requests between more upstreams**, one per line as `VM name:port` or `host:port`: in turn, to the least busy, by visitor address (sticky), to the first that's up, or at random.
     - **check a health path**, such as `/healthz`. Caddy asks each upstream every 30 seconds and stops sending visitors to one that fails. KVM Edge's own status checks ask for the same path (or the website's path), and report each upstream. A website with several upstreams is a warning while some answer, and a failure only when none do.
     - **set headers** to the web server or to visitors, such as `X-Forwarded-Prefix: /api`. Caddy placeholders like `{remote_host}` work. Quotes, backslashes and line breaks are refused, so a value can't change the rest of the Caddyfile.
     - **name the container behind it**, for a website on this host, so the Domain routes page links to it.

     WebSocket connections need no setting: Caddy passes the upgrade through.
   - **SSH, Remote Desktop, Minecraft, WireGuard, or Other port**: forward an outside TCP or UDP port to a port on the VM. A free outside port is suggested; for example, a second SSH forward gets 2223 when 2222 is taken.
4. **Watch for warnings.** Problems are flagged beside the field as you type. They include duplicate addresses, a port the host itself already listens on (such as forwarding 22 away from the host's SSH), an ingress address that isn't on the chosen interface, a subnet that overlaps an existing network, and a VM whose interface is attached to a different network. The Overview collects everything that needs attention.
5. **Apply.** Open **Deployments**. It lists what changed since the last apply and exactly what will happen on the host, then applies it when you choose **Apply**. See [How applying works](#how-applying-works). Every save is a numbered revision with a summary of what changed, and **Restore** saves an earlier configuration as a new revision.
   - **Export** under **Revision history** downloads the configuration as JSON: networks, VMs' addresses, port forwards, websites, DNS records, firewall rules and remote-access settings. Keep it in Git, or set up another host from it. Website passwords' hashes are left out unless you ask for them. Accounts, tokens, and backup and alert settings are never in it: `sudo kvm-edge export` is the encrypted backup of everything.
   - **Import** reads such a file, checks it as any change is checked, and shows what it changes. Only then is it saved, as the next revision, to apply as usual. A website whose hash was left out keeps this host's password when this host has the same website and user; otherwise the import is refused, rather than leave that website open. Exports and imports are in the audit log.

With an upstream router, forward TCP 80 and 443 to the KVM Edge host for Caddy, plus any ports you forward to VMs. Removing a VM also removes its port forwards and websites, after you confirm.

Caddy terminates TLS and forwards plain HTTP to the guest, unless the website connects over HTTPS. Ports 80 and 443 (TCP and UDP) are reserved for Caddy while any website exists. The current design uses one IPv4 ingress interface and address, which guest egress also uses.

**Hairpin NAT.** VMs and the host itself reach port forwards at the same address and port as everyone else, so one hostname works from everywhere. With a public address set, connections from VMs and the host to the public address are handled on the host too, for port forwards and websites, so this works even when your router doesn't loop its LAN's traffic back in. A VM reaching another VM through a port forward sees the connection come from the network's gateway address. One exception: on hosts with `br_netfilter` loaded (Docker loads it), a VM can't reach *its own* port forward through the host's address; use `localhost` inside the VM instead. Its own websites still work, because Caddy on the host serves them.

## Manage VMs

The **Virtual machines** page also shows every VM libvirt runs on the host (`qemu:///system`), not just the ones with a KVM Edge address. Each VM card shows the VM's state, CPU and memory use, and a **Start** or **Shut down** button. VMs without a KVM Edge address, such as ones made before KVM Edge was installed or in virt-manager or Cockpit, are listed under **Other VMs on this host**. **Bring onto KVM Edge** opens the Add existing VM dialog with the VM's name and MAC address filled in. When its interface is on another network (libvirt's `default`, say, or a bridge), the dialog also offers to connect it to the KVM Edge network you chose, right after saving: KVM Edge changes the VM's definition, keeping its MAC address, and a running VM switches at once when libvirt allows it, or at its next start. The guest then needs a new DHCP lease, or a reboot. The network has to be on the host already, so for a network you've only just added, apply first. **Move** on a VM's page does the same for any interface, at any time.

**Manage** opens a VM's own page, in three tabs:

- **Overview:** power, use, settings, a summary of its hardware, and delete.
- **Hardware:** every device in one table, and the VM's definition.
- **Snapshots and backups.**

The page has:

- **Power:** start, shut down, reboot, pause and resume, plus **Force reset** and **Force off**, which ask first because the guest loses anything it hasn't written to disk. Shutting down asks the guest operating system, which decides when. If the VM is still running after 30 seconds, the page offers **Force off**; a guest needs ACPI support or the QEMU guest agent to act on shutdown requests.
- **Save and stop** writes the VM's memory to disk and stops it (libvirt's managed save). It shows as **Saved**, and **Resume** carries on where it was, after a host restart too. **Discard saved state** makes the next start boot afresh.
- **Several VMs**, on the Virtual machines page, does one of start, shut down, reboot, save and stop, or force off to the VMs you tick. Each is asked on its own, so one that can't doesn't stop the rest. **Several stacks**, under Stacks, does the same for stacks: start, stop, restart, update or pull images, each as its own job.
- **Start order** chooses which VMs start when the host boots, in what order, and how long to wait after each: a database before the application that needs it, say. KVM Edge's agent starts them once per boot, and turns off libvirt's own autostart for them, since that starts every VM at once. The dialog says how the last boot went.
- **Guest**, while the VM runs, shows what the QEMU guest agent in it reports, read again every half minute:
  - its system and kernel, host name and time zone;
  - its addresses (useful for VMs on a bridge, which KVM Edge doesn't hand addresses to);
  - who's signed in;
  - each filesystem's use;
  - whether its filesystems are frozen, as a backup or snapshot that stopped part-way can leave them, with **Thaw them**.

  **Shut down from inside** and **Reboot from inside** ask the agent rather than send an ACPI button press, which some guests ignore. **Set its clock from the host** fixes the time after a pause or a restored snapshot. Without the agent channel, the panel offers **Add the channel**; it's also under **Add device**. The guest needs the agent itself: `sudo apt install qemu-guest-agent` on Debian or Ubuntu (VMs made from cloud images have it), or the VirtIO guest tools on Windows.
- **Use**, updated every few seconds while the VM runs: CPU as a share of the VM's vCPUs, memory in use, and disk and network traffic. Memory comes from the guest when its balloon driver reports it (Linux has one built in); otherwise the page shows what the VM holds on the host, and says so.
- **Settings:** name, vCPUs, memory, and whether the VM starts with the host. New vCPU and memory counts are saved in libvirt, and take effect at once when the VM runs and the new value fits within what it started with. Otherwise the page shows the new value "at next start": shut the VM down and start it again (rebooting from inside the guest isn't enough). A running VM can't be renamed. A VM that describes its vCPUs one by one or splits its memory into NUMA cells has to be changed with `virsh edit`, and the page says so.
- **Hardware**, every device in one table:
  - disks and CD-ROM drives, and network interfaces, with the actions below;
  - then everything else: controllers, display and video, input devices, serial ports and consoles, the guest agent channel, TPM, watchdog, random number generator, memory balloon, devices passed through from the host, and shared folders. KVM Edge shows these, and later phases add ways to change them.

  Each disk or interface the VM boots from shows its place in the boot order. An interface whose virtual cable is unplugged says so.
- **Restart needed.** A running VM's settings can differ from those saved in libvirt, for example after a change it couldn't take at once, or one made with `virsh edit`.
  - **Where it shows:** a **Restart needed** badge beside its state, and a list of each difference, such as "vCPUs: 2 now, 4 at next start", "CD-ROM drive sda: debian.iso now, empty at next start", or a device added or removed. A device attached to the running VM alone is "attached until the VM stops". The Hardware tab marks each device that changes **At next start**.
  - **What to do:** shut the VM down and start it again; a reboot from inside the guest isn't enough.
- **Definition:** libvirt's XML for the VM, read-only and for reference, as it runs and, if different, as saved. libvirt leaves passwords out of it, and KVM Edge blanks any that slip through.
- **Disks:** **Add disk** creates a new qcow2 volume in a storage pool (it only takes space as the guest fills it) or attaches a spare volume; **Grow** enlarges a disk that's a pool volume (disks never shrink: afterwards, grow the partition inside the guest, which cloud images do themselves at boot); **Detach** removes a disk from the VM but keeps its volume (and warns when it's the disk the VM boots from). CD-ROM drives take an ISO from your storage pools with **Insert**, **Change** and **Eject**; the ISO list says which VMs already use each one. A VM can have several drives, say an installer and Windows' drivers: **Add CD-ROM drive** and **Remove** need the VM shut down, because running VMs can't gain or lose one.
- **Disk settings:** **Settings** on a disk changes:
  - **Bus:** VirtIO, SCSI (virtio-scsi, added when needed), SATA, or IDE on older machine types. This needs the VM shut down. The disk gets a name to match (vda becomes sda), so the guest needs a driver for the new bus, and has to find its file systems by UUID or label. Windows has no VirtIO driver until you install one.
  - **Cache and I/O mode.** Native I/O needs a cache mode that bypasses the host's cache (none or direct sync).
  - **Freed space:** with discard, space the guest frees with `fstrim` shrinks the file on the host.
  - **Serial, and read-only.**
  - **Limits:** total IOPS and throughput.

  A running VM gets new limits at once, and the rest at its next start. KVM Edge edits total limits only; a disk with read, write or burst limits set elsewhere keeps them, and its limits are changed with `virsh`.
- **Boot order:** **Boot order** on the Hardware tab lists every disk, drive and network interface. Tick the ones to boot from and move them up or down; an interface boots over PXE when its network offers it. A running VM gets the new order at its next start.
- **Start once from…** starts a shut-off VM from one device this time only, as a boot menu would, to run an installer or a rescue disc. Its boot order stays as it was.
- **Other devices:** **Add device** on the Hardware tab adds, and each device's row changes or removes:
  - **the video card** (virtio, VGA, QXL, Bochs, ramfb or none), **the USB controller** (USB 3 or 2, or none once nothing uses USB), and **a sound card**;
  - **a random number generator**, fed from the host's `/dev/urandom`, and **a watchdog**, which resets, shuts down, turns off or pauses the VM when its guest stops answering;
  - **a tablet**, so the console's pointer follows yours, and **a serial console**, which the text console uses;
  - **a virtio SCSI controller**, for disks on the SCSI bus;
  - **a TPM**, emulated with `swtpm` (`sudo apt install swtpm swtpm-tools`), on a shut-off VM;
  - **a shared folder**: a directory on this host that a Linux guest mounts with `sudo mount -t virtiofs <tag> /mnt/<tag>`. It needs `virtiofsd` (`sudo apt install virtiofsd`) and a shut-off VM, and the VM gets shared memory for it. The folder can't be a system directory or a storage pool, or hold one, and the VM can change anything in it.

  A running VM gets the change at its next start.
- **CPU and memory**, on the Hardware tab, shows the CPU the guest sees and how far it can grow.
  - **Change CPU** sets:
    - **The model:** the host's own CPU (the default for new VMs, and the fastest), a copy of the host's CPU model, or a named model this host can run (libvirt lists them), which looks the same on any host. Windows may ask to be activated again after a change.
    - **The most vCPUs:** a maximum above what the VM starts with lets you raise its vCPU count in its settings while it runs.
    - **The topology:** sockets × cores × threads, which must multiply to that maximum, for software licensed per socket. Automatic leaves it to libvirt.
    - **Host CPUs:** a list such as `2-5`, to keep the VM on those. Optionally **pin** each vCPU to its own host CPU from the list, for steadier timing.
  - **Change memory** sets:
    - **The most memory:** a maximum above what the VM starts with lets its memory be raised while it runs. The guest needs its balloon driver for that (Linux has one; Windows needs the VirtIO drivers).
    - **The memory balloon:** on or off.
    - **Free page reporting:** the guest hands memory it isn't using back to the host.

  The settings dialog's vCPU and memory counts stay below a maximum you've set, and go up together past it. A VM that sets out each vCPU or NUMA cell in detail keeps its count and topology; change those with `virsh edit`. A running VM gets new CPU and memory settings at its next start, and the page lists them under **Restart needed**.
- **Firmware and machine**, on the Hardware tab, shows the firmware (BIOS or UEFI, and Secure Boot), the machine type, the firmware variables file, and whether the VM has a TPM. **Change**, on a shut-off VM, changes:
  - **The firmware:** a system installed with BIOS won't start with UEFI, or the reverse, and the dialog warns before you switch.
  - **Secure Boot:** this needs UEFI and a q35 machine type.
  - **The machine type:** it can be updated to the newest version of its kind (q35 or the older i440fx). Windows may ask to be activated again.

  New firmware, or Secure Boot turned on or off, starts with fresh firmware variables. The old file is kept beside it, renamed. With a TPM, disk encryption tied to it, such as BitLocker, may ask for its recovery key afterwards. Deleting a VM deletes its TPM and the keys in it, and the delete dialog says so.
- **Booting from an installer.** **Boot from it** on a drive with a disc puts it first in the boot order, with the VM's other disks after it.
  - **While the installer is first:** the page says the VM starts from the installer, and offers **Boot from the disk first** for when the system is installed.
  - **For a VM that only falls back to its disc** (the way new VMs are made): the Hardware tab says so.
  - **On a running VM:** the new order takes effect at its next start.
- **Network interfaces**, with each one's network and KVM Edge address: **Add interface** on any libvirt network, **Move** to another network (keeping the MAC address, so a KVM Edge address follows if you move it back), and **Remove**, which names the port forwards and websites that stop reaching the VM.
  - **Settings** on an interface changes:
    - **Model:** VirtIO, Intel e1000e or e1000, or Realtek RTL8139. This needs the VM shut down.
    - **The virtual cable:** plugged in or not. The dialog says which port forwards and websites stop while it's unplugged.
    - **MAC address**, with **New** for a random QEMU address. This needs the VM shut down, and another VM can't already be using it. A KVM Edge address follows the new MAC address, saved as a revision for you to apply.
    - **Limits:** download and upload, in Mbit/s.
    - **MTU**, for interfaces on a network or bridge.

    A running VM gets the cable and limits at once, and the MTU at its next start. VLAN tags aren't offered: libvirt applies them only on Open vSwitch bridges, and KVM Edge's networks are Linux bridges.

- **Delete**, for a shut-off VM. It removes the VM from libvirt with its firmware variables (UEFI), saved state, and snapshot list. You choose which disks go too, including the cloud-init seed of a VM made from a cloud image; installer ISOs in its CD-ROM drives always stay. A VM with external snapshots (see below) has to have them deleted first, so their files go too. Only volumes in a libvirt storage pool can be deleted, and only when no other VM uses them, directly or as the base image of its disk, so KVM Edge never removes a file it didn't get from libvirt. You can also remove the VM's KVM Edge address, port forwards, and websites in the same step; that's saved as a revision for you to apply.
- **Console**: the VM's screen or its serial console in the browser. See [Console](#console).
- **Snapshots**: take one, revert to it, or delete it. See [Snapshots](#snapshots).

Disk and interface changes apply to the running VM at once where it allows, and are always saved for its next start; when the running VM can't take a change, the page says it applies at the next start.

### Storage

The **Storage** page shows libvirt's storage pools with their free space, and each pool's volumes with their size and the VMs that use them. On a host without pools, it offers to create libvirt's usual two: `default` for disk images in `/var/lib/libvirt/images`, and `isos` for installer ISOs in `/var/lib/libvirt/isos`.

**Add pool** points libvirt at more storage:

- **A directory on this host**, such as a second disk mounted at `/srv/vms`. An existing directory is used as it is, and the disk images and ISOs already in it show up as volumes, ready to attach to VMs; a new directory is created inside an existing one. Since a pool's files can be deleted or given to a VM, KVM Edge refuses directories that would expose the system's own files, also after following links: `/`, `/etc`, `/usr`, `/boot`, `/root`, `/run`, `/tmp` and the like, KVM Edge's state, `/var` outside `/var/lib/libvirt`, libvirt's own `/var/lib/libvirt/qemu`, a home directory itself (use a directory inside it), hidden directories, and directories inside or around another pool.
- **An NFS share**, which libvirt mounts itself, now and whenever the host starts, by default at `/var/lib/libvirt/pools/NAME`. The host needs an NFS client (`sudo apt install nfs-common`), and the server has to let it read and write as root (`no_root_squash`) or as libvirt's `libvirt-qemu` user. A pool that doesn't start, because the share can't be mounted, say, isn't kept.

- **An SMB (Windows or Samba) share**, mounted like an NFS share, by default at `/var/lib/libvirt/pools/NAME`.
  - The host needs `cifs-utils`.
  - Give a user name and password, or leave them empty for guest access. The agent keeps them in a file only root can read (`/etc/kvm-edge/smb/NAME.credentials`), never in libvirt's pool settings. Removing the pool deletes the file.
  - The share is mounted for libvirt's `libvirt-qemu` user, so that account on the server needs read and write access. It's mounted with `nobrl`, which qemu's image locks need over SMB.
- **An LVM volume group** that already exists. KVM Edge never formats or partitions anything for it. Its logical volumes show up as volumes, and new disks in it are raw logical volumes, attached as block devices.
  - A group is only offered while the host doesn't use any of its volumes: mounted, swapped on, or open for anything but a VM. A group with thin volumes isn't offered either.
  - Give VMs a volume group of their own, so the host's own volumes can't be deleted or attached from the Storage page. Deleting a volume someone has open is refused.

Each running pool has **Rescan**, which looks again for files or volumes added outside KVM Edge, and **Stop**, when no running VM uses it. Thin-provisioned disks use less than their size, so a pool's bar also says what its volumes could grow to, and how far past the pool's size that is when they're overcommitted.

**Remove** on a pool no VM uses stops libvirt using it (and unmounts an NFS share), but never deletes its files: add the pool again to get them back. A stopped pool has a **Start** button.

- **Download** has the host fetch a file over HTTPS from a public address, up to 64 GiB. Redirects must stay on HTTPS, and every address the download connects to must be a public one, after DNS and after any redirect: the agent runs as root on your network, so a link can't make it fetch from this host, your LAN, or a cloud provider's metadata address. Paste the file's SHA-256 from the download page and KVM Edge deletes the file if it doesn't match.
- **Upload** sends a file from your browser, with a progress bar. Over an SSH tunnel that's as fast as your connection, so for large ISOs a download on the host is usually quicker. The UI writes the file to its own state directory, and the agent copies it into the pool, opening it without following links.
- **New volume** creates an empty qcow2 or raw volume, and **Delete** removes a volume no VM uses, directly or as the base image of another volume.

**Copying, converting, moving and cloning disks** each run as a task on the Tasks page, with `qemu-img` (`sudo apt install qemu-utils`):

- **Copy**, beside a volume, copies it into a directory pool as qcow2 or raw, or into an LVM pool as a raw logical volume of the disk's size. This also brings in disks from other hypervisors: upload or download a VMware (`.vmdk`), VirtualBox (`.vdi`) or Hyper-V (`.vhdx`, `.vhd`) disk, then copy it to qcow2.
  - Backing files are folded in, so the copy stands on its own.
  - The pool must have room for it, as `qemu-img measure` works it out.
  - A disk a running VM uses isn't copied, since the copy wouldn't be consistent.
- **Move**, beside a shut-off VM's disk on its **Hardware** tab, copies the disk to another pool or format and points the VM at the copy. It can also delete the disk where it was, unless something else still uses it. A VM with snapshots or a saved state keeps its disks where they are, since those refer to them.
- **Clone**, on a shut-off VM's page, makes a new VM with its settings and full copies of its disks.
  - The clone gets a new UUID and new MAC addresses, and a copy of its UEFI settings.
  - CD-ROMs and read-only disks are shared with the original. Its cloud-init seed is left out.
  - Its TPM starts empty.
  - Inside, the clone is still the same system: change its host name, machine ID and SSH host keys before both run on one network.

Disk images can name other files: a backing file, a separate data file, or a VMDK's other parts. KVM Edge follows those one at a time before `qemu-img` reads them. It only copies an image whose files are all plain files in storage pools, so a disk brought in from elsewhere can't copy the host's own files into a volume.

**The ISO library:**

- **Finding a volume.** With more than a few volumes, a search box finds them by name, and **ISOs only** hides disk images.
- **Checksums.** Each ISO can show its SHA-256, to compare with the one on its publisher's download page.
  - A download's checksum is worked out as it arrives, and checked against the one you gave, if any.
  - For any other ISO, **Check its SHA-256** works it out in the background, as a task you can cancel.
  - The agent remembers each checksum only while the file is unchanged, and forgets them all when it restarts.
- **Windows drivers.** The Download dialog fills in the address of the Fedora project's VirtIO driver ISO for Windows guests (`virtio-win.iso`). It publishes no checksum list beside it, so there's none to check.

Downloads and uploads run in the background, so you can leave the page; the page lists them with their progress and lets you cancel them. ISOs are readable by everyone on the host; disk images stay readable by root only, and libvirt gives them to a VM when it starts.

### Create VMs

**New VM** on the **Virtual machines** page makes a VM in one form:

- **From a cloud image**: Debian 13 or 12, or Ubuntu 24.04 or 22.04. Choose **Download** beside an image the first time: the host fetches it from `cloud.debian.org` or `cloud-images.ubuntu.com` over HTTPS and checks it against the checksum list the distribution publishes beside it, deleting it if they differ. The VM's disk is a copy-on-write layer over the image, so the image stays unchanged for the next VM (and can't be deleted while a VM is built on it). You give a user name, your SSH public keys, and optionally a password for the console; cloud-init sets them up at first boot, along with the host name and the QEMU guest agent. The user gets `sudo` without a password, and SSH accepts keys only.
- **From an installer ISO** in your storage pools, for any system. **Linux or BSD** gets virtio devices; **Windows** gets devices its installer knows (SATA, e1000e), UEFI with Secure Boot, and an emulated TPM when the host has `swtpm` (`sudo apt install swtpm swtpm-tools`). The VM boots from its disk and falls back to the ISO while the disk is empty, so an installed system starts by itself; install it through the VM's **Console** in the browser. A Windows VM can also get a **Drivers ISO**, such as the VirtIO drivers (see [Storage](#storage)), in a second CD-ROM drive.

On a KVM Edge network, the form reserves the VM's address (the next free one is filled in), and saves it as a revision. Because these networks only give addresses to reserved MAC addresses, the VM waits: **Apply and start** applies the revision and then starts it, so its first boot finds its address. On a bridged network or libvirt's own networks, the VM starts at once.

New VMs are q35 machines with the host's CPU model, a serial console, the guest agent channel, and spare PCIe slots so disks and interfaces can be added while they run. Their graphical console listens only on a local socket, never on a network port. UEFI firmware needs the `ovmf` package. KVM Edge creates VMs on x86-64 hosts only for now.

KVM Edge never gives a VM a volume whose qcow2 base image lies outside libvirt's storage pools. A qcow2 file names its own base, so a hostile image, or a raw disk a guest has written a qcow2 header into, could otherwise point at `/etc/shadow` or a host disk.

### Console

**Console** on a running VM's page shows the VM in the browser, in two views:

- **Graphical**: the VM's screen, through noVNC. Click the screen to type into it. If the display has a password, the page asks for it. A VM whose display uses SPICE needs virt-manager, or its display changed to VNC.
  - **Keys:** **Send Ctrl+Alt+Del**, and **Other keys…** for combinations the browser or your own computer would keep: Ctrl+Alt+Backspace, Ctrl+Alt+F1 to F7 for Linux's text consoles, Alt+Tab, Alt+F4, the Windows key, Print Screen and Escape. Keys go to QEMU as they're pressed, so the guest's own keyboard layout applies, as with a real keyboard.
  - **Type text…** types text as key presses, for installers and sign-in screens that don't take a paste (it assumes a US keyboard layout in the guest).
  - **Clipboard** shows what the VM copies, and **Send to the VM** puts text on the VM's clipboard to paste there. It needs QEMU's clipboard agent in the VM, which **Add the clipboard agent** adds (libvirt 8.4 and QEMU 6.1 or later: Debian 12, Ubuntu 24.04), and `spice-vdagent` running in the guest (Linux desktops) or the SPICE guest tools (Windows). A VM that's running gets it at its next start. Without it, **Type text…** still works.
  - **Display**, remembered for the next console:
    - **Fit to window** scales the screen to the page;
    - **Resize the VM's display to match** asks the guest to change its resolution to the window's size, which needs a guest that allows it;
    - **View only** watches without sending keys or the mouse;
    - **Quality** trades sharpness for bandwidth on a slow link.
  - **Full screen** fills the monitor.
- **Pop out** moves either console into a window of its own, without KVM Edge's sidebar, and the page goes back to the VM. Allow pop-ups for KVM Edge if the browser blocks it.
- **Text**: the VM's serial port, for systems that send their console there, as Linux does with `console=ttyS0` (KVM Edge's cloud images do). Sign in with the console password set when the VM was created. It understands what shells and full-screen programs like editors and `top` send. The size in the bar is the console's in characters; hover over it for the `stty rows … cols …` command that makes programs use all of it. A serial port has one reader, so opening the text console in a second tab closes it in the first.

The agent opens the VM's console as root and passes the open connection to the UI, which carries it to the browser over a WebSocket. The UI never gets access to qemu's or libvirt's sockets itself, and the agent opens only what libvirt reports for that VM: the socket libvirt made for its display (`/var/lib/libvirt/qemu/domain-*/vnc.sock`), a VNC port qemu listens on, or a `/dev/pts` pty. Opening a console needs a signed-in session. The WebSocket accepts only the UI's own pages and a single-use ticket that expires after 30 seconds, and the console closes when you sign out.
- **Limits:** up to 8 consoles can be open at once, and up to 4 of them on one VM's screen.
- **Sharing a screen:** everyone watching the same screen sees what the others type, and the bar says how many other windows have it open.

noVNC (MPL 2.0) is the only third-party code in KVM Edge: release 1.7.0, unchanged, in `static/vendor/novnc` with its licences and a note on checking it against the release.

### Snapshots

**Take snapshot** on a VM's page saves its disks and settings, and its memory when it's running, so **Revert** later brings it back exactly as it was, running or shut off. Everything that happened since is lost when you revert, so take another snapshot first if you might want it. **Delete** removes a snapshot and leaves the VM as it is.

KVM Edge picks how snapshots are kept, and the panel says which:

- **Inside the qcow2 disks** (internal snapshots) for a VM that boots with BIOS and has only qcow2 disks, which is every Linux VM made from a cloud image or ISO in KVM Edge. Taking one of a running VM pauses it while its memory is saved, a few seconds per GiB.
- **In separate files** (external snapshots) for VMs that boot with UEFI, as Windows VMs do, or have raw disks; libvirt can't keep snapshots inside those. Each disk continues in a new qcow2 file next to it in its pool, on top of the snapshot, and a running VM's memory goes to `/var/lib/libvirt/qemu/snapshot-memory`. Reverting to these needs libvirt 9.9 or newer (Debian 13 and Ubuntu 24.04 have it); on older hosts the panel explains why there's no **Take snapshot** button. Deleting one merges its file back, which takes a while for large disks.

CD-ROMs, read-only disks, and shared disks aren't part of a snapshot.

- **A tree:** snapshots are listed under the one they were taken from, so after reverting to an older one and taking another, both branches show. Each says how many follow from it, and deleting one keeps those, attached to the one before it.
- **What the disks are built on:** for external snapshots, the panel lists each disk's files, newest first (`vda: web.next → web.base → web.qcow2`). Each holds what changed since the one after it.
- **Disks only, and freezing the guest:** an external snapshot of a running VM can leave its memory out. It's smaller and quicker, and reverting to it starts the VM from its disks, shut off. With the QEMU guest agent running in the VM, **Freeze the guest's filesystems** flushes and freezes them while it's taken, so they're consistent; without it, they're as after a power cut. Internal snapshots of a running VM always keep its memory.
- **Deleting an external snapshot** merges its files into the disks. That runs as a task on the Tasks page, with libvirt's progress, and the snapshot is marked **Merging** until it's done. If it fails, the task says which files each disk is on now.

### Backups

The **Backups** page makes full copies of VMs: their disks and their definition, plus UEFI variables and TPM state when they have them, so a VM can be restored on this host or a new one. Back up any VMs by hand with **Back up now** (also on each VM's page), or add **schedules**: daily or weekly at a time of day in the host's time zone, for chosen VMs or all of them, keeping the last few backups of each. A backup the host was off for runs once when it's back. Backups run one at a time; the page shows progress, and each can be cancelled.

- **Encrypted, always.** Before using backups, set a **passphrase**. Each backup is compressed (with `zstd`, when installed) and encrypted on this host with `openssl` (AES-256, the key derived from the passphrase with PBKDF2), so it's safe on any storage. An HMAC beside it lets a restore spot a damaged or altered backup before it creates anything. The host keeps the passphrase, readable by root only, so schedules can run. **Keep a copy elsewhere**, such as in a password manager: restoring on a new host needs it, and if it's lost, so are the backups. Changing it applies to new backups; older ones still need the old one.
- **Consistent copies.** A running VM keeps running: libvirt's backup job (`virsh backup-begin`, libvirt 7.2 or newer) copies every disk as it was at the moment it started. When the QEMU guest agent runs in the VM, its filesystems are frozen for that moment, so they're clean; otherwise they're as after a power cut, which journaling filesystems and databases recover from. A shut-off VM's disks are copied with `qemu-img`, and the VM can't be started until that's done. Base images are folded in, so a backup doesn't depend on anything else.
- **Destinations:**
  - **A directory on this host**: another disk, or a NAS share mounted here (NFS or SMB). Not a home directory, which the agent can't see.
  - **SFTP**, such as a storage box or another server. KVM Edge shows the server's key fingerprint to confirm once, makes its own SSH key for the destination, and shows the public half to add to the server's `~/.ssh/authorized_keys`. Accounts limited to SFTP work.
  - **FTP**, with TLS (FTPS) unless you turn it off.
  - **S3-compatible storage**: Amazon S3, Wasabi, Akamai (Linode), Backblaze B2, Cloudflare R2, MinIO, and others. Use keys for the bucket only, allowed to list, read, write, and delete objects. Large backups upload in parts.

  Give a destination a **speed limit** in Mbit/s to leave room on the connection for everything else: backups to it and restores from it go no faster, on average. About half the connection's upload speed is a good start.

  **Test** writes, lists, reads, and deletes a small file. Passwords and secret keys stay on the host; the UI is only told they're set.
- **Alerts.** Under **Alerts**, have a failed scheduled backup send a message to a webhook (Slack or Mattermost, Discord, ntfy, or plain JSON for your own tools), an email through your mail server (STARTTLS or TLS; with Gmail or Microsoft 365, an app password), or both. Failures of backups made by hand, and a message for every scheduled backup that finishes, are there to turn on too. Alerts are retried a few times; the panel shows how the last one went, and **Send a test** checks the settings. The same webhook and email carry the host's other [alerts](#alerts). A webhook's URL often contains its secret, so, like passwords, it stays on the host.
- **Room to work.** Disks are copied to a work directory (`/var/lib/kvm-edge-agent/backup-work` unless you choose another), then compressed, encrypted, and sent as they're read, so it needs room for the VM's disks once. KVM Edge checks before starting.
- **Incremental backups**: a schedule can make a full backup only every so many runs, with the ones between holding just what changed since the one before, which is much faster and smaller for a large disk that changes little. libvirt tracks the changes with a checkpoint on the VM (it needs a running VM, qcow2 disks, and libvirt 7.2 or newer; others get full backups). Restoring one downloads it and each backup it builds on, back to the full one, and puts them together with qemu-img. Older backups that newer ones need are kept past the schedule's count until they aren't, and can't be deleted first.
- **Restore** from a destination's list of backups. It creates a VM, shut off, with its disks in the storage pool you choose. If the original VM still exists, the copy gets a new UUID and new MAC addresses; otherwise it comes back as it was. Or **replace** the original with its backup, as after an upgrade gone wrong: shut it off first, and delete any snapshots. Each restored disk is written beside the one it replaces and takes its place, with the same path, owner, and mode, only after the whole backup has been downloaded and checked, so a damaged or interrupted restore leaves the VM as it was. A network it used that isn't on this host is left in its definition: use **Move** to connect it elsewhere.

**Compose stacks** are backed up the same way, to the same destinations, with the same passphrase, and appear in the same lists. Use **Back up** on a stack's page, choose stacks in **Back up now**, or add them to a schedule (chosen stacks, or all of them including ones added later).
- **What's in one:**
  - the stack's files as KVM Edge keeps them (`compose.yaml`, the override file, the `.env` and its settings);
  - its history's revisions, without their `.env` values;
  - the images its containers run, by ID and registry digest;
  - its named volumes' files.
- **What you can add**, in the **Backups** panel on the stack's page:
  - **Bind-mounted files and directories**, chosen one by one. Only the stack's real bind mounts can be chosen, and not every one: system directories, Docker's directory, sockets, and directories as broad as `/srv` are refused. A choice that's no longer a bind mount is left out, with a note.
  - **Its images** (`docker save`), for a host that can't pull them. This makes the backup much larger, and needs room in the work directory.
- **Consistency**, also in that panel:
  - **Live** (the default): the stack keeps running and the backup says "Live". Its files may be from different moments, which a database may not survive.
  - **Stop it while its data is copied**: its running containers are stopped (dependents first), the data is copied, and they're started again in dependency order. This is consistent, with a short outage. They're started again if the backup fails, too, and after an agent restart.
  - **Database dumps**, made first while it runs: the database's own consistent export, using the credentials in the container's environment (`POSTGRES_USER`, `MYSQL_ROOT_PASSWORD`, `MONGO_INITDB_ROOT_USERNAME`, `REDIS_PASSWORD`).
    - **PostgreSQL** with `pg_dumpall`, **MySQL and MariaDB** with `mysqldump` or `mariadb-dump`, **MongoDB** with `mongodump`.
    - **Redis** gets `SAVE`, so the snapshot in its volume is whole.
    - A failed dump fails the backup, rather than leaving a copy that looks fine but isn't.
- **What isn't in it:** a Git token. It's sealed with a key only this host has, so the stack's settings are saved without it.
- **Restore as a new stack**, from a destination's list, brings a stack back beside the original, under a new name: a separate Compose project with its own network and volumes. The original is never touched.
  - **Preview first.** It reads the start of the backup and shows what the new stack would have: its volumes (as the new project's), where each bind mount's data goes, its dumps and images, and its published ports, with any already in use. Change a host port so the copy can run beside the original, or empty it not to publish it. The change is written to the new stack's override file.
  - **The whole backup is checked before anything is written**, then read again to write: the files, through the usual checks; its volumes, made new; bind-mounted data under the new stack's directory (in the same place for ones in the original's directory, in `restored-binds/` for the others, whose compose entries you then point there); dumps in its `dumps/` directory, to import by hand; and images, loaded with `docker load`. If anything fails, or the agent restarts, the new stack and its volumes are deleted.
  - Start it at the end, or leave it to check first.
- **Replace STACK** puts a stack back as its backup had it, in place, as after a bad upgrade or lost data. A preview shows what's replaced (its files, each volume's files, each bind mount), and you type the stack's name to go ahead.
  - **The whole backup is checked first.** The stack is taken down, its files saved as a new revision (what it had stays in its history), and each volume's and bind mount's data written beside what's there. Only once all of it is written and checked is each swapped in.
  - **If anything fails, or the agent restarts,** what was there is put back, with the files of the revision before, and the stack started again if it was running.
  - A bind mount that's no longer one of the stack's isn't written over: its data goes in the stack's `restored-binds/` directory.
- **Rehearse** restores a stack's backup as a throwaway stack with no published ports, starts it, waits up to three minutes for its containers to run (and be healthy, where they have a health check), then deletes it and its volumes. It shows whether the backup really brings the stack back, without touching it.
- **Restore a volume** brings back one of its volumes as a new volume, and **Details** shows what a backup holds.
- **Verify**, for any backup (VM, stack or volume), downloads it, checks its HMAC, decrypts it and checks every entry against its index and manifests, writing nothing. Try it now and then, so a damaged backup is found before it's needed.

**Docker volumes** can be backed up on their own too, with **Back up** in the Containers page's volumes list.
- **Plain local volumes only.** One that mounts NFS or a device, or uses another driver, is backed up where its data really is.
- **What's kept:** files, directories and symbolic links, with their owners (by number, as the containers using them expect), modes and times, and a manifest with each file's SHA-256. Sockets, pipes and device files are left out, with a note.
- **Live copies aren't consistent.** A volume whose containers keep running is copied as it changes, and the backup says so ("Live"). A database's files copied that way may not be usable: stop it first for a consistent copy.
- **Restore** a volume's backup, or one volume of a stack's, **as a new volume**. Restoring never writes over one. The archive is checked as it's unpacked:
  - nothing can land outside the new volume, even through a link;
  - setuid and setgid bits are dropped;
  - what was written must match the manifest, and the HMAC must match.
  If anything fails, the new volume is deleted.

Each backup is two files, `NAME.UUID.TIME.SCHEDULE.kvmbackup` (a stack's: `NAME.stack.TIME.SCHEDULE.kvmbackup`; a volume's: `NAME.volume.TIME.manual.kvmbackup`) and its `.json` index. Deleting a destination or a schedule keeps its backups. Restoring by hand, without KVM Edge: `openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -in FILE | zstd -d | tar x` (leave out `zstd -d` if the index says no compression).

### Containers

When Docker is installed (Ubuntu's or Debian's `docker.io`, or Docker's own `docker-ce`), as the installer does if it's missing, the **Containers** page lists its containers, grouped by Compose project, with their state, published ports, and CPU and memory use. Start, stop, restart, pause, or remove them, read their logs, or open a **Shell** in a running one: bash when the image has it, sh otherwise, in a terminal that resizes with the window. Under **Images**, pull images by name with progress, see which containers use each, and remove the ones nothing uses.

**A container's page.** Click a container's name to see it in detail:
- **Overview:** its image, the image's digest and platform, when it was created and started, its restart policy and how often it restarted, and its health with the last check's output.
- **Command:** its entry point, command, working directory and user.
- **Ports and networks:** who can reach each published port, and its addresses and aliases on each Docker network.
- **Storage:** volumes, host paths and tmpfs mounted in it, and whether each is read-only.
- **Limits and privileges:** memory, CPUs and processes, and a warning for privileged containers, extra capabilities and passed-through devices.
- **Environment and labels:** names are shown, values aren't, as they often hold passwords. **Show values** shows them, and the audit log records who did. Labels and command-line arguments that look like secrets (`--password=…`, `API_KEY=…`, a password in a URL) show as •••.

**New container** creates a standalone container from an image on this host:
- **What runs:** its name, and a command instead of the image's own.
- **Published ports:** one a line, as `docker run -p` takes them. Without an address a port is published on 127.0.0.1, this host only, to reach with a website or an SSH tunnel. A port on every address or a public one, or the host's network, is created only once you accept it, as for a stack; **Publish ports on 127.0.0.1 instead** rewrites them.
- **Storage:** named volumes, host paths (`:ro` for read-only) and tmpfs. A host path has to exist, and the host's system directories, Docker's and libvirt's data, and `/var/run` with Docker's socket aren't offered.
- **The rest:** environment variables, a network, memory and CPU limits, a health check, and a restart policy (unless stopped by hand, by default).

- **Devices and privileges:**
  - **Host devices:** character devices only. These are a GPU's `/dev/dri` nodes (Intel and AMD video acceleration), serial ports such as `/dev/serial/by-id/…`, cameras, sound, HID, I2C, GPIO, `/dev/net/tun` and raw USB devices.
    - **Read-only or read-write:** never with mknod.
    - **Shared with VMs:** each device is followed to the hardware behind it, and refused when a VM has that hardware (for example, a USB stick given to a VM) or the host needs it. A VM is refused, the same way, what a container has.
    - **Disks:** never; give a disk to a VM, or bind its file system in as a path.
  - **NVIDIA GPUs:** all of them, or a number, through Docker's device requests. Needs the NVIDIA Container Toolkit (`nvidia-container-toolkit`, then `sudo nvidia-ctk runtime configure --runtime=docker`).
  - **Added capabilities** from a fixed list (such as `NET_ADMIN`), and **privileged mode:** each has to be accepted by name before it's saved, as a public port does, since anything that takes over the container gets them too.

KVM Edge labels the containers it creates `kvm-edge.managed=1`.

**Changing a container.** Docker can't change most settings of a container that exists, so KVM Edge makes it again. On a standalone container's page:
- **Edit** opens its settings, environment values included. Reading them is noted in the audit log. You see what changes before **Recreate**. Recreating:
  1. stops the container, giving it the time you set;
  2. keeps it, stopped, as `NAME.previous`;
  3. makes the new one and starts it;
  4. checks it comes up: healthy if it has a health check (its own or its image's), still running after a few seconds if not.

  If it doesn't come up, the new one goes and the old one is back as it was. Volumes and host paths keep their data; anything else written inside the container is lost. Containers with settings KVM Edge doesn't edit, such as privileged mode, capabilities, devices or several networks, aren't recreated, and their page says which.
- **Update image** pulls the image's tag again. If there's a newer image, it recreates the container with the same settings. The old container keeps the old image, so it isn't cleaned up while you might roll back.
- **Roll back** swaps the container with the one it replaced. The newer one is kept as `NAME.previous` in turn. Remove `NAME.previous` from the containers list once you're happy.
- **Clone** creates a new container with the same settings, except published ports, which would clash. It shares the named volumes and host paths.
- **Rename** renames it, and its `NAME.previous` with it.

Containers of a Compose project are changed in their stack instead; they can be cloned.

**Networks.** The **Networks** panel lists Docker's networks with their subnets and the containers on each. Containers on the same network reach each other by name.
- **New network** makes a bridge network. It can be **internal**, so containers on it reach each other but nothing else. Its subnet and gateway are yours to choose, or Docker's. A subnet you choose has to be private, and clear of Docker's other networks and of the host's interfaces, routes and libvirt networks, so containers can still reach the LAN and the VMs.
- **Connect** adds a running or stopped container to a network, with aliases (other names it's reached by there) and a fixed address in the network's subnet. The × beside a container disconnects it.
- **Remove** removes a network nothing is on. Docker's own networks, and a stack's (which Compose removes with it), stay.

**Volumes.** The **Volumes** panel lists Docker's volumes with the containers that mount them, and where. Volumes no container uses, even a stopped one, are marked **Not used**: candidates to delete once you're sure nothing needs their data.
- **Measure sizes** asks Docker for each volume's size. It's on request because Docker reads every file to work it out.
- **New volume** makes an empty one.
- **Delete** deletes an unused volume and its files. Like other deletions, it shows what goes first. A volume in use can't be deleted.

KVM Edge doesn't browse a volume's files: reach them through a container that mounts it, with its **Shell**.

**Images.** Beside each image:
- **Details** shows its tags and digests, platform, size, command, ports and volumes, the environment it sets, the containers using it, and its layers with the step that made each.
- **Tag** gives it another name: to push it to a registry, or keep this version under a name of its own.

**Check for updates** asks each tag's registry which image the tag names now. A tag with a newer image gets **Pull it**. Containers using the image change once they're recreated (**Update image** on a container's page does both). Below the list:
- **Remove unnamed** removes old versions left behind by pulls and builds.
- **Remove unused** removes every image no container uses, even a stopped one, named or not.
- **Clear build cache** deletes Docker's cache of build steps.

Each shows what goes before anything does.

**Building images.** **Build image** builds from a Dockerfile.
- **Where the files come from:**
  - **A stack's folder**, its own files or its Git checkout: files KVM Edge already keeps.
  - **An archive from your computer:** a `.tar`, `.tar.gz` or `.tar.xz` of up to 1 GiB, such as `tar czf app.tar.gz -C app .`. Every entry is checked first: nothing outside the archive's own folder, no links out of it, nothing but files, folders and links, and at most 4 GiB and 100,000 files unpacked. It's unpacked into a folder only the agent can use, and deleted when the build ends.
  - **Folder inside it** and **Dockerfile** say where in either the build's files are.
- **The image:** name it, such as `myapp:1.0`, with a registry's address to **push** it there, using the login kept under Registries.
- **Build arguments** go one per line. They're left out of the audit log and the build's output, but Docker keeps them in the image's history, so don't pass secrets that way.
- **Options:** **Pull newer base images first** and **Build every step again** (no cache).
- **How it builds:**
  - **BuildKit** (`docker buildx`) when it's installed, otherwise the classic builder.
  - **Platforms** such as 64-bit Arm can be chosen when the builder supports them (with QEMU's binfmt support for foreign ones). Several at once need a push, since Docker keeps one platform per tag on this host. They also need a builder with the `docker-container` driver; **Create one** makes it.
  - **A memory or CPU limit** means the classic builder, which can apply them; BuildKit can't limit a single build.
  - **Stop it after** ends a build that takes too long (60 minutes unless you say otherwise).
- **While it builds:** the output shows under Images, and **Cancel** stops it.

**Registries.** Under **Registries**, **Add login** signs in to a private registry, such as `ghcr.io`, a cloud registry or your own:
- **The login:** a user name, and a password or (better) an access token with only the rights needed.
- **Where it's kept:** Docker checks the login with the registry first. KVM Edge keeps it where Docker's client and Compose look for it, root's only, so pulls of private images work for containers and stacks alike.
- **What the browser sees:** registries and user names. Passwords and tokens stay on the host, and the audit log never records them.
- **Each login:** **Test** checks it again; **Sign out** deletes it.
- **Browse tags** lists a repository's tags, on Docker Hub or a registry with a login, and pulls the one you choose.
- **Push** on a tagged image sends it to the registry its name starts with. Tag it with a registry's name first to push it there.

**Logs, processes and shells.**
- **Logs** shows a container's last 100 to 2000 lines:
  - errors (stderr) are marked in red, and can be shown alone, or only the output (stdout);
  - Docker's times are shown or hidden;
  - **Search** filters the lines;
  - **Follow** reads them again every two seconds;
  - **Download** saves them as a text file.
- **Processes**, on a running container's page, lists what runs in it, as `ps` shows it.
- **Shell options**, under the shell, choose the shell (bash or sh by default, or sh, ash, bash or zsh), the user (a name or number, with an optional `:group`) and the working directory, and open a new shell with them. Each window has its own shell. The link there opens another in a new window. The audit log records the choices.

**Stacks** are Compose projects KVM Edge keeps: paste a `compose.yaml` and an optional `.env`, and Compose checks them before they're saved. Start, update (pull newer images and make changed containers again), restart, stop, or remove a stack, with Compose's output shown as it runs. Each stack's files are in `/var/lib/kvm-edge-agent/stacks/NAME/`, readable by root only; relative paths such as `./data` are there too. Projects started elsewhere with `docker compose` are listed but left alone unless you adopt them. Stacks need Compose v2, which the installer adds: `docker-compose-v2` with Ubuntu's or Debian's Docker, or `docker-compose-plugin` with Docker's packages.

**A stack's page** (**Open** beside it) shows it as Compose reads it:
- **Services:** each service's image or build, its containers' states, ports, what it waits for, and its mounts.
- **Start order:** a map of what starts first, from `depends_on`, and which services wait for another to be healthy.
- **Worth a second look:** a privileged service, the host's processes, powerful capabilities, Docker's socket or a system directory mounted, or an image without a fixed version.
- **Compose's reading:** the files merged with `.env` filled in. Environment values, build arguments and secret-looking labels are hidden.
- **Edit:** the editor has three files:
  - `compose.yaml`;
  - an optional `compose.override.yaml`, read after it as Compose reads one;
  - the `.env`.

  It also lists the profiles the files name, to choose which run.
  - **Check** asks Compose what it makes of the files without saving them.
  - **Save**, or **Save and update**, checks them again and keeps them.

  What's typed survives the page's refreshes. The chosen profiles are kept with the stack and passed to every Compose command.

**A stack's history**, on its page, keeps every save as a revision. A stack saved before this release starts with its files as they were.
- **Changes** shows what each revision changed: the compose and override files line by line, the profiles, and which `.env` variables were added, removed or changed. Values aren't shown, and aren't kept as text: they're encrypted with a key only root can read, so a copy of the history doesn't hold the secrets.
- **Deployments** list each start and update: who ran it, with which revision, how it ended, and the image each service ran, by ID.
- **Roll back** saves an old revision's files again as a new revision, after showing what changes. With **Start it now**, the images it last ran with are put back under their tags if they're still on this host, and it's started without pulling: a broken update is undone even when the tag has moved on.

**Adopting a project started elsewhere.** Compose projects started with `docker compose` outside KVM Edge are listed under Stacks, and left alone until you choose **Adopt**.
- **What's read:** KVM Edge reads the compose files and `.env` the project's containers say they were started from, where they are. That works when the agent can read them: not in home directories or `/root`.
- **What's checked:** every container agrees on where it came from, and Compose can read the files. Each container's service, image and mounts are compared with the files, and the dialog shows any difference before anything is taken in.
- **Adopting** copies the files into a stack of its own. The project keeps its directory, so `./data` and the data in it stay where they are. The originals aren't changed, and changes made in KVM Edge don't change them. Files that changed after the review are refused, so review again.
- **Removing it later** sets aside KVM Edge's copy only.

**One service at a time.** On a stack's page, each service shows its containers' state and health (healthy, starting or unhealthy, for services with a health check). Its **Actions** do one thing to that service alone, in the background, with the output under **Jobs**:
- **Start** (with what it waits for), **Restart** or **Stop**.
- **Pull its image again**, or for a service built here **Build its image again**, pulling the base image. Neither restarts anything; **Recreate** then swaps its containers for ones from the new image, and leaves the other services alone.
- **Run it as this many containers** (0 to 20). A service with a fixed container name or a fixed host port can only have one container. The stack's next start or update goes back to what the files say.

These aren't deployments: the history's deployments are the stack's starts and updates.

**The app catalog.** **App catalog**, beside **New stack**, starts an app from a template:
- **Built in:** whoami (for checking a website), Uptime Kuma, Gitea with PostgreSQL, and WordPress with MariaDB. Each uses pinned image versions, keeps its data in named volumes, and publishes its port on 127.0.0.1 only.
- **Using one:** **Use** asks for its settings: the stack's name, the port, passwords, and the hostname for a website.
  - **Passwords** left empty are made for you.
  - **Values go in the stack's .env**, readable by root only, and the compose file reads them as `${NAME}`, so they're never in the compose file itself.
  - **Ports 80 and 443** are refused, since Caddy has them.
  - **Next:** the compose file and .env open in the stack editor to check and change before anything is saved, with the usual checks. With a hostname, **Add a website** opens once it's saved, already filled in.
- **Your own templates:** **Import a template** reads a `.kvm-edge-template.json` file. **Export** saves any template as one, to change or move to another host. Importing a newer version of one replaces it; built-in ones can't be replaced or removed. Removing a template doesn't touch stacks made from it.

A template is JSON:
- **`id`, `name`, `version`, `description` and `notes`.**
- **`compose`:** the compose file.
- **`parameters`:** each with a `name` in capitals, and a `type`: `text`, `port`, `secret`, `hostname`, `choice` or `number`. Some take `label`, `hint`, `default`, `choices`, `min`, `max`, `length` (for a secret) or `required`.
- **`website`** (optional): the port and hostname parameters, and the service, a website is offered for.

Every `$NAME` the compose file uses has to be a parameter: write `$$` for a literal `$`.

**Stacks from a Git repository.** **From Git**, beside **New stack**, or **Deploy from Git** on a stack's page, takes the compose file from a repository:
- **What to give:** an `https://` address, a branch or tag, the directory the compose file is in, and for a private repository a user name and a read-only token, kept encrypted.
- **Review:** KVM Edge fetches the branch one commit deep and shows that commit: what it changes in the compose files, Compose's reading of them, and what it opens.
- **Create** or **Deploy** then deploys exactly that commit, by its ID. A branch that moved on since asks for a new review.
- **Where it runs from:** the stack runs from the checkout, so the files the compose file uses, such as a config file or a Dockerfile, are there. The `.env` stays KVM Edge's.
- **Nothing deploys by itself:** **Check for updates** fetches again and shows the new commit, to deploy or not.
- **Unlink** keeps the stack running from the files checked out.

Stacks from Git need `git` (`apt install git`), which the installer adds with Docker.

The history is kept in the stack's directory (`.kvm-edge-history`), so it goes with the stack when it's removed and kept, or restored. The last 50 revisions and 100 deployments are kept. Without `openssl` (`apt install openssl`), only the `.env`'s variable names are kept.

**Websites for containers.** A website can send visitors to a port on this host's 127.0.0.1 instead of a VM. Publish the container's port there (`127.0.0.1:3000:3000`), then use **Add website** beside the port on the Containers page, or choose **This host** in **Domain routes**: Caddy serves it with HTTPS, and the port stays closed to the outside.

KVM Edge's agent talks to Docker through its socket, which only root can use; the UI asks the agent for one of a fixed set of things, the same way it changes VMs. Anything that can run containers, including a compose file, can do what root can, such as mount the host's files: KVM Edge's sign-in guards this as it guards the VMs. The agent can't read `/root`, so Docker's client settings, such as registry logins for private images, are in `/var/lib/kvm-edge-agent/docker-config` (`sudo DOCKER_CONFIG=/var/lib/kvm-edge-agent/docker-config docker login REGISTRY`).

**Removing a stack keeps its data** unless you ask otherwise. Its containers and networks go, and:

- named volumes stay in Docker;
- its compose file, `.env` and directory, with anything bind-mounted from it such as `./data`, are set aside in `/var/lib/kvm-edge-agent/stacks/.removed/NAME.TIME`;
- they're listed under **Kept from removed stacks**, to **Restore** (stopped, as it was) or **Delete** later, after a review and typing the stack's name.

To delete its named volumes, its directory, or both when removing it, tick them and type the stack's name. The review lists every bind mount: those from the stack's directory go with it, and those from anywhere else, such as `/srv/media`, are never deleted. Before this, **Remove** deleted the stack's directory and everything in it, so stacks removed with an older release aren't kept.

**Published ports skip the host firewall.** Docker forwards a published port with rules of its own, before the host firewall sees the traffic, so a port published on every address (`-p 8080:80`) is open to anyone who can reach the host, even with **Firewall** turned on. Each port on the Containers page is marked by who can reach it:

- **Public:** every address of this host (IPv4 and IPv6), or a public address;
- **LAN:** a private address, such as 192.168.1.5;
- **Local:** 127.0.0.1 or ::1 only.

Containers on the **host network** listen on the host's own addresses: the host firewall does apply to them. Containers with an address of their own on a **macvlan or ipvlan** network are open on the LAN, and neither Docker's port publishing nor KVM Edge's firewall controls them. The page warns about all of these.

Saving a stack that would be open to other networks asks first. That covers a port on every address or a public one, a random port, the host network, or a macvlan/ipvlan network. The dialog lists each, and offers:

- **Publish ports on 127.0.0.1 instead:** rewrites short-form ports such as `8080:80` to `127.0.0.1:8080:80`;
- **Save it with these open:** accepts them as they are.

What's accepted is remembered for that stack (`.kvm-edge.json` beside its compose file), so only something newly opened asks again. To keep a port private, publish it on 127.0.0.1 and give it a website, or reach it through an SSH tunnel.

### How VM changes are made

Every VM action goes through the root agent, which checks each value again (a VM is named only by its UUID, and settings are numbers within this host's CPU count and memory) and runs `virsh` with fixed arguments. The UI never passes libvirt XML or file paths: disks and ISOs are named by storage pool and volume name, and networks by name. The one path it sends is a new pool's directory, which the agent checks as described in [Storage](#storage). VM actions take effect at once and aren't revisions: libvirt keeps each VM's definition itself. The agent logs each action to its journal (`journalctl -u kvm-edge-agent`).

### Changes that are reviewed first

These changes show what they'll do before you confirm them:
- deleting a VM;
- reverting it to a snapshot;
- deleting a volume;
- removing stopped containers or unnamed images;
- removing a stack.

The agent works it out by running the change's own checks without acting. The dialog lists what's **Deleted**, **Changed** and **Kept**, with any warnings, such as a backup schedule that will skip a deleted VM. Something that stops the change, such as a running VM, is said instead, and the change can't be confirmed. Changing an option in the dialog, such as which disks go too, shows the preview again.

Confirming works once, for two minutes, for exactly what you reviewed, from your browser session. Just before acting, the agent works the preview out again. If anything has changed in the meantime, such as a new snapshot or a VM that was started, it stops, and the dialog shows what the change would do now.

For scripts using the API, these requests need `confirm`: ask `POST /api/preview` with `{"path": …, "payload": …}` first, and send the `confirm` it returns with the change. Without it, the answer is `428`.

### Errors

Every error reply says what's wrong, and a request that names a field with the wrong type of value, such as text for a size, says which field. In a dialog, that field is marked. Each reply carries its request ID, in the body as `requestId` and in the `X-Request-Id` header. A failed change's notice shows it as **Reference**, which opens the change in the [audit log](#audit-log).

## Behind a home router

When the ingress address is a private one (`10.x`, `172.16–31.x`, `192.168.x`, or a provider's shared `100.64–127.x`), the internet doesn't see it: it sees your router's public address, and reaches this host only on ports the router forwards. KVM Edge notices and adjusts.

- **The public address is found for you.** With **Find the public address automatically** on (the default for new setups, and for older ones that had no public address entered), the UI asks Cloudflare's `https://1.1.1.1/cdn-cgi/trace` which address this host's connections come from, every 10 minutes. Nothing else is sent, and nothing is looked up when the ingress address is already public. A new address is saved as its own revision, marked **Found automatically** in the history, and everything that points people at this host uses it: DNS records, dialogs, the Overview. Turn it off to enter the address yourself; **Detect public address** on the Network settings page still looks it up on request.
- **When your provider changes your address**, KVM Edge saves the new one, and if the host was running the revision before it, applies and keeps the change on its own; only the firewall changes (its hairpin rules include the public address). With other changes waiting, it's applied along with them instead. With Cloudflare connected, records that pointed at the old address are repointed at the new one straight away, like dynamic DNS; anything else still waits for your review. Turn this off on the DNS page.
- **The router needs to forward your ports.** Network settings lists every port to forward to this host's LAN address, keeping the same port number: TCP 80 and 443 when you have websites or remote access by hostname, and each port forward's outside port. The port forward and website dialogs say so too.
- **Or let KVM Edge ask the router (UPnP).** Turn on **Forward ports on the router automatically (UPnP)**, and after you apply, the UI asks the router to forward the applied revision's ports to this host, renews them every 20 minutes (they lapse within an hour if KVM Edge stops, unless the router only accepts permanent forwards), and removes them when you delete them or turn UPnP off. It only removes forwards it made: they point at this host and are described "KVM Edge: …". A port the router already forwards elsewhere is reported, not taken over. The router needs UPnP turned on, and it's off on many routers for good reason: any program on your LAN can use it. It also reports the router's own internet address, which reveals two problems KVM Edge then warns about: **carrier-grade NAT** (a `100.64.x` address, meaning your provider shares one public address between customers, so nothing from the internet can reach this host) and **a second router** in front of yours (a private address, so that router needs the same forwards).
- **Routed networks** behind a home router need a static route on the router, and many home routers only give their own LAN internet access, so VMs on a routed subnet may have none. A NAT network avoids this.
- **Devices on your LAN** reach your websites and port forwards at the public address only if the router supports NAT loopback (hairpin NAT). VMs and the host always can, through KVM Edge's own hairpin rules.

## Firewall

The **Firewall** page has three tabs: **This host**, for the host's own ports; **VM traffic**, for what VMs can connect to and what can connect to them; and **Everything**. Every rule shows how many packets it has matched since the rules were loaded, refreshed every few seconds.

**Everything** puts it all on one page:

- **Saved, not applied yet:** firewall changes saved since the applied revision.
- **KVM Edge's rules:** the host's, port forwards', VMs' and between networks', in one table with their packet counts.
- **Containers:** how each one can be reached.
  - Docker forwards published ports with its own rules, before this host's input firewall, so they're reachable unless published on `127.0.0.1`.
  - A container on the host network uses the host's ports, and the host firewall applies to it.
  - One with its own address (macvlan or ipvlan) is outside KVM Edge's firewall altogether.

  Docker's firewall backend is shown too, with a warning when KVM Edge can't see or work with its rules: iptables-legacy, a missing `DOCKER-USER` chain, or Docker's nftables backend.
- **Dropped connections:** with **Log drops** on, the host firewall writes up to 10 dropped connections a minute to the kernel log. The latest show here, with where they came from and the port they tried.
- **Firewalls on this host:** every nftables table, with who most likely keeps it (libvirt, Docker, ufw, firewalld, or not known), its hooks, and whether it drops by default. KVM Edge only changes its own tables. A table that drops incoming connections by default is called out, since it can block what KVM Edge allows.

### This host

The **This host** tab chooses which of this host's ports other machines can open connections to. It's off until you turn it on; then new connections to the host are dropped unless a rule allows them. Each rule allows TCP, UDP, or both, on a port or a range such as `60000-61000`, from anywhere or only from the addresses and subnets you list (IPv4 or IPv6).

Some things are always allowed, and the page lists them: replies to connections the host makes, loopback, ICMP (ping, and the messages IPv6 needs to work), the host's own DHCP replies, DHCP and DNS from VMs on KVM Edge's and libvirt's own NAT, routed, and isolated networks, TCP 80 and 443 and UDP 443 while there are websites or remote access by hostname, and remote access's own port when it's reached by address. Port forwards and websites for VMs don't need rules here.

**You can't lock yourself out by saving.** KVM Edge is reached through an SSH tunnel, so turning the firewall on offers to add a rule for SSH (the port in `/etc/ssh/sshd_config`, usually 22). A save, or a restored revision, that would block SSH from an address with an SSH session open right now is refused, and so is one that allows SSH from nowhere when no session is open. Applying works like any other change: you confirm within a minute that you can still reach KVM Edge, or the host goes back to how it was.

The page also lists the services listening on the host's outside addresses, with what the firewall does with each (a blocked one has an **Allow** button), and every rule's packet count, refreshed every few seconds, so you can see which rules match traffic and how much is dropped. The rules live in their own nftables table, `inet kvmwebui_host`, so other firewalls (ufw, firewalld, Docker) keep working alongside it: a packet any of them drops stays dropped. Check it with `sudo nft list table inet kvmwebui_host`.

### VM traffic

VMs on NAT and routed networks reach the internet and your LAN through this host, so KVM Edge's firewall can decide what they connect to. (VMs on isolated networks reach nothing outside, and bridged VMs are on the LAN like any other machine, so their traffic doesn't pass through it.)

- **Restrict a VM's outgoing traffic.** By default a VM can connect anywhere. Choose **Restrict outgoing**, and it can only open the connections its outgoing rules allow, such as TCP 443 for package updates, or anything to `192.168.1.0/24`. With no rules it can't connect to anything outside its network. Replies still go out, so its port forwards and websites keep working, and it still gets DHCP and DNS from this host. Adding a VM's first outgoing rule restricts it.
- **Let outside machines in, a VM at a time.** A routed network that's closed to incoming connections only lets in replies and port forwards. An incoming rule lets outside machines connect to one VM on it directly, on some ports and from some addresses, or for all traffic.
- **Between networks.** VMs on two of KVM Edge's networks can't connect to each other, except through port forwards. A rule allows new connections from VMs on one network to VMs on another, for all traffic or some ports; replies always get back. Allow the other direction with a second rule.
- **Limit who can use a port forward.** In a port forward's settings, **Allow only from** lists the addresses and subnets that may connect. From anywhere else the port isn't forwarded. VMs and the host itself can always use it. The Port forwarding page shows how many connections each forward has had.

A rule that can't do anything in the current configuration, such as an outgoing rule for a VM that isn't restricted, or an incoming rule for a VM on a NAT network, is kept and marked **Not in effect** with the reason. VM traffic rules work for IPv4 and, on networks with an [IPv6 subnet](#ipv6), IPv6: a rule applies to whichever its addresses are, or both when it lists none. Restricted VMs are recognised by their MAC address, so changing their own address doesn't get them past. The rules live in the `ip kvmwebui` and `ip6 kvmwebui6` tables: see them with `sudo nft list table ip kvmwebui` and `sudo nft list table ip6 kvmwebui6`.

## DNS

The **DNS** page handles two kinds of names.

**Public records** make your websites' hostnames point at this host. Without a DNS provider connected, create an `A` record for each website (and its www redirect, and remote access by hostname) where your domain's DNS is hosted, pointing at your public address; the page checks each one. With **Cloudflare** connected, KVM Edge creates and fixes them for you:

1. In Cloudflare, open **My Profile → API Tokens → Create Token** and use the **Edit zone DNS** template, limited to the zones your websites use. If your zones don't show up after connecting, add **Zone → Zone → Read**. For websites [behind Cloudflare's proxy](#behind-cloudflares-proxy), also add **Zone → SSL and Certificates → Edit** and **Zone → Zone Settings → Read**.
2. On the DNS page, choose **Connect Cloudflare** and paste the token. It's kept in `dns-provider.json` in the state directory, readable only by KVM Edge (0600), and never sent back to the browser. **Disconnect** deletes it; delete the token in Cloudflare too to stop it working anywhere.
3. The page lists what each hostname needs: a new `A` record, an existing one pointed at this host, an extra `A` record removed, or a `CNAME` replaced (a name can't have both). **Review DNS changes** shows the exact list, and nothing changes until you confirm it. If the records changed at Cloudflare in the meantime, you're shown the new list instead.

Records KVM Edge creates are DNS-only (not proxied), so Caddy can get certificates and the checks see your address, unless the website is [behind Cloudflare's proxy](#behind-cloudflares-proxy). They carry the comment "Managed by KVM Edge". Only those are offered for removal when a website goes away; records that already existed are only repointed. A record you've proxied through Cloudflare is left alone when it points at this host, with a warning that Let's Encrypt often can't reach Caddy through the proxy. Changes at Cloudflare happen straight away, without a deploy, and are planned against the saved configuration. Records point at the public address, or the ingress address when there's none; a private address is refused, since visitors couldn't reach it.

**IPv6:** if this host has a public IPv6 address, enter it as **Public IPv6 address** in Network settings. The list suggests the host's own global addresses.
- Websites then get `AAAA` records too, made and repointed like the `A` records, and the checks expect them.
- Without one, `AAAA` records KVM Edge made are offered for removal, and others are flagged, since IPv6 visitors would be sent elsewhere.
- The status checks connect to each website at that address, when it's one of this host's own. A failure there is a warning: IPv4 visitors still get through.
- IPv6 has no port forwarding: let ports 80 and 443 through any firewall in front of the host. When the public address [changes on its own](#behind-a-home-router), records that pointed at the old one are repointed without a review, unless you turn that off. The UI process talks to `api.cloudflare.com` itself; the root agent never sees the token.

**Names inside the network** are answered by libvirt's DNS server on the bridge, for NAT, routed, and isolated networks. Each network has its own domain and records, set in its own section of the DNS page. Every VM is reachable as `name.internal` (the domain is yours to choose, and VMs get it as their search domain, so plain `name` works too). Add extra records under it: an `A` record for something that isn't a VM here, such as a NAS on your LAN; an alias, which answers with the address of a VM or `A` record and follows it when that changes; or a `TXT` record. The domain is answered locally and never forwarded, so it can't be one your websites use; `internal` is reserved for private use and is the default for new setups. Configurations from before this existed have no domain, so upgrading doesn't restart the network. Record changes are applied live with `virsh net-update`; changing the domain restarts the network. On a bridged network your router answers DNS, so add names there instead.

**Website names inside the network:** with **Also answer for your websites** on (under **Change domain**), the network's DNS server answers each website's hostname, and remote access by hostname. The answer is this host's address on the network (and its IPv6 gateway, with an IPv6 subnet). VMs then reach the websites directly, with the same certificates, rather than through the public address and the router. Hostnames behind Cloudflare's proxy are left to public DNS, since their origin certificate is trusted only by Cloudflare. Off by default.

### Behind Cloudflare's proxy

Let's Encrypt often can't give Caddy a certificate for a hostname that goes through Cloudflare's proxy. Its TLS challenge never passes the proxy, and its HTTP challenge fails under common zone settings such as **Always Use HTTPS**. So tick **Behind Cloudflare's proxy** on the website (under **Options**), or on remote access by hostname. KVM Edge then uses a certificate from Cloudflare's Origin CA instead:

- **Caddy 2.10 or later.** Cloudflare connects to your server with a post-quantum key exchange (X25519MLKEM768) and offers nothing else, and only Caddy 2.10 and later accept it. With an older Caddy, such as the 2.6 in Ubuntu and Debian, every visitor gets Cloudflare's error 525, even though the certificate is right and the site works when you connect to it directly. The installer installs Caddy from Caddy's own packages, and upgrades an older Caddy package. KVM Edge warns on the Websites and Deployments pages while Caddy is too old; to upgrade, run `sudo kvm-edge update --force`.

- **Getting it.** When you open the Deployments page, KVM Edge gets any certificate that's missing or expires within 30 days:
  - the agent makes a private key, as root, and a certificate request;
  - the UI has Cloudflare sign the request, using the connected token;
  - the agent checks that the certificate matches its key and names, and installs it in `/etc/kvm-edge/certs`. The key is readable only by root and Caddy, and never leaves the host.

  The certificate covers the website's www name if it redirects one, and is valid for 15 years. It needs Cloudflare connected, with **Zone → SSL and Certificates → Edit** on the token. If Cloudflare refuses, the Deployments page says why, and the apply waits.
- **Caddy** serves that certificate for the hostname, rather than asking Let's Encrypt.
- **DNS**: the hostname's record is created proxied, or has the proxy turned on, as a change you review on the DNS page.
- **Cloudflare's SSL/TLS mode** for the zone must be **Full (strict)**, so Cloudflare checks the certificate. The DNS page warns when it's Full, Flexible or Off. That check needs **Zone → Zone Settings → Read** on the token. KVM Edge doesn't change the setting itself, as it applies to the whole zone.
- **Health checks** confirm that Caddy serves the installed certificate. The website's badge on the Websites page says **HTTPS ready** with the expiry date, or **Not applied** if Caddy serves something else. To look at one yourself: `openssl x509 -in /etc/kvm-edge/certs/app.example.com.crt -noout -subject -issuer -enddate -ext subjectAltName`.
- **A new certificate on request.** **New certificate**, beside the website (or in the remote access note), replaces the certificate now, for instance if you think its key got out:
  - KVM Edge makes a new key, has Cloudflare sign it, and reloads Caddy, which then serves the new certificate;
  - then it revokes the old certificate at Cloudflare, which needs no other permission.

  If Caddy couldn't reload, the old certificate is left valid, so the website keeps working, and the message says what to do. Renewals reload Caddy the same way. Caddy only reads certificate files when it loads, and a new certificate keeps the same file names, so the configuration doesn't change. `systemctl reload caddy` forces a reload in both Ubuntu's and Caddy's own packages.

Browsers don't trust origin certificates, and don't need to: they only see Cloudflare's own. So if you turn the proxy off for the hostname, untick the option too, and Caddy goes back to Let's Encrypt. Certificates no website uses any more are removed when the next change is confirmed.

**Remote access's allow list** works through the proxy too. Caddy sees every visitor arriving from a Cloudflare address, so for a hostname behind the proxy it lets Cloudflare's published ranges through. KVM Edge then checks the visitor's own address, which Cloudflare passes on in the `CF-Connecting-IP` header. That header is only believed when Caddy says the connection came from one of Cloudflare's ranges; from anywhere else it's ignored. Sign-in attempts are counted per visitor too, so one visitor's failed attempts don't lock out others behind the same Cloudflare address.

There's one limit: Cloudflare's own WARP and Workers services also use addresses in those ranges. Someone who knows your host's real address could connect from one of them directly, without the proxy, and claim an allowed address in that header. The allow list is a second line of defence behind sign-in with two-factor codes, and this doesn't get past those. To close it completely, turn on Cloudflare's **Authenticated Origin Pulls** and have Caddy require Cloudflare's client certificate. KVM Edge doesn't set that up yet.

## Several networks

KVM Edge can manage up to 16 libvirt networks of its own, each with its own type, bridge, and subnet: for example a NAT network for web servers and an isolated one for their databases. **Network settings** holds the ingress (one interface and address for the whole host, shared by every network) and the list of networks; **Add network** suggests a name, bridge, and subnet that are free on the host and among your other networks.

- Every VM reservation belongs to one network. A VM with an interface on two networks gets a reservation on each, with that interface's MAC address; the same hostname may be used on both. The Virtual machines page groups VMs by network.
- VMs on different networks can't reach each other directly: KVM Edge's firewall drops traffic between its bridges, and libvirt confines isolated networks to the host. To connect a web server to a database, give the web server an interface on the database's network. Port forwards are the exception: a VM on any NAT or routed network reaches every port forward, as outside clients do.
- Port forwards need the VM to be on a NAT or routed network; websites reach VMs on any network, since Caddy runs on the host.
- Names, bridges, subnets, and internal DNS domains must differ between networks. Give each network its own domain, such as `internal` and `db.internal`; a VM with interfaces on both can then look up names on either, for example with systemd-resolved.
- Removing a network removes its VMs' reservations, their port forwards and websites, and its DNS records, after you confirm. Applying stops and removes the libvirt network, which disconnects VMs still attached to it. Renaming a network replaces it with a new libvirt network, so switch the VMs' interfaces to the new name in their settings.
- KVM Edge only ever changes or removes networks it created, which it recognises by the UUID it gives them. libvirt's `default` network and any others you made yourself are left alone.

Configurations saved before this feature existed become one network with the same settings, so upgrading changes nothing on the host.

## Network types

Choose a network's type under **Network settings** by editing the network. You can change it later; KVM Edge asks for new VM addresses in the same form when the old ones no longer fit. Applying restarts the network, except between NAT and routed, which only swaps KVM Edge's firewall rules.

| Type | VMs reach the internet | Outside reaches VMs through | Addresses come from |
|---|---|---|---|
| **NAT** (default) | Yes, sharing the host's address | Port forwards and websites | KVM Edge's DHCP reservations on a private subnet |
| **Isolated** | No; only this host and each other | Websites only (Caddy runs on the host) | KVM Edge's DHCP reservations on a private subnet |
| **Routed** | Yes, with their own addresses | Their own addresses, port forwards, and websites | KVM Edge's DHCP reservations on a subnet your router or provider routes to this host |
| **Bridged to LAN** | Yes, directly on your LAN | Websites, or port forwards on your router | Your LAN's router, or static settings in each VM |

- **NAT** is the right choice for most hosts. KVM Edge's own nftables table does the NAT, and libvirt adds no rules. Port forwarding works on NAT and routed networks.
- **Isolated** suits VMs that should never talk to the internet, such as a database behind a website. libvirt blocks traffic between the bridge and anything but the host, so KVM Edge removes its firewall table.
- **Routed** gives VMs addresses that the rest of the network reaches directly, with no NAT, such as an extra IP block from a hosting provider. It needs a route upstream; see [Routed networks](#routed-networks).
- **Bridged to LAN** puts VMs on your physical network as if each were its own machine. KVM Edge creates a libvirt network on an existing host bridge and doesn't hand out addresses: for each VM, record the LAN address it uses, and reserve that address in your router (or set it statically in the VM) so websites keep working. Port forwarding is turned off because the VMs aren't behind this host.

### Routed networks

On a routed network, this host is the VMs' gateway and forwards their traffic without translating addresses. Something upstream has to know that the VMs' subnet is behind this host, or outside traffic never arrives and the VMs' replies get lost. Network settings and the Overview show the route that's needed, such as `203.0.113.8/29 → 198.51.100.20` (the guest subnet, then this host's ingress address).

- **Extra addresses from a hosting provider.** Many providers sell an additional IPv4 block routed to the server's main address. Enter that block as the guest subnet; KVM Edge suggests its first usable address as the gateway, which this host takes. The provider has already set up the route, so there's nothing to add.
- **A home or office router.** Pick a private subnet that doesn't overlap the LAN, then add a static route on the router: destination the guest subnet, gateway this host's LAN address. Devices on the LAN can then reach VMs directly. Many home routers only translate their own LAN's addresses for the internet, so the VMs may reach the LAN but not the internet. If that happens, use NAT instead.

**Incoming connections** sets what outside hosts can start. With **Allow**, the default, they can connect to any port on any VM, as libvirt's own routed mode does, so protect each VM with its own firewall. With **Only replies and port forwards**, VMs can still connect out, but nothing outside can start a connection to them except through the port forwards you add.

If Docker runs on the host, KVM Edge also lets the bridge through Docker's firewall; see [Docker on the same host](#docker-on-the-same-host).

### IPv6

NAT and routed networks can give VMs public IPv6 addresses from a /64 your provider routes to this host. Enter it as the network's **IPv6 subnet** in its settings. If your provider routes a larger prefix, such as a /56, give each network its own /64 from it. Hosting providers usually show the routed prefix in their control panel. Home connections often delegate one to the router instead, which then has to route a /64 on to this host.

- **Addresses.** This host takes `::1`, and advertises the subnet to the VMs. Each VM gets a reserved address, suggested to match its IPv4 one (`192.168.120.10` gets `::10`); change it in the VM's settings, or leave it empty. VMs without a reservation get one from `::8000` to `::ffff`. libvirt reserves IPv6 addresses by **hostname**, not MAC address, so a VM gets its reserved address when it asks for one with its name, as Debian and Ubuntu cloud images, NetworkManager, systemd-networkd, and Windows do.
- **Names.** Each VM's name inside the network answers with both addresses.
- **What can reach them.** IPv6 isn't translated, so every VM's address is public, and KVM Edge's `ip6 kvmwebui6` table decides what may connect in. On a NAT network nothing outside can start a connection to a VM except as [incoming rules on the Firewall page](#vm-traffic) allow, as with IPv4 behind NAT. Ping and the error messages IPv6 needs always get through. On a routed network IPv6 follows **Incoming connections**, like IPv4. VMs can connect out unless you [restrict them](#vm-traffic); outgoing rules can list IPv6 addresses too. Port forwards stay IPv4: over IPv6, connect to the VM's own address.
- **On the host.** Applying turns on IPv6 forwarding. A host that forwards normally stops listening to router advertisements, and would lose its own IPv6 default route, so KVM Edge first sets `accept_ra` to 2 on the ingress interface when it was 1 (libvirt refuses to start the network otherwise). Both settings are kept in `/etc/sysctl.d/91-kvm-edge-ipv6.conf`.

Remote access can also be limited to IPv6 addresses and subnets. Public DNS records for websites are still IPv4 (`A`) only.

### Bridged networks

A bridged network needs a bridge on the host that contains its wired LAN interface. Network settings lists the bridges it finds, with the interfaces in each.

**With netplan** (Ubuntu, or Debian with `netplan.io`), **Host → Bridges and VLANs** sets up bridges, VLANs and bonds:
- **What KVM Edge owns:** its own file, `/etc/netplan/90-kvm-edge.yaml`. Other netplan files are left alone.
- **Taking over an interface:** choosing an interface another file sets up, such as `eno1` in `50-cloud-init.yaml`, takes it over.
  - Its definition there is removed (`netplan set ethernets.eno1=null`), and it's set up in KVM Edge's file by its MAC address.
  - Its addresses come with it, DHCP or fixed, onto the bridge.
  - The bridge keeps the interface's MAC address, so DHCP gives it the same address.
- **Building it up:** changes are a draft until **Review and apply**, which shows what changes, warns about addresses that go away (and the SSH connections to them), and shows the file it writes.
- **Applying:**
  1. Every netplan file is copied first, to the agent's state and to `/var/lib/kvm-edge-agent/netplan-backups/`.
  2. `netplan generate` checks the file. If it refuses, nothing changes.
  3. `netplan apply` applies it.
- **Rolling back:**
  - **At once:** if within 30 seconds the host has no default route (and had one), or lacks an address the change asks for.
  - **Unless kept:** choose **Keep it** within the time you chose (two minutes by default; 30 seconds to 10 minutes), once you've checked SSH and the page still work, in a new connection if you can. Otherwise, as when the change cut off the tunnel, it's rolled back by itself, and also if the agent restarts first.
- **Bridged networks:** a bridge one of them uses can't be removed until that network moves.
- **Cloud images:** cloud-init may write its netplan file again on the next boot. Turn its network configuration off first (`/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg` with `network: {config: disabled}`).

To do it by hand instead, or on a host without netplan:

Wi-Fi interfaces can't join a bridge. Many hosting providers drop traffic from MAC addresses they don't know, so check whether yours needs a virtual MAC for each VM.

On an Ubuntu server, netplan configures the network. With `eno1` as the wired interface, find its file and MAC address:

```sh
ls /etc/netplan/        # often 50-cloud-init.yaml or 00-installer-config.yaml
ip link show eno1       # the MAC address after link/ether
sudo cp -a /etc/netplan /etc/netplan.before-bridge
```

Change that file so `eno1` joins a bridge and the bridge takes its address:

```yaml
network:
  version: 2
  ethernets:
    eno1:
      dhcp4: false
  bridges:
    br0:
      interfaces: [eno1]
      macaddress: "aa:bb:cc:dd:ee:ff"   # eno1's, so a DHCP reservation for the host keeps working
      dhcp4: true
      parameters:
        stp: false
        forward-delay: 0
```

For a static address, give `br0` the `addresses`, `routes` and `nameservers` that `eno1` had, instead of `dhcp4: true`. If the file is `50-cloud-init.yaml`, also stop cloud-init from writing it again at the next boot: `echo 'network: {config: disabled}' | sudo tee /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg`.

Then apply it with `sudo netplan try`. It undoes the change after two minutes unless you press Enter, so a mistake that cuts off SSH fixes itself. Reconnect in a second session to check before pressing Enter.

On a Debian server that uses `/etc/network/interfaces` (ifupdown):

```sh
sudo apt install bridge-utils
sudo cp /etc/network/interfaces /etc/network/interfaces.before-bridge
```

Then change the `eno1` section of `/etc/network/interfaces` to:

```
# The wired interface joins the bridge and has no address of its own.
iface eno1 inet manual

auto br0
iface br0 inet dhcp
    bridge_ports eno1
    bridge_stp off
    bridge_fd 0
```

For a static address, use `iface br0 inet static` with your existing `address` and `gateway` lines. The bridge normally takes `eno1`'s MAC address, so a DHCP reservation for the host keeps working.

Arrange an automatic undo before applying it, in case the host drops off the network:

```sh
sudo systemd-run --on-active=5min --unit=undo-bridge sh -c \
  'cp /etc/network/interfaces.before-bridge /etc/network/interfaces && systemctl restart networking'
sudo systemctl restart networking
# Reconnect over SSH. If it works, cancel the undo:
sudo systemctl stop undo-bridge.timer
```

With NetworkManager instead:

```sh
sudo nmcli connection add type bridge ifname br0 con-name br0 stp no
sudo nmcli connection add type bridge-slave ifname eno1 master br0
sudo nmcli connection up br0
```

If Docker runs on the host, it loads `br_netfilter`, so even bridged frames pass through its firewall. KVM Edge lets the bridge through; see [Docker on the same host](#docker-on-the-same-host).

## How applying works

When you choose **Apply**, the agent reads the latest saved revision from the UI's state directory and validates it again itself. It doesn't accept configuration from the UI, only "apply revision N". It then compares that revision with what's on the host and makes only the changes needed:

| Change | What happens |
|---|---|
| Add, change, or remove a VM reservation | `virsh net-update … ip-dhcp-host --live --config` (with `--parent-index` for IPv6). The network keeps running. |
| Port forwards, a VM's address, switching between NAT and routed, a routed network's incoming connections, firewall rules, or IPv6 | The `ip kvmwebui`, `ip6 kvmwebui6`, and `inet kvmwebui_host` nftables tables are replaced atomically, from one file. Nothing else in the firewall is touched. |
| Websites, or remote access | `/etc/kvm-edge/caddy/kvm-edge.caddy` is rewritten, readable only by root and the `caddy` group because it holds website password hashes. Caddy's whole configuration is validated, and Caddy is reloaded. Certificates Caddy already has are kept. |
| Network type, subnet, gateway, bridge, or the first reservation | The libvirt network is redefined and restarted. The plan names the running VMs affected and asks before applying. The agent reattaches their interfaces to the bridge afterwards; after a subnet change, guests must renew their DHCP lease. |

The agent checks the generated firewall rules with `nft -c` before changing anything. It stops with an explanation if something would get in the way: Caddy missing while websites are configured, Caddy not importing KVM Edge's sites, a libvirt network of the same name that KVM Edge didn't create, or a bridged network whose host bridge doesn't exist. Isolated and bridged networks need no KVM Edge firewall rules, so switching to one removes the `ip kvmwebui` table; turning the host firewall off removes `inet kvmwebui_host`.

### Docker on the same host

Docker sets the firewall's forward policy to drop, in its own `ip filter` table. In nftables a packet has to get past every table, so KVM Edge accepting VM traffic in its table isn't enough: without help, Docker drops everything going in and out of the VMs, and they can reach only the host itself. When Docker's `DOCKER-USER` chain exists, KVM Edge adds accept rules for its bridge there, which is the place Docker provides for other software's rules. They're tagged with the comment `kvm-edge`, KVM Edge touches no other rules in that chain, and its own table still decides what may pass. Docker's rules don't survive a reboot, so `kvm-edge-firewall.service` adds them again after Docker starts. If they go missing anyway, Deployments shows the host as changed outside KVM Edge, and applying again puts them back.

If another firewall drops forwarded traffic by default, such as an `inet filter` table in `/etc/nftables.conf` with `policy drop`, KVM Edge doesn't edit it; the plan on Deployments names the table and the rules it needs.

Every firewall rule KVM Edge writes counts its packets. To see where traffic stops, run `sudo nft list table ip kvmwebui` (and `inet kvmwebui_host` for the host firewall) while you test.

**Every apply must be confirmed.** After applying, a bar at the top of every page counts down 60 seconds. Check that your VMs and websites still work, then choose **Keep changes**. If you choose **Roll back now**, or do nothing, the agent puts back the firewall rules, network definition, and Caddy sites exactly as they were before. The same happens if any step fails partway, and if the agent restarts before you confirmed. To return to an older configuration later, restore that revision under **Revision history** and apply it.

The agent keeps its record of what's applied in `/var/lib/kvm-edge-agent/`. Its files on the host are `/etc/kvm-edge/kvmwebui.nft` and `/etc/kvm-edge/caddy/kvm-edge.caddy`. Check the services with `systemctl status kvm-edge-agent kvm-edge-ui` and `journalctl -u kvm-edge-agent`.

### Moving from exported bundles to the agent

If you applied bundles by hand before, the agent takes over in place:

- A libvirt network created from KVM Edge's XML keeps its UUID, so the agent recognises it.
- The nftables table has the same name and is simply replaced.
- If you installed an exported `Caddyfile` as `/etc/caddy/Caddyfile`, remove those site blocks before the first apply. Otherwise each hostname would be defined twice, Caddy's validation fails, and the apply rolls back.
- If you loaded `kvmwebui.nft` from your own nftables configuration, remove that include; `kvm-edge-firewall.service` loads it now.

## Apply by hand

Without the agent, download the bundle from **Deployments** and apply it yourself. Use a dedicated libvirt network created from this app's XML, an available bridge and subnet, and a dedicated Caddy configuration if you enable domain routing. For a NAT or routed network, the XML uses libvirt's `open` forwarding mode so the app's nftables table can own forwarding for that bridge; a routed network's table forwards without masquerading. Isolated and bridged networks need no table; their `kvmwebui.nft` only removes it. A libvirt network in `nat` mode installs its own forwarding rules and needs a different firewall integration. Keep a management session available while changing host networking.

Install the host packages on Ubuntu or Debian. Caddy is optional for port forwarding alone.

```sh
sudo apt update
sudo apt install qemu-system-x86 libvirt-daemon-system libvirt-clients nftables
sudo apt install caddy
```

Unpack the bundle in a staging directory. Review the files, choose whether to apply Caddy, and take backups of the active network and firewall configuration. The generated nftables file replaces only the `ip kvmwebui` table, and the `inet kvmwebui_host` table for the host firewall (or removes it when that is off). Ensure the table name is available and that other firewall chains permit the required routed traffic. Existing input policy must allow guest DHCP and any libvirt DNS traffic you use on the bridge, as well as inbound TCP 80 and 443 to the host if you use Caddy. Keep access to other host services governed by the host's input policy.

The bundle has one libvirt definition per network, named after it, such as `kvm-edge.xml`. From the staging directory, run the relevant validation commands. Caddy validation is needed when deploying its routes.

```sh
virt-xml-validate kvm-edge.xml network
sudo nft -c -f kvmwebui.nft
sudo caddy validate --config ./Caddyfile --adapter caddyfile
```

Enable persistent IPv4 forwarding and load the table. If the host already has a forwarding configuration, integrate the setting there. Load the nftables file before starting or attaching guests to the dedicated network.

```sh
printf '%s\n' 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/90-kvm-edge.conf
sudo sysctl --system
sudo nft -f kvmwebui.nft
```

For reboot persistence, install the file in a root-managed directory and include it in the host's persistent nftables configuration. Validate the complete combined configuration with `nft -c -f` and use the host's regular firewall startup mechanism. Arrange service startup so the firewall loads before guests that depend on it.

Define and start each dedicated libvirt network. Replace `kvm-edge` with the name entered in the UI, and repeat for every network.

```sh
sudo virsh -c qemu:///system net-define --validate kvm-edge.xml
sudo virsh -c qemu:///system net-start kvm-edge
sudo virsh -c qemu:///system net-autostart kvm-edge
sudo virsh -c qemu:///system net-dhcp-leases kvm-edge
```

For DHCP or subnet changes, redefine the network and schedule a stop and start. Restarting a libvirt network interrupts guest connectivity and can require reattaching active guest interfaces or restarting those guests. Renew guest DHCP leases and verify the displayed lease address. If only port or domain rules changed, apply the corresponding artifact and leave the network running. If you change the network name or bridge, migrate the guests and retire the old network explicitly.

On a dedicated Caddy installation, install the staged file and reload the Debian service. Keep any existing Caddy routes backed up and deliberately merge them before replacing a shared configuration. Verify that Caddy can bind the selected IP and that the upstream VM HTTP service responds. When removing the last route, retire the dedicated Caddy listener or apply the empty generated routing configuration as appropriate.

```sh
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Confirm an external connection to each forwarded port and request each public HTTPS hostname after DNS and certificate issuance complete. Use `nft list table ip kvmwebui`, `virsh -c qemu:///system net-dhcp-leases kvm-edge`, and `journalctl -u caddy` to diagnose discrepancies. Removing an nftables forward affects new connections. Existing tracked flows can persist until conntrack expires. To roll back, restore the previous bundle's affected files and apply them with the same component-specific steps.
