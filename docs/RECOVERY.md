# Recovering KVM Edge

What to keep, so a lost host can be rebuilt, and how to rebuild it. Also how to undo an update.

## What to keep, off the host

| What | Where it comes from | Without it |
| --- | --- | --- |
| An export of KVM Edge's settings | `sudo kvm-edge export` (the Host page says when you last did) | Networks, forwards, firewall rules, websites, DNS records and backup schedules have to be set up again by hand |
| The export's passphrase | You chose it when exporting | The export can't be read |
| The backup passphrase | The Backups page, when you set it | Backups can't be read: they're lost |
| Backups of VMs and stacks | Backup schedules, to a destination that isn't this host | The VMs and stacks are lost |

Keep the passphrases in a password manager. Keep them apart from the files they open.

An export made with `--secrets` also holds:

- the backup passphrase, and the destinations' passwords and keys;
- the sign-in account, and the Cloudflare token;
- registry logins and origin certificates.

Everything comes back with it, but whoever has the file and its passphrase has all of those. Without `--secrets`, you enter them again after a restore, and the restore lists which ones.

Exporting from cron, here weekly to a mounted NAS, with the passphrase in a file only root can read:

```sh
# /etc/cron.d/kvm-edge-export
30 3 * * 0  root  /usr/local/sbin/kvm-edge export /mnt/nas/kvm-edge/edge-$(date +\%Y\%m\%d).kvmedge --passphrase-file /root/.kvm-edge-export
```

## Rebuilding a lost host

1. **Install the host and KVM Edge.** Install Ubuntu LTS, then KVM Edge as in the [README](../README.md#install). Use the same release as the export, or a newer one: a restore refuses settings its release can't read. Name the host's network interfaces as before if you can, since port forwards and bridged networks name them.
2. **Restore the settings.** Copy the export to the host, then:

   ```sh
   sudo kvm-edge restore edge.kvmedge --list   # check it's the right one
   sudo kvm-edge restore edge.kvmedge
   ```

   On a host with no configuration yet, the configuration and its revisions come back as they were. Nothing on the host changes yet.
3. **Sign in.** Through the SSH tunnel, as always: `ssh -L 8080:127.0.0.1:8080 you@host`, then open <http://127.0.0.1:8080>.
   - With an export made with `--secrets`, sign in with your old account and two-factor code.
   - Without one, KVM Edge asks you to make a new account first.
4. **Enter what the export didn't have.** The restore listed it: the backup passphrase and destinations' passwords on the Backups page, the Cloudflare token on the DNS page, and registry logins. An SFTP destination needs a new key: save it again on the Backups page, which makes one and confirms the server's fingerprint, and add the public half it shows to the server's `~/.ssh/authorized_keys`. Origin certificates are made again when you open the Deployments page, once Cloudflare is connected.
5. **Apply.** The Deployments page lists the restored networks, forwards, firewall rules and websites as changes waiting. Review them and apply them, as any change. The apply waits for you to confirm, and undoes itself if you can't, so a firewall rule that would lock you out of SSH rolls back.
6. **Restore VMs and stacks** from their backups on the Backups page. A VM comes back shut off, with its disks in the pool you choose, on the network its definition names, which is why applying comes first. A stack comes back with **Restore as a new stack**, under its old name or another. Start them once they're back.
7. **Check.** `sudo kvm-edge status`, the Host page's health checks, and the Websites page, which shows whether Caddy serves each certificate.

Backup schedules start running as soon as the agent starts with the restored settings. A scheduled backup of a VM that isn't restored yet fails, and its alert says so.

## Restoring settings on the same host

After a configuration change you regret, use the revision history instead: **Revision history** on the Deployments page restores an earlier configuration, which you then apply. An export restore is for when the settings themselves are lost or damaged. On a host that has a configuration, the restored one becomes a new revision, after the host's own, which are kept.

Every restore first copies what it replaces to `/var/backups/kvm-edge/`. To undo a restore:

```sh
sudo kvm-edge rollback --list
sudo kvm-edge rollback --to kvm-edge-1.4.0-20261228103000-before-restore.tar.gz
```

## Undoing an update

An update that doesn't start is undone by the installer itself: the previous release and its settings are put back, and the failed release is left in `/opt/kvm-edge.failed`. To undo an update that started but misbehaves:

```sh
sudo kvm-edge rollback
```

It finds the copy the installer made before the last update, `kvm-edge-VERSION-TIME.tar.gz` in `/var/backups/kvm-edge/`. It shows what it will do, then:

1. downloads that release from GitHub;
2. stops the agent and web UI;
3. copies the current settings;
4. puts back the copy's settings;
5. runs that release's installer.

If the installer fails, the current settings come back. Settings saved since the update are lost, but they're in the copy the rollback made first, so a rollback is undone with another one.

The installer keeps the five newest copies, so a rollback reaches back a few updates. The copies aren't encrypted: `/var/backups/kvm-edge` is readable by root only, and the Host page's health checks say if it isn't.

To go back to an older release without its old settings, install it the usual way, `sudo kvm-edge update --version v1.2.0`. Its checks refuse if it can't read the current settings.

## What isn't covered

- **The host's own configuration:** netplan, bridges you made, SSH keys, other packages. Keep those as you would for any server.
- **Caddy's own configuration** beyond KVM Edge's websites, and certificates Caddy gets by itself (they're fetched again).
- **Docker images,** unless a stack's backup included them. Images come back from their registries.
- **What libvirt and Docker hold that KVM Edge didn't make,** such as VMs or containers made elsewhere, unless they're backed up through KVM Edge.
