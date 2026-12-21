#!/bin/bash
# Install or upgrade KVM Edge on a Debian KVM host. Run as root from the checkout:
#
#   sudo ./install.sh [--port 8080] [--no-caddy] [--no-packages]
#   sudo ./install.sh --uninstall
#
# Safe to rerun: it upgrades the installed copy and leaves your configuration alone.

set -euo pipefail

PREFIX=/opt/kvm-edge
STATE=/var/lib/kvm-edge
CONF=/etc/kvm-edge
SERVICE_USER=kvm-edge
UNITS=(kvm-edge-agent.service kvm-edge-ui.service kvm-edge-firewall.service)
CADDYFILE=/etc/caddy/Caddyfile
IMPORT_LINE="import $CONF/caddy/*.caddy"
CADDY_DROPIN=/etc/systemd/system/caddy.service.d/kvm-edge.conf
CADDY_ADMIN_SOCKET=/run/caddy/admin.sock
SOURCE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

port=8080
with_caddy=yes
with_packages=yes
action=install

usage() {
    sed -n '2,7s/^# \{0,1\}//p' "$0"
    exit "${1:-0}"
}

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mWarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --port) port=${2:?--port needs a number}; shift 2 ;;
        --no-caddy) with_caddy=no; shift ;;
        --no-packages) with_packages=no; shift ;;
        --uninstall) action=uninstall; shift ;;
        -h|--help) usage ;;
        *) warn "Unknown option: $1"; usage 1 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "Run this as root, for example: sudo $0"
case "$port" in ''|*[!0-9]*) die "--port must be a number." ;; esac
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "--port must be between 1 and 65535."

uninstall() {
    say "Stopping and removing KVM Edge services"
    systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
    for unit in "${UNITS[@]}"; do rm -f "/etc/systemd/system/$unit"; done
    systemctl daemon-reload
    rm -rf "$PREFIX"
    cat <<EOF

KVM Edge's services and program files are removed. These were kept:
  $STATE              saved configuration and revision history
  /var/lib/kvm-edge-agent   record of what was applied, backup settings (the passphrase,
                            destinations' passwords and keys), and Docker stacks'
                            compose files and data in stacks/ (root only)
  $CONF               firewall rules and Caddy websites
  /etc/sysctl.d/90-kvm-edge.conf (and 91-kvm-edge-ipv6.conf, if VMs had IPv6)
The libvirt network, the loaded nftables tables (ip kvmwebui, ip6 kvmwebui6,
inet kvmwebui_host), and the
"$IMPORT_LINE" line in $CADDYFILE are also still in place.
Remove them by hand if you no longer want them. Caddy's admin API stays on
its private socket ($CADDY_DROPIN and the "admin" line in
$CADDYFILE), which is safer whether or not you use KVM Edge.
EOF
}

install_packages() {
    command -v apt-get >/dev/null || die "apt-get not found. Install the packages yourself and rerun with --no-packages."
    say "Installing packages"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        python3 iproute2 nftables libvirt-daemon-system libvirt-clients
    # For backups: encryption, copying shut-off VMs' disks, compression, and SFTP destinations.
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssl qemu-utils zstd openssh-client \
        || warn "Couldn't install openssl, qemu-utils, zstd and openssh-client, which backups use."
    if [ "$with_caddy" = yes ]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy \
            || warn "Couldn't install Caddy. Port forwarding works without it; install it before adding websites."
    fi
}

check_python() {
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null \
        || die "KVM Edge needs Python 3.10 or newer."
}

install_files() {
    say "Installing KVM Edge to $PREFIX"
    getent group "$SERVICE_USER" >/dev/null || groupadd --system "$SERVICE_USER"
    getent passwd "$SERVICE_USER" >/dev/null || useradd --system --gid "$SERVICE_USER" \
        --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"

    local staging
    staging=$(mktemp -d "$PREFIX.new.XXXXXX")
    cp -r "$SOURCE/app.py" "$SOURCE/agent.py" "$SOURCE/kvmedge" "$SOURCE/static" "$SOURCE/README.md" "$staging/"
    find "$staging" -name '__pycache__' -prune -exec rm -rf {} +
    chown -R root:root "$staging"
    chmod -R u=rwX,go=rX "$staging"
    rm -rf "$PREFIX.old"
    if [ -d "$PREFIX" ]; then mv "$PREFIX" "$PREFIX.old"; fi
    mv "$staging" "$PREFIX"
    rm -rf "$PREFIX.old"

    install -d -m 0755 "$CONF" "$CONF/caddy"
    install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 "$STATE"
    install -d -m 0700 /var/lib/kvm-edge-agent

    if [ -f "$SOURCE/state/config.json" ] && [ ! -e "$STATE/config.json" ]; then
        say "Copying your existing configuration from $SOURCE/state"
        cp -r "$SOURCE/state/." "$STATE/"
        rm -f "$STATE/config.lock"
        chown -R "$SERVICE_USER:$SERVICE_USER" "$STATE"
    fi

    if [ ! -e /etc/default/kvm-edge ] || [ "$port" != 8080 ]; then
        printf 'KVM_EDGE_PORT=%s\n' "$port" > /etc/default/kvm-edge
    fi
}

enable_forwarding() {
    say "Turning on IPv4 forwarding"
    printf '%s\n' '# Managed by KVM Edge: guests reach the internet through this host.' \
        'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-kvm-edge.conf
    sysctl -q -p /etc/sysctl.d/90-kvm-edge.conf
}

connect_caddy() {
    if ! command -v caddy >/dev/null || [ ! -f "$CADDYFILE" ]; then
        if [ "$with_caddy" = yes ]; then warn "Caddy isn't installed, so websites can't be served yet."; fi
        return 0
    fi
    if grep -Eq "^[[:space:]]*import[[:space:]]+$CONF/caddy/\\*\\.caddy([[:space:]]|$)" "$CADDYFILE"; then
        return
    fi
    say "Connecting Caddy to KVM Edge's websites"
    local backup
    backup="$CADDYFILE.before-kvm-edge.$(date +%Y%m%d%H%M%S)"
    cp -p "$CADDYFILE" "$backup"
    printf '\n# Websites managed by KVM Edge.\n%s\n' "$IMPORT_LINE" >> "$CADDYFILE"
    if caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1; then
        systemctl reload caddy 2>/dev/null || true
        echo "    Added \"$IMPORT_LINE\" to $CADDYFILE (backup: $backup)."
    else
        cp -p "$backup" "$CADDYFILE"
        warn "Caddy rejected its configuration after adding the import line, so $CADDYFILE was left unchanged."
        warn "Add \"$IMPORT_LINE\" to it yourself once it validates."
    fi
}

secure_caddy() {
    if ! command -v caddy >/dev/null || [ ! -f "$CADDYFILE" ]; then
        return 0
    fi
    # Caddy's site file holds password hashes: only root and Caddy may read it.
    if [ -f "$CONF/caddy/kvm-edge.caddy" ] && getent group caddy >/dev/null; then
        chgrp caddy "$CONF/caddy/kvm-edge.caddy" && chmod 0640 "$CONF/caddy/kvm-edge.caddy"
    fi

    # Caddy's admin API listens on localhost:2019 by default, with no password, so
    # any program on this host could rewrite what Caddy serves. Move it to a socket
    # in a directory only the caddy user (and root) can open.
    local dropin_changed=no
    if [ ! -f "$CADDY_DROPIN" ]; then
        install -d -m 0755 "$(dirname "$CADDY_DROPIN")"
        printf '%s\n' '# Added by KVM Edge: a private directory for Caddy'"'"'s admin socket.' '[Service]' \
            'RuntimeDirectory=caddy' 'RuntimeDirectoryMode=0700' > "$CADDY_DROPIN"
        systemctl daemon-reload
        dropin_changed=yes
    fi
    local status
    status=$(python3 -I "$PREFIX/kvmedge/caddyadmin.py" check "$CADDYFILE") || status=unsure
    case "$status" in
        present)
            if [ "$dropin_changed" = yes ]; then systemctl try-restart caddy || true; fi
            return 0 ;;
        custom)
            warn "$CADDYFILE already sets Caddy's admin API, so it was left alone."
            warn "KVM Edge recommends \"admin unix/$CADDY_ADMIN_SOCKET\" in its global options."
            return 0 ;;
        needed) ;;
        *)
            warn "Couldn't safely add Caddy's admin socket to $CADDYFILE. Add this to its global options yourself:"
            warn "    admin unix/$CADDY_ADMIN_SOCKET"
            return 0 ;;
    esac
    say "Moving Caddy's admin API to a private socket"
    local backup
    backup="$CADDYFILE.before-kvm-edge-admin.$(date +%Y%m%d%H%M%S)"
    cp -p "$CADDYFILE" "$backup"
    python3 -I "$PREFIX/kvmedge/caddyadmin.py" write "$CADDYFILE" >/dev/null
    if caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1; then
        # A reload would look for the new socket before Caddy listens on it: restart instead.
        systemctl try-restart caddy || warn "Caddy didn't restart. Check it with: systemctl status caddy"
        echo "    Added \"admin unix/$CADDY_ADMIN_SOCKET\" to $CADDYFILE (backup: $backup)."
        echo "    Caddy restarted to move it, so its sites paused for a moment."
    else
        cp -p "$backup" "$CADDYFILE"
        warn "Caddy rejected its configuration with the admin socket, so $CADDYFILE was left unchanged."
    fi
}

install_units() {
    say "Installing and starting services"
    for unit in "${UNITS[@]}"; do
        install -m 0644 "$SOURCE/deploy/systemd/$unit" "/etc/systemd/system/$unit"
    done
    systemctl daemon-reload
    systemctl enable --quiet kvm-edge-firewall.service kvm-edge-agent.service kvm-edge-ui.service
    # Start the firewall unit now too, not only at the next boot, so a host firewall
    # reload restores KVM Edge's rules from the start.
    systemctl restart kvm-edge-firewall.service kvm-edge-agent.service kvm-edge-ui.service
}

finish() {
    local host
    host=$(hostname -f 2>/dev/null || hostname)
    cat <<EOF

KVM Edge is running on 127.0.0.1:$port of this host.

Open it from your workstation through an SSH tunnel:

    ssh -N -L 127.0.0.1:$port:127.0.0.1:$port you@$host

then browse to http://127.0.0.1:$port. Changes are applied from the
Deployments page; each one must be confirmed or it rolls back.

Check the services with: systemctl status kvm-edge-agent kvm-edge-ui
EOF
}

if [ "$action" = uninstall ]; then
    uninstall
    exit 0
fi

[ -f "$SOURCE/app.py" ] && [ -d "$SOURCE/kvmedge" ] || die "Run install.sh from a KVM Edge checkout."
if [ "$with_packages" = yes ]; then install_packages; fi
check_python
install_files
enable_forwarding
connect_caddy
secure_caddy
install_units
finish
