#!/bin/bash
# Install or update KVM Edge on an Ubuntu LTS host (Debian 12 and 13 work too).
# Run as root from a release or checkout, or let it download the newest release:
#
#   sudo ./install.sh [--port 8080] [--no-kvm] [--no-docker] [--no-caddy] [--no-packages]
#   sudo ./install.sh --check        show what it finds and would install, change nothing
#   sudo ./install.sh --skip-checks  install even if the release's checks of this host find a problem
#   sudo ./install.sh --uninstall
#
# Anything missing is installed: KVM (QEMU and libvirt), Docker with Compose, and Caddy.
# What's already here, from any source, is left as it is. Rerunning it updates KVM Edge
# with the same choices (so does "sudo kvm-edge update"); --with-kvm, --with-docker and
# --with-caddy undo an earlier --no-... Before changing anything, it checks that this
# release can read your configuration and records, and that the disks have room. Your
# configuration is kept, and the previous version comes back if the new one doesn't start.

set -euo pipefail

PREFIX=/opt/kvm-edge
STATE=/var/lib/kvm-edge
AGENT_STATE=/var/lib/kvm-edge-agent
CONF=/etc/kvm-edge
CHOICES=$CONF/install.conf
BACKUPS=/var/backups/kvm-edge
COMMAND=/usr/local/sbin/kvm-edge
SERVICE_USER=kvm-edge
UNITS=(kvm-edge-agent.service kvm-edge-ui.service kvm-edge-firewall.service)
CADDYFILE=/etc/caddy/Caddyfile
IMPORT_LINE="import $CONF/caddy/*.caddy"
CADDY_DROPIN=/etc/systemd/system/caddy.service.d/kvm-edge.conf
CADDY_ADMIN_SOCKET=/run/caddy/admin.sock
# Caddy's own package source: Ubuntu 22.04 has no Caddy, and the 2.6 in later Ubuntu and Debian
# releases can't serve websites behind Cloudflare's proxy (that needs 2.10). Its signing key is
# only trusted if its fingerprint is Caddy's, as published since 2016.
CADDY_KEY_URL=https://dl.cloudsmith.io/public/caddy/stable/gpg.key
CADDY_FINGERPRINT=65760C51EDEA2017CEA2CA15155B6D79CA56EA34
CADDY_KEYRING=/usr/share/keyrings/caddy-stable-archive-keyring.asc
CADDY_SOURCE=/etc/apt/sources.list.d/caddy-stable.list
REPOSITORY=proforcetech/kvmwebui
SOURCE=$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)
export DEBIAN_FRONTEND=noninteractive

original_arguments=("$@")
flag_port='' flag_kvm='' flag_docker='' flag_caddy='' flag_packages='' skip_checks=no
action=install

usage() {
    sed -n '2,15s/^# \{0,1\}//p' "$SOURCE/install.sh" 2>/dev/null || true
    exit "${1:-0}"
}

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mWarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --port) flag_port=${2:?--port needs a number}; shift 2 ;;
        --no-kvm) flag_kvm=no; shift ;;
        --with-kvm) flag_kvm=yes; shift ;;
        --no-docker) flag_docker=no; shift ;;
        --with-docker) flag_docker=yes; shift ;;
        --no-caddy) flag_caddy=no; shift ;;
        --with-caddy) flag_caddy=yes; shift ;;
        --no-packages) flag_packages=no; shift ;;
        --check) action=check; shift ;;
        --skip-checks) skip_checks=yes; shift ;;
        --uninstall) action=uninstall; shift ;;
        -h|--help) usage ;;
        *) warn "Unknown option: $1"; usage 1 ;;
    esac
done

# ---------- choices: flags, then what was saved last time, then the defaults

saved_kvm='' saved_docker='' saved_caddy='' saved_packages='' saved_port='' update_repository=$REPOSITORY
load_choices() {
    local key value
    if [ -r "$CHOICES" ]; then
        while IFS='=' read -r key value; do
            case "$key=$value" in
                WITH_KVM=yes|WITH_KVM=no) saved_kvm=$value ;;
                WITH_DOCKER=yes|WITH_DOCKER=no) saved_docker=$value ;;
                WITH_CADDY=yes|WITH_CADDY=no) saved_caddy=$value ;;
                WITH_PACKAGES=yes|WITH_PACKAGES=no) saved_packages=$value ;;
                UPDATE_REPO=*) if [[ $value =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then update_repository=$value; fi ;;
            esac
        done < "$CHOICES"
    fi
    if [ -r /etc/default/kvm-edge ]; then
        saved_port=$(sed -n 's/^KVM_EDGE_PORT=\([0-9]\{1,5\}\)$/\1/p' /etc/default/kvm-edge | head -n 1)
    fi
}
load_choices
port=${flag_port:-${saved_port:-8080}}
with_kvm=${flag_kvm:-${saved_kvm:-yes}}
with_docker=${flag_docker:-${saved_docker:-yes}}
with_caddy=${flag_caddy:-${saved_caddy:-yes}}
with_packages=${flag_packages:-${saved_packages:-yes}}

case "$port" in ''|*[!0-9]*) die "--port must be a number." ;; esac
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "--port must be between 1 and 65535."
if [ "$action" != check ]; then
    [ "$(id -u)" -eq 0 ] || die "Run this as root, for example: sudo $0"
fi

# ---------- removing

uninstall() {
    say "Stopping and removing KVM Edge services"
    systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
    for unit in "${UNITS[@]}"; do rm -f "/etc/systemd/system/$unit"; done
    systemctl daemon-reload
    rm -rf "$PREFIX" "$PREFIX.previous" "$PREFIX.failed" /var/lib/kvm-edge-update
    if [ -L "$COMMAND" ]; then rm -f "$COMMAND"; fi
    cat <<EOF

KVM Edge's services, program files and the kvm-edge command are removed. These were kept:
  $STATE              saved configuration and revision history
  $AGENT_STATE   record of what was applied, backup settings (the passphrase,
                            destinations' passwords and keys), and Docker stacks'
                            compose files and data in stacks/ (root only)
  $CONF               firewall rules, Caddy websites, and the installer's choices
  $BACKUPS     copies of the above made before each update
  /etc/sysctl.d/90-kvm-edge.conf (and 91-kvm-edge-ipv6.conf, if VMs had IPv6)
The libvirt network, the loaded nftables tables (ip kvmwebui, ip6 kvmwebui6,
inet kvmwebui_host), and the
"$IMPORT_LINE" line in $CADDYFILE are also still in place.
Remove them by hand if you no longer want them. Caddy's admin API stays on
its private socket ($CADDY_DROPIN and the "admin" line in
$CADDYFILE), which is safer whether or not you use KVM Edge.
KVM, Docker and Caddy stay installed: remove them with apt if you no longer want them.
If the installer added Caddy's package source, it's in $CADDY_SOURCE.
EOF
}

# ---------- getting a release when not run from one

in_release() { [ -f "$SOURCE/app.py" ] && [ -d "$SOURCE/kvmedge" ] && [ -f "$SOURCE/install.sh" ]; }

need_python() {
    if ! command -v python3 >/dev/null; then
        { [ "$with_packages" = yes ] && command -v apt-get >/dev/null; } || die "KVM Edge needs python3. Install it, then rerun."
        say "Installing python3"
        apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 >/dev/null
    fi
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null \
        || die "KVM Edge needs Python 3.10 or newer."
}

bootstrap() {
    { command -v curl >/dev/null && command -v tar >/dev/null; } || die "Downloading KVM Edge needs curl and tar."
    say "Finding the newest KVM Edge release"
    local tag directory
    tag=$(curl -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$update_repository/releases/latest" \
          | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["tag_name"])') \
        || die "Couldn't find a release of $update_repository on GitHub. If GitHub is limiting requests from this address, try again in an hour."
    [[ $tag =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || die "The newest release's tag, $tag, isn't a version."
    directory=$(mktemp -d /tmp/kvm-edge-install.XXXXXX)
    say "Downloading KVM Edge $tag"
    curl -fsSL "https://github.com/$update_repository/archive/refs/tags/$tag.tar.gz" \
        | tar -xz -C "$directory" --strip-components=1 --no-same-owner --no-same-permissions \
        || die "Couldn't download KVM Edge $tag."
    { [ -f "$directory/install.sh" ] && [ -f "$directory/app.py" ]; } || die "$tag doesn't look like a KVM Edge release."
    exec bash "$directory/install.sh" "${original_arguments[@]}"
}

# ---------- packages

plan_packages() {
    # Prints what's on the host and what will be added; writes the packages to install to $1.
    python3 -I "$SOURCE/kvmedge/hostsetup.py" plan --port "$port" --kvm "$with_kvm" --docker "$with_docker" \
        --caddy "$with_caddy" --packages "$with_packages" --out "$1"
}

add_caddy_source() {
    say "Adding Caddy's own package source"
    local key fingerprint
    key=$(mktemp)
    if ! python3 -I -c '
import sys, urllib.request
request = urllib.request.Request(sys.argv[1], headers={"User-Agent": "kvm-edge-installer"})
with urllib.request.urlopen(request, timeout=30) as response, open(sys.argv[2], "wb") as output:
    output.write(response.read(256 * 1024))' "$CADDY_KEY_URL" "$key" 2>/dev/null; then
        rm -f "$key"
        warn "Couldn't download Caddy's package key from $CADDY_KEY_URL."
        return 1
    fi
    fingerprint=$(python3 -I "$SOURCE/kvmedge/hostsetup.py" fingerprint "$key" 2>/dev/null || true)
    if [ "$fingerprint" != "$CADDY_FINGERPRINT" ]; then
        rm -f "$key"
        warn "The key at $CADDY_KEY_URL isn't Caddy's (fingerprint ${fingerprint:-unreadable}, expected $CADDY_FINGERPRINT), so Caddy's package source wasn't added."
        return 1
    fi
    install -m 0644 "$key" "$CADDY_KEYRING"
    rm -f "$key"
    printf '%s\n' "# Added by KVM Edge: Caddy's own packages, signed by key $CADDY_FINGERPRINT." \
        "deb [signed-by=$CADDY_KEYRING] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" \
        > "$CADDY_SOURCE"
    apt-get update -qq || warn "apt-get update failed after adding Caddy's package source."
}

install_stopped() {
    # Install a package without starting its service (policy-rc.d tells the package's scripts not to),
    # then keep it from starting at boot, where it would fail on ports another program holds.
    local name=$1 policy=/usr/sbin/policy-rc.d made=no
    if [ ! -e "$policy" ]; then
        printf '#!/bin/sh\n# Left by KVM Edge'"'"'s installer if it was interrupted; safe to delete.\nexit 101\n' > "$policy"
        chmod 0755 "$policy"
        made=yes
    fi
    apt-get install -y -qq --no-install-recommends "$name" >/dev/null || warn "Couldn't install $name."
    if [ "$made" = yes ]; then rm -f "$policy"; fi
    systemctl disable --now "$name" >/dev/null 2>&1 || true
}

upgrade_caddy() {
    # Keep the Caddyfile as it is (KVM Edge's import line is in it), and Caddy stopped if it was.
    local policy=/usr/sbin/policy-rc.d made=no
    say "Upgrading Caddy from Caddy's own packages"
    if ! systemctl is-active --quiet caddy && [ ! -e "$policy" ]; then
        printf '#!/bin/sh\n# Left by KVM Edge'"'"'s installer if it was interrupted; safe to delete.\nexit 101\n' > "$policy"
        chmod 0755 "$policy"
        made=yes
    fi
    apt-get install -y -qq --only-upgrade -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        caddy >/dev/null || warn "Couldn't upgrade Caddy. Websites behind Cloudflare's proxy need Caddy 2.10 or later."
    if [ "$made" = yes ]; then rm -f "$policy"; fi
}

install_packages() {
    local plan=$1 required=() optional=() stopped=() kept=() kind name skip_caddy=no source_failed=no upgrade=no
    while read -r kind name; do
        case "$kind" in
            source) if [ "$name" = caddy ]; then add_caddy_source || source_failed=yes; fi ;;
            upgrade) if [ "$name" = caddy ]; then upgrade=yes; fi ;;
            required) required+=("$name") ;;
            optional) optional+=("$name") ;;
            stopped) stopped+=("$name") ;;
        esac
    done < "$plan"
    if [ "$source_failed" = yes ]; then
        if [ "$upgrade" = yes ]; then
            upgrade=no
            warn "Caddy wasn't upgraded, so websites behind Cloudflare's proxy won't work until it's 2.10 or later."
        elif apt-cache policy caddy 2>/dev/null | grep -q 'Candidate: [0-9]'; then
            warn "Installing this system's Caddy instead, which serves websites but not ones behind Cloudflare's proxy (that needs Caddy 2.10 or later)."
        else
            skip_caddy=yes
        fi
    fi
    if [ "$upgrade" = yes ]; then upgrade_caddy; fi
    if [ "$skip_caddy" = yes ]; then
        warn "Caddy wasn't installed, so websites can't be served yet. Port forwarding works without it."
        for name in "${stopped[@]}"; do if [ "$name" != caddy ]; then kept+=("$name"); fi; done
        stopped=("${kept[@]}") kept=()
    fi
    # Packages kept stopped are installed on their own, at the end.
    for name in "${optional[@]}"; do
        case " ${stopped[*]} " in *" $name "*) continue ;; esac
        if [ "$name" = caddy ] && [ "$skip_caddy" = yes ]; then continue; fi
        kept+=("$name")
    done
    optional=("${kept[@]}")
    if [ ${#required[@]} -gt 0 ]; then
        say "Installing ${required[*]}"
        apt-get install -y -qq --no-install-recommends "${required[@]}" >/dev/null \
            || die "Couldn't install ${required[*]}. Fix the problem apt reported above, then rerun."
    fi
    if [ ${#optional[@]} -gt 0 ]; then
        say "Installing ${optional[*]}"
        if ! apt-get install -y -qq --no-install-recommends "${optional[@]}" >/dev/null; then
            for name in "${optional[@]}"; do
                apt-get install -y -qq --no-install-recommends "$name" >/dev/null || warn "Couldn't install $name."
            done
        fi
    fi
    for name in "${stopped[@]}"; do
        say "Installing $name, kept stopped"
        install_stopped "$name"
    done
}

prepare_kvm() {
    if [ "$with_kvm" = yes ] && [ ! -e /dev/kvm ]; then
        if grep -qw vmx /proc/cpuinfo; then modprobe kvm_intel 2>/dev/null || true
        elif grep -qw svm /proc/cpuinfo; then modprobe kvm_amd 2>/dev/null || true; fi
        [ -e /dev/kvm ] || warn "/dev/kvm isn't there, so VMs can't start. Check that virtualization is turned on in the firmware."
    fi
    if ! systemctl is-active --quiet libvirtd.service && ! systemctl is-active --quiet virtqemud.service virtqemud.socket; then
        if systemctl cat libvirtd.service >/dev/null 2>&1; then
            systemctl enable --now libvirtd.service 2>/dev/null || true
        fi
    fi
    virsh -c qemu:///system version >/dev/null 2>&1 || warn "libvirt isn't answering. Check it with: systemctl status libvirtd"
}

# ---------- KVM Edge itself

git_here() { git -c safe.directory="$SOURCE" -C "$SOURCE" "$@"; }

source_version() {
    local version
    version=$(tr -d '[:space:]' < "$SOURCE/VERSION" 2>/dev/null || true)
    version=${version:-0.0.0}
    # From a checkout that isn't exactly the release, say which commit.
    if command -v git >/dev/null && git_here rev-parse --git-dir >/dev/null 2>&1; then
        local commit tagged dirty=''
        commit=$(git_here rev-parse --short HEAD 2>/dev/null || echo unknown)
        tagged=$(git_here tag --points-at HEAD 2>/dev/null | grep -Fx "v$version" || true)
        git_here diff --quiet HEAD 2>/dev/null || dirty=.dirty
        if [ -z "$tagged" ] || [ -n "$dirty" ]; then version="$version+git.$commit$dirty"; fi
    fi
    printf '%s\n' "$version"
}

run_checks() {
    # This release reads KVM Edge's files the way it will once installed, and checks the disks have room.
    say "Checking this host and KVM Edge's data"
    if python3 -I "$SOURCE/kvm-edge.py" check; then return 0; fi
    if [ "$skip_checks" = yes ]; then
        warn "Installing anyway, as --skip-checks asks."
        return 0
    fi
    die "Nothing was changed. Fix the problems above, or install anyway with --skip-checks."
}

backup_state() {
    # Before an update: KVM Edge's configuration and records, small files only (not stacks' data).
    local file path paths=()
    install -d -m 0700 "$BACKUPS"
    file="$BACKUPS/kvm-edge-${previous_version//[^0-9A-Za-z.+-]/_}-$(date +%Y%m%d%H%M%S).tar.gz"
    for path in "${STATE#/}" "${CONF#/}"; do
        if [ -e "/$path" ]; then paths+=("$path"); fi
    done
    if [ -d "$AGENT_STATE" ]; then
        while IFS= read -r path; do paths+=("$path"); done < <(cd / && find "${AGENT_STATE#/}" -maxdepth 1 -type f)
    fi
    [ ${#paths[@]} -gt 0 ] || return 0
    (umask 077 && tar -C / -czf "$file" "${paths[@]}") || die "Couldn't back up KVM Edge's state to $file."
    state_backup=$file
    # Keep the five newest.
    find "$BACKUPS" -maxdepth 1 -name 'kvm-edge-*.tar.gz' -printf '%T@ %p\n' | sort -rn | tail -n +6 | cut -d' ' -f2- \
        | xargs -r rm -f
}

install_files() {
    say "Installing KVM Edge $version to $PREFIX"
    getent group "$SERVICE_USER" >/dev/null || groupadd --system "$SERVICE_USER"
    getent passwd "$SERVICE_USER" >/dev/null || useradd --system --gid "$SERVICE_USER" \
        --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"

    local staging
    staging=$(mktemp -d "$PREFIX.new.XXXXXX")
    cp -r "$SOURCE/app.py" "$SOURCE/agent.py" "$SOURCE/kvm-edge.py" "$SOURCE/kvmedge" "$SOURCE/static" \
        "$SOURCE/deploy" "$SOURCE/README.md" "$staging/"
    printf '%s\n' "$version" > "$staging/VERSION"
    find "$staging" -name '__pycache__' -prune -exec rm -rf {} +
    chown -R root:root "$staging"
    chmod -R u=rwX,go=rX "$staging"
    chmod 0755 "$staging/kvm-edge.py"
    # The running version stays as $PREFIX.previous until the new one is up.
    rm -rf "$PREFIX.previous" "$PREFIX.failed"
    if [ -d "$PREFIX" ]; then mv "$PREFIX" "$PREFIX.previous"; fi
    mv "$staging" "$PREFIX"
    ln -sfn "$PREFIX/kvm-edge.py" "$COMMAND"

    install -d -m 0755 "$CONF" "$CONF/caddy"
    install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 "$STATE"
    install -d -m 0700 "$AGENT_STATE"

    if [ -f "$SOURCE/state/config.json" ] && [ ! -e "$STATE/config.json" ]; then
        say "Copying your existing configuration from $SOURCE/state"
        cp -r "$SOURCE/state/." "$STATE/"
        rm -f "$STATE/config.lock"
        chown -R "$SERVICE_USER:$SERVICE_USER" "$STATE"
    fi
    printf 'KVM_EDGE_PORT=%s\n' "$port" > /etc/default/kvm-edge
}

save_choices() {
    install -d -m 0755 "$CONF"
    cat > "$CHOICES" <<EOF
# The choices KVM Edge's installer made, reused when it runs again and by "kvm-edge update".
# Change them by running install.sh again with --no-... or --with-... options.
WITH_KVM=$with_kvm
WITH_DOCKER=$with_docker
WITH_CADDY=$with_caddy
WITH_PACKAGES=$with_packages
UPDATE_REPO=$update_repository
EOF
}

enable_forwarding() {
    say "Turning on IPv4 forwarding"
    printf '%s\n' '# Managed by KVM Edge: guests reach the internet through this host.' \
        'net.ipv4.ip_forward = 1' > /etc/sysctl.d/90-kvm-edge.conf
    sysctl -q -p /etc/sysctl.d/90-kvm-edge.conf
}

connect_caddy() {
    if ! command -v caddy >/dev/null || [ ! -f "$CADDYFILE" ]; then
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
        echo "    Added \"admin unix/$CADDY_ADMIN_SOCKET\" to $CADDYFILE (backup: $backup)."
        if systemctl is-active --quiet caddy; then
            # A reload would look for the new socket before Caddy listens on it: restart instead.
            systemctl try-restart caddy || warn "Caddy didn't restart. Check it with: systemctl status caddy"
            echo "    Caddy restarted to move it, so its sites paused for a moment."
        fi
    else
        cp -p "$backup" "$CADDYFILE"
        warn "Caddy rejected its configuration with the admin socket, so $CADDYFILE was left unchanged."
    fi
}

install_units() {
    say "Installing and starting services"
    for unit in "${UNITS[@]}"; do
        install -m 0644 "$PREFIX/deploy/systemd/$unit" "/etc/systemd/system/$unit"
    done
    systemctl daemon-reload
    systemctl enable --quiet kvm-edge-firewall.service kvm-edge-agent.service kvm-edge-ui.service
    # Start the firewall unit now too, not only at the next boot, so a host firewall
    # reload restores KVM Edge's rules from the start.
    systemctl restart kvm-edge-firewall.service kvm-edge-agent.service kvm-edge-ui.service || true
}

healthy() {
    # Up to 30 seconds for both services to run and the UI to answer.
    local _
    for _ in $(seq 30); do
        if systemctl is-active --quiet kvm-edge-agent.service && systemctl is-active --quiet kvm-edge-ui.service \
            && python3 -I -c '
import sys, urllib.error, urllib.request
try:
    urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/", timeout=3)
except urllib.error.HTTPError:
    pass  # Any answer means it is up.
except OSError:
    sys.exit(1)' "$port" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

roll_back() {
    warn "KVM Edge $version didn't start. Putting back $previous_version."
    journalctl -u kvm-edge-agent.service -u kvm-edge-ui.service -n 20 --no-pager >&2 2>/dev/null || true
    systemctl stop "${UNITS[@]}" 2>/dev/null || true
    rm -rf "$PREFIX.failed"
    mv "$PREFIX" "$PREFIX.failed"
    mv "$PREFIX.previous" "$PREFIX"
    if [ -n "$state_backup" ]; then tar -C / -xzf "$state_backup"; fi
    if [ -d "$PREFIX/deploy/systemd" ]; then
        for unit in "${UNITS[@]}"; do install -m 0644 "$PREFIX/deploy/systemd/$unit" "/etc/systemd/system/$unit"; done
        systemctl daemon-reload
    fi
    systemctl restart kvm-edge-firewall.service kvm-edge-agent.service kvm-edge-ui.service || true
    if healthy; then
        die "The update failed and $previous_version is running again. The failed version is in $PREFIX.failed."
    fi
    die "The update failed, and $previous_version didn't start either. Check: journalctl -u kvm-edge-agent -u kvm-edge-ui"
}

finish() {
    local host
    host=$(hostname -f 2>/dev/null || hostname)
    if [ "$previous_version" = "$version" ]; then
        printf '\nKVM Edge %s is installed again, with the choices in %s.\n' "$version" "$CHOICES"
        return
    elif [ -n "$previous_version" ]; then
        printf '\nKVM Edge is updated from %s to %s.\n' "$previous_version" "$version"
        return
    fi
    cat <<EOF

KVM Edge $version is running on 127.0.0.1:$port of this host.

Open it from your workstation through an SSH tunnel:

    ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:$port:127.0.0.1:$port you@$host

then browse to http://127.0.0.1:$port. Changes are applied from the
Deployments page; each one must be confirmed or it rolls back.

Check on it with:        kvm-edge status
Stop, start or restart:  sudo kvm-edge stop|start|restart
Update later with:       sudo kvm-edge update
EOF
}

# ---------- what runs

if [ "$action" = uninstall ]; then
    uninstall
    exit 0
fi

if [ "$action" = check ]; then
    in_release || die "Run --check from a KVM Edge release or checkout."
    command -v python3 >/dev/null || die "Checking needs python3."
    status=0
    plan_packages /dev/null || status=$?
    python3 -I "$SOURCE/kvm-edge.py" check || status=1
    exit "$status"
fi

need_python
in_release || bootstrap
version=$(source_version)
previous_version=''
state_backup=''
if [ -f "$PREFIX/VERSION" ]; then
    previous_version=$(tr -d '[:space:]' < "$PREFIX/VERSION")
elif [ -d "$PREFIX" ]; then
    previous_version=unknown
fi
run_checks

if [ "$with_packages" = yes ]; then
    say "Updating the package lists"
    apt-get update -qq || warn "apt-get update failed, so the package lists may be old."
fi
plan_file=$(mktemp)
trap 'rm -f "$plan_file"' EXIT
plan_packages "$plan_file" || die "Fix the problems above, then run the installer again."
if [ "$with_packages" = yes ]; then install_packages "$plan_file"; fi
{ command -v virsh >/dev/null && command -v nft >/dev/null; } \
    || die "KVM Edge needs libvirt (virsh) and nftables (nft). Install them, then rerun."
prepare_kvm

if [ -n "$previous_version" ]; then
    say "Backing up KVM Edge's configuration before updating from $previous_version"
    backup_state
fi
install_files
enable_forwarding
connect_caddy
secure_caddy
install_units
if ! healthy; then
    if [ -d "$PREFIX.previous" ]; then roll_back; fi
    die "KVM Edge didn't start. Check: journalctl -u kvm-edge-agent -u kvm-edge-ui"
fi
rm -rf "$PREFIX.previous" "$PREFIX.failed"
save_choices
finish
