"""What's on this host, and what install.sh should add to it.

install.sh runs this before it changes anything:

    python3 -I hostsetup.py plan --port 8080 --kvm yes --docker yes --caddy yes --packages yes --out FILE

It prints a report of what it found (the system, hardware virtualization, libvirt,
Docker, other hypervisors and container tools, firewalls, ports in use, bridges)
and what it will install, then writes the plan to FILE, one line each:
"required NAME" or "optional NAME" for packages, "source caddy" when Caddy's own
package source has to be added first, "upgrade caddy" when an older Caddy package
has to be upgraded from it, and "stopped caddy" when Caddy has to be installed
without starting, because another program holds its ports. It exits 2 when the
install can't go ahead, saying why.

    python3 -I hostsetup.py fingerprint KEY.asc

prints the fingerprint of an ASCII-armoured OpenPGP public key, so install.sh can
check Caddy's signing key without gpg.

It only ever adds what's missing. Software already on the host, from whatever
source, is left as it is: an existing libvirt, Docker from Docker's own packages or
the snap store, or Caddy is never replaced or installed a second time. The one
exception: a Caddy package older than 2.10 is upgraded from Caddy's own packages,
since it can't serve websites behind Cloudflare's proxy (Ubuntu and Debian ship 2.6).

Standalone, with no imports from the rest of KVM Edge, so install.sh can run it
with python3 -I from a checkout, before anything is installed.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys


# Tested Ubuntu LTS releases, and Debian releases that work too.
UBUNTU_LTS = ("22.04", "24.04", "26.04")
DEBIAN = ("12", "13")

BASE = ["iproute2", "nftables", "libvirt-daemon-system", "libvirt-clients", "dnsmasq-base"]
BACKUP_TOOLS = ["openssl", "qemu-utils", "zstd", "openssh-client"]
KVM_X86 = ["qemu-system-x86", "qemu-utils", "ovmf"]
TPM = ["swtpm", "swtpm-tools"]
DOCKER_ENGINES = ("docker.io", "docker-ce", "moby-engine")
OTHER_WEB_SERVERS = ("nginx", "apache2", "httpd", "lighttpd", "haproxy", "traefik")
# Older Caddy can't take Cloudflare's post-quantum key exchange, the only one Cloudflare offers origins.
CADDY_MINIMUM = (2, 10)


def caddy_version(text):
    """(major, minor) of "2.6.2-6" (a package), "v2.10.0 h1:…" (`caddy version`) or "1:2.6.2", or None."""
    found = re.match(r"\s*(?:\d+:)?v?(\d+)\.(\d+)", text or "")
    return (int(found.group(1)), int(found.group(2))) if found else None


class Runner:
    """Runs commands and reads files, relative to a root directory for files, so tests can supply both."""

    def __init__(self, root="/"):
        self.root = Path(root)

    def run(self, *arguments, timeout=20):
        if not shutil.which(arguments[0]):
            return 127, ""
        try:
            result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout,
                                    env={**os.environ, "LC_ALL": "C"})
        except (OSError, subprocess.SubprocessError):
            return 1, ""
        return result.returncode, result.stdout

    def read(self, path):
        try:
            return (self.root / path.lstrip("/")).read_text(errors="replace")
        except OSError:
            return None

    def exists(self, path):
        return (self.root / path.lstrip("/")).exists()

    def which(self, name):
        return shutil.which(name) is not None


def parse_os_release(text):
    found = {}
    for line in (text or "").splitlines():
        key, _, value = line.partition("=")
        if key and value:
            found[key.strip()] = value.strip().strip('"').strip("'")
    return found


def parse_listeners(text):
    """{port: [program, ...]} from `ss -Hltnp`; programs are only named when run as root."""
    found = {}
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) < 4:
            continue
        port = words[3].rsplit(":", 1)[-1]
        if not port.isdigit():
            continue
        names = re.findall(r'\(\("([^"]+)"', line)
        found.setdefault(int(port), [])
        for name in names or ["another program"]:
            if name not in found[int(port)]:
                found[int(port)].append(name)
    return found


def parse_candidates(text):
    """{package: has a candidate} from `apt-cache policy NAME...`."""
    found, current = {}, None
    for line in (text or "").splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            current = line[:-1]
            found[current] = False
        elif current and line.strip().startswith("Candidate:"):
            found[current] = line.split(":", 1)[1].strip() not in ("", "(none)")
    return found


def detect(runner, port):
    """Facts about the host, as a dict of plain values."""
    facts = {"os": parse_os_release(runner.read("/etc/os-release")), "arch": platform.machine(), "port": port}
    cpuinfo = runner.read("/proc/cpuinfo") or ""
    flags = set(re.findall(r"\b(vmx|svm)\b", cpuinfo))
    facts["virtualization"] = sorted(flags)
    facts["devKvm"] = runner.exists("/dev/kvm")
    modules = {line.split()[0] for line in (runner.read("/proc/modules") or "").splitlines() if line.strip()}
    facts["otherHypervisors"] = [name for module, name in (("vboxdrv", "VirtualBox"), ("vmmon", "VMware"))
                                 if module in modules]
    code, out = runner.run("dpkg-query", "-W", "-f", "${Package}\t${db:Status-Status}\t${Version}\n")
    facts["dpkg"] = code != 127
    facts["packages"] = {words[0].split(":")[0]: words[2] for words in (line.split("\t") for line in out.splitlines())
                         if len(words) == 3 and words[1] == "installed"}
    code, out = runner.run("snap", "list")
    facts["snaps"] = [line.split()[0] for line in out.splitlines()[1:] if line.split()] if code == 0 else []
    facts["commands"] = {name: runner.which(name) for name in (
        "virsh", "qemu-system-x86_64", "docker", "docker-compose", "podman", "incus", "lxc", "caddy", "ufw",
        "firewall-cmd", "apt-get", "systemctl")}
    facts["active"] = {}
    for service in ("libvirtd", "virtqemud", "docker", "firewalld", "caddy", "kvm-edge-ui", "multipathd"):
        code, out = runner.run("systemctl", "is-active", service)
        facts["active"][service] = out.strip() == "active"
    facts["caddyVersion"] = None
    if facts["commands"]["caddy"]:
        code, out = runner.run("caddy", "version")
        facts["caddyVersion"] = out.strip() if code == 0 and out.strip() else None
    # Docker's Compose v2, as a CLI plugin or the standalone command.
    facts["composeV2"] = False
    if facts["commands"]["docker"]:
        code, out = runner.run("docker", "compose", "version", "--short")
        facts["composeV2"] = code == 0 and out.strip().lstrip("v")[:1] == "2"
    if not facts["composeV2"] and facts["commands"]["docker-compose"]:
        code, out = runner.run("docker-compose", "version", "--short")
        facts["composeV2"] = code == 0 and out.strip().lstrip("v")[:1] == "2"
    # libvirt's existing VMs and networks.
    facts["vms"], facts["networks"] = None, None
    if facts["commands"]["virsh"]:
        code, out = runner.run("virsh", "-c", "qemu:///system", "list", "--all", "--name")
        if code == 0:
            facts["vms"] = len([line for line in out.splitlines() if line.strip()])
        code, out = runner.run("virsh", "-c", "qemu:///system", "net-list", "--all", "--name")
        if code == 0:
            facts["networks"] = [line.strip() for line in out.splitlines() if line.strip()]
    # Bridges and their IPv4 subnets: KVM Edge's networks have to use others.
    facts["bridges"] = []
    code, out = runner.run("ip", "-j", "-4", "addr", "show", "type", "bridge")
    if code == 0:
        try:
            for link in json.loads(out or "[]"):
                for address in link.get("addr_info", []):
                    facts["bridges"].append(f"{link['ifname']} {address['local']}/{address['prefixlen']}")
        except (ValueError, KeyError, TypeError):
            pass
    code, out = runner.run("ss", "-Hltnp")
    facts["listeners"] = {str(key): value for key, value in parse_listeners(out).items()} if code == 0 else {}
    ufw = runner.read("/etc/ufw/ufw.conf") or ""
    facts["ufw"] = bool(re.search(r"^\s*ENABLED\s*=\s*yes", ufw, re.M | re.I))
    forward = re.search(r'^\s*DEFAULT_FORWARD_POLICY\s*=\s*"?(\w+)', runner.read("/etc/default/ufw") or "", re.M)
    facts["ufwForward"] = forward.group(1).upper() if forward else None
    return facts


def candidates(runner, names):
    """Which packages apt can install, or None when there's no apt to ask, or apt's package lists are
    empty because apt-get update hasn't run (as on a new cloud image)."""
    if not names:
        return {}
    lists = runner.root / "var/lib/apt/lists"
    if not any("_Packages" in path.name for path in (lists.iterdir() if lists.is_dir() else [])):
        return None
    code, out = runner.run("apt-cache", "policy", *names)
    if code == 127:
        return None
    found = parse_candidates(out)
    return {name: found.get(name, False) for name in names}


def plan(facts, kvm=True, docker=True, caddy=True, packages=True, available=None):
    """What to install and what to say about the host: {"required", "optional", "notes", "warnings", "errors"}.
    available is {package: apt can install it}, or None when unknown."""
    result = {"required": [], "optional": [], "sources": [], "stopped": [], "upgrades": [], "notes": [], "warnings": [],
              "errors": []}
    installed = facts["packages"]
    os_release = facts["os"]
    system, version = os_release.get("ID", ""), os_release.get("VERSION_ID", "")
    name = os_release.get("PRETTY_NAME") or "an unknown system"
    note, warn, error = result["notes"].append, result["warnings"].append, result["errors"].append

    note(f"{name}, {facts['arch']}")
    if system == "ubuntu" and version not in UBUNTU_LTS:
        warn(f"KVM Edge is tested on Ubuntu LTS releases ({', '.join(UBUNTU_LTS)}), not Ubuntu {version}.")
    elif system == "debian" and version.split(".")[0] not in DEBIAN:
        warn(f"KVM Edge is tested on Ubuntu LTS and Debian {' and '.join(DEBIAN)}, not Debian {version}.")
    elif system not in ("ubuntu", "debian"):
        warn(f"KVM Edge is tested on Ubuntu LTS, not {name}.")
    if packages and not facts["commands"].get("apt-get"):
        error("This system has no apt-get, so the installer can't add packages. Install libvirt, nftables and "
              "iproute2 yourself, then rerun with --no-packages.")
    if not facts["commands"].get("systemctl"):
        error("KVM Edge runs as systemd services, and this system has no systemctl.")

    unavailable = {"required": [], "optional": []}

    def want(group, names, why):
        """Missing packages from names, unless apt can't install them, which is said once at the end."""
        for package in names:
            if package in installed or package in result["required"] + result["optional"] or any(
                    package == name for found in unavailable.values() for name, _ in found):
                continue
            if available is not None and not available.get(package, False):
                unavailable[group].append((package, why))
                continue
            result[group].append(package)

    # Hardware virtualization.
    if facts["virtualization"]:
        note(f"Hardware virtualization: yes ({', '.join(facts['virtualization'])})"
             + ("" if facts["devKvm"] else "; /dev/kvm appears once the kvm module is loaded"))
    elif facts["arch"] in ("x86_64", "amd64"):
        warn("This CPU doesn't offer hardware virtualization to this system (no vmx or svm flag), so VMs won't start. "
             "Turn on VT-x or AMD-V in the firmware settings, or, if this host is itself a VM, nested virtualization.")
    for other in facts["otherHypervisors"]:
        warn(f"{other} is loaded. Its VMs and KVM's generally can't run at the same time; stop one before starting the other.")

    # libvirt and QEMU.
    if facts["commands"].get("virsh"):
        existing = []
        if facts["vms"]:
            existing.append(f"{facts['vms']} VM{'s' if facts['vms'] != 1 else ''}")
        if facts["networks"]:
            existing.append(f"networks {', '.join(facts['networks'])}")
        note("libvirt: installed" + (f", with {' and '.join(existing)}, left as they are" if existing else ""))
    want("required", BASE, "KVM Edge's networks and firewall")
    if kvm:
        if facts["arch"] in ("x86_64", "amd64"):
            want("required", KVM_X86, "running VMs")
            want("optional", TPM, "a TPM for Windows 11 VMs")
        else:
            warn(f"KVM Edge creates VMs on x86-64 hosts only, so QEMU wasn't added on {facts['arch']}.")
    want("optional", BACKUP_TOOLS, "backups")

    # Docker: only ever added where there's none of any kind.
    engines = [package for package in DOCKER_ENGINES if package in installed]
    snap_docker = "docker" in facts["snaps"]
    if engines:
        note(f"Docker: installed ({engines[0]} {installed[engines[0]]}), left as it is")
    elif snap_docker:
        note("Docker: installed from the snap store, left as it is")
        warn("KVM Edge is tested with Docker from Ubuntu's packages (docker.io) or Docker's (docker-ce), "
             "not the snap. It talks to /var/run/docker.sock.")
    elif "podman-docker" in installed:
        note("Podman: installed with its docker command, left as it is")
        warn("KVM Edge's Containers page needs Docker's Engine; Podman's isn't supported, so Docker wasn't added.")
    elif facts["commands"].get("docker"):
        note("Docker: a docker command is installed outside the package manager, left as it is")
    if docker:
        if not (engines or snap_docker or "podman-docker" in installed or facts["commands"].get("docker")):
            want("optional", ["docker.io"], "Docker")
            want("optional", ["docker-compose-v2"], "Compose stacks")
            want("optional", ["git"], "stacks deployed from a Git repository")
        elif not facts["composeV2"]:
            # Compose from the same place the engine came from.
            if "docker.io" in engines:
                want("optional", ["docker-compose-v2"], "Compose stacks")
            elif "docker-ce" in engines:
                want("optional", ["docker-compose-plugin"], "Compose stacks")
            else:
                warn("Compose v2 isn't installed, so Compose stacks won't work until it is.")
    if facts["commands"].get("podman") and "podman-docker" not in installed:
        note("Podman: installed, left as it is (KVM Edge doesn't manage its containers)")
    for tool, bridge in (("lxd", "lxdbr0"), ("incus", "incusbr0")):
        if tool in facts["snaps"] or tool in installed or (tool == "incus" and facts["commands"].get("incus")):
            note(f"{tool.upper() if tool == 'lxd' else 'Incus'}: installed, left as it is, with its own bridge ({bridge}) and firewall rules")
    if facts["bridges"]:
        note("Bridges already here: " + "; ".join(facts["bridges"]) + ". KVM Edge's networks must use other subnets.")

    # Caddy, for websites: from Caddy's own packages, as the systems' are too old for Cloudflare's proxy
    # (or missing, on Ubuntu 22.04). Where another web server holds its ports, it's installed but kept
    # stopped, rather than failing to start.
    listeners = facts["listeners"]
    web_ports = {port: [program for program in listeners.get(str(port), []) if program != "caddy"] for port in (80, 443)}
    busy = "; ".join(f"port {port} is in use by {', '.join(programs)}" for port, programs in web_ports.items() if programs)
    if facts["commands"].get("caddy"):
        packaged = installed.get("caddy")
        found = packaged or facts.get("caddyVersion") or ""
        version, shown = caddy_version(found), found.split()[0].lstrip("v") if found.strip() else ""
        old = version is not None and version < CADDY_MINIMUM
        if old and packaged and caddy and packages and facts["commands"].get("apt-get"):
            result["sources"].append("caddy")
            result["upgrades"].append("caddy")
            note(f"Caddy: {shown} installed, to be upgraded from Caddy's own package source, as Caddy before 2.10 "
                 "can't serve websites behind Cloudflare's proxy")
        else:
            note(f"Caddy: {shown + ' ' if shown else ''}installed" + ("" if facts["active"].get("caddy") else ", but not running"))
            if old:
                warn(f"Caddy {shown} can't serve websites behind Cloudflare's proxy, which needs Caddy 2.10 or later. "
                     + ("It isn't from a package, so upgrade it yourself." if not packaged else
                        "Rerun without --no-packages or --no-caddy to upgrade it from Caddy's own packages."))
        if not facts["active"].get("caddy"):
            warn(f"Caddy can't serve websites while {busy}. Move that program off ports 80 and 443, then: "
                 "sudo systemctl enable --now caddy" if busy else
                 "Caddy isn't running, so websites aren't served. Start it with: sudo systemctl enable --now caddy")
    elif caddy:
        result["optional"].append("caddy")
        if facts["commands"].get("apt-get"):
            result["sources"].append("caddy")
            note(f"Caddy: from Caddy's own package source, as {name} has none" if available is not None
                 and not available.get("caddy", False) else
                 f"Caddy: from Caddy's own package source, as {name}'s is too old for websites behind Cloudflare's proxy")
        if busy:
            result["stopped"].append("caddy")
            warn(f"Caddy will be installed but kept stopped, because {busy}. Websites need Caddy on ports 80 and 443; "
                 "port forwarding works without it. Once they're free: sudo systemctl enable --now caddy")
    for program in sorted({program for programs in web_ports.values() for program in programs}
                          & set(OTHER_WEB_SERVERS)):
        note(f"{program}: running on port 80 or 443, left as it is")

    # The UI's own port.
    taken = listeners.get(str(facts["port"]), [])
    if taken and not facts["active"].get("kvm-edge-ui"):
        error(f"Port {facts['port']} is already in use by {', '.join(taken)}. Choose another with --port.")

    hint = " Is Ubuntu's universe component turned on? sudo add-apt-repository universe" if system == "ubuntu" else ""
    for group, say in (("required", error), ("optional", warn)):
        if unavailable[group]:
            say(("KVM Edge needs " if group == "required" else "These would be installed but ")
                + ("these, which aren't" if group == "required" else "aren't") + " in this host's package sources: "
                + ", ".join(f"{package} ({why})" for package, why in unavailable[group]) + "." + hint)

    # Firewalls that see forwarded traffic before KVM Edge's rules do.
    if facts["ufw"]:
        if facts["ufwForward"] in ("DROP", "REJECT"):
            warn("ufw is on and drops forwarded traffic (DEFAULT_FORWARD_POLICY in /etc/default/ufw), which includes "
                 "connections KVM Edge forwards to VMs. Allow them with \"ufw route allow\" rules, or use KVM Edge's "
                 "Firewall page instead of ufw.")
        else:
            note("ufw: on, left as it is")
    if facts["active"].get("firewalld"):
        warn("firewalld is running. Its zones can block traffic KVM Edge forwards to VMs: put KVM Edge's bridges in "
             "a zone that allows forwarding, or use KVM Edge's Firewall page instead.")
    return result


def fingerprint(armoured):
    """The fingerprint of the first key in an ASCII-armoured OpenPGP public key block (version 4 keys)."""
    lines = armoured.strip().splitlines()
    if not lines or lines[0].strip() != "-----BEGIN PGP PUBLIC KEY BLOCK-----":
        raise ValueError("not an armoured public key")
    body, in_body = [], False
    for line in lines[1:]:
        line = line.strip()
        if line.startswith("-----END") or (in_body and line.startswith("=")):
            break
        if in_body:
            body.append(line)
        elif not line:
            in_body = True  # Armour headers end with a blank line.
    data = base64.b64decode("".join(body), validate=True)
    first = data[0]
    if not first & 0x80:
        raise ValueError("not an OpenPGP packet")
    if first & 0x40:  # New packet format.
        tag, size = first & 0x3F, data[1]
        if size < 192:
            length, start = size, 2
        elif size < 224:
            length, start = ((size - 192) << 8) + data[2] + 192, 3
        elif size == 255:
            length, start = int.from_bytes(data[2:6], "big"), 6
        else:
            raise ValueError("a partial-length key packet")
    else:
        tag, kind = (first >> 2) & 0x0F, first & 0x03
        if kind == 3:
            raise ValueError("an indeterminate-length key packet")
        width = (1, 2, 4)[kind]
        length, start = int.from_bytes(data[1:1 + width], "big"), 1 + width
    packet = data[start:start + length]
    if tag != 6 or len(packet) != length or not packet or packet[0] != 4:
        raise ValueError("not a version 4 public key")
    return hashlib.sha1(b"\x99" + length.to_bytes(2, "big") + packet).hexdigest().upper()


def report(result, out):
    print("==> This host", file=out)
    for line in result["notes"]:
        print(f"    {line}", file=out)
    print("==> To install", file=out)
    print("    " + (" ".join(result["required"] + result["optional"]) or "Nothing: everything needed is here."), file=out)
    for line in result["warnings"]:
        print(f"Warning: {line}", file=out)
    for line in result["errors"]:
        print(f"Error: {line}", file=out)


def main(arguments=None, runner=None, out=sys.stdout):
    parser = argparse.ArgumentParser(description="Check this host and plan KVM Edge's installation.")
    parser.add_argument("command", choices=["plan", "fingerprint"])
    parser.add_argument("key", nargs="?", help="For fingerprint: the key file.")
    parser.add_argument("--port", type=int, default=8080)
    for name in ("kvm", "docker", "caddy", "packages"):
        parser.add_argument(f"--{name}", choices=["yes", "no"], default="yes")
    parser.add_argument("--out", help="Write the packages to install here, one per line.")
    parser.add_argument("--root", default="/", help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    if options.command == "fingerprint":
        try:
            print(fingerprint(Path(options.key or "").read_text(errors="replace")), file=out)
        except (OSError, ValueError, IndexError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0
    runner = runner or Runner(options.root)
    facts = detect(runner, options.port)
    wanted = {"kvm": options.kvm == "yes", "docker": options.docker == "yes", "caddy": options.caddy == "yes",
              "packages": options.packages == "yes"}
    available = None
    if wanted["packages"]:
        everything = BASE + KVM_X86 + TPM + BACKUP_TOOLS + ["docker.io", "docker-compose-v2", "docker-compose-plugin", "git",
                                                             "caddy"]
        available = candidates(runner, [name for name in everything if name not in facts["packages"]])
    result = plan(facts, available=available, **wanted)
    if wanted["packages"] and available is None and facts["commands"].get("apt-get"):
        result["notes"].append("apt's package lists are empty, so whether apt has each package isn't known yet. "
                               "The installer updates them first.")
    if not wanted["packages"]:
        result["required"], result["optional"], result["sources"], result["stopped"], result["upgrades"] = [], [], [], [], []
    report(result, out)
    if options.out:
        Path(options.out).write_text("".join(
            f"{kind} {name}\n" for kind, group in (("source", "sources"), ("upgrade", "upgrades"), ("required", "required"),
                                                   ("optional", "optional"), ("stopped", "stopped"))
            for name in result[group]))
    return 2 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
