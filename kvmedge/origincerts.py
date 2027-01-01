"""Cloudflare origin certificates, for websites behind Cloudflare's proxy.

Let's Encrypt can't reliably reach Caddy through Cloudflare's proxy: TLS-ALPN
never passes it, and HTTP challenges fail under common zone settings such as
"Always Use HTTPS". So a website marked as behind the proxy gets a certificate
from Cloudflare's Origin CA instead: trusted by Cloudflare's edge (with the
zone's SSL/TLS mode on Full (strict)), not by browsers, and valid for 15 years.

The private key never leaves root. The agent makes the key and a certificate
request; the UI, which holds the Cloudflare token, has Cloudflare sign it; the
agent checks the certificate matches its key and names, and installs it:

    /etc/kvm-edge/certs/NAME.crt   the certificate (0644)
    /etc/kvm-edge/certs/NAME.key   its key, readable by root and Caddy (0640)
    /etc/kvm-edge/certs/NAME.json  names, expiry and fingerprint, for the UI (0644)

NAME is the website's hostname. Certificates no confirmed configuration uses
any more are removed when the next change is confirmed.

Also here: Cloudflare's published address ranges, to recognise requests that
arrive through its proxy.
"""

from datetime import datetime, timezone
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
import time

from .model import HOSTNAME, www_alias


CERT_DIR = Path("/etc/kvm-edge/certs")
# Get a new certificate this long before the old one expires.
RENEW_SECONDS = 30 * 86400
PENDING_SECONDS = 3600
MAX_NAMES = 10
MAX_CERTIFICATE = 16 * 1024
# https://www.cloudflare.com/ips-v4/ and /ips-v6/, as published in December 2026.
CLOUDFLARE_RANGES = tuple(ipaddress.ip_network(item) for item in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
))
CERTIFICATE_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")


CLOUDFLARE_ID = r"[A-Za-z0-9-]{0,100}"  # Cloudflare's id for an origin certificate, if it gave one.


# Cloudflare connects to origin servers with a post-quantum key exchange (X25519MLKEM768) and
# nothing else to fall back on; Caddy only accepts it from 2.10, so older Caddy fails every
# handshake from Cloudflare (its error 525) while direct connections still work.
CADDY_FOR_CLOUDFLARE = (2, 10)


def parse_caddy_version(text):
    """(major, minor, patch) from `caddy version` ("v2.10.0 h1:…", or Ubuntu's "2.6.2"), or None."""
    found = re.match(r"\s*v?(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(part or 0) for part in found.groups()) if found else None


def old_caddy_message(version_text):
    """Why websites behind Cloudflare's proxy fail with this Caddy, or None if it's new enough."""
    version = parse_caddy_version(version_text)
    if version is None or version[:2] >= CADDY_FOR_CLOUDFLARE:
        return None
    shown = ".".join(map(str, version))
    return (f"Caddy {shown} can't serve websites behind Cloudflare's proxy: Cloudflare connects with a post-quantum "
            "key exchange that only Caddy 2.10 and later accept, so visitors get Cloudflare's error 525. Upgrade "
            "Caddy by rerunning KVM Edge's installer (sudo kvm-edge update --force), which installs it from "
            "Caddy's own packages.")


class OriginError(RuntimeError):
    """Something to tell the user about an origin certificate."""


def from_cloudflare(address):
    """Whether an address is one of Cloudflare's."""
    try:
        value = ipaddress.ip_address((address or "").strip())
    except ValueError:
        return False
    return any(value in network for network in CLOUDFLARE_RANGES if network.version == value.version)


def wanted(config):
    """[(name, [hostnames])] the configuration needs origin certificates for: each website
    behind Cloudflare's proxy, with its www name if it redirects one, and remote access."""
    found, seen = [], set()
    for route in config.get("routes", []):
        if route.get("cloudflareProxy") and route["domain"] not in seen:  # Once for a hostname with several routes.
            seen.add(route["domain"])
            alias = www_alias(route["domain"]) if route.get("redirectWww") else None
            found.append((route["domain"], [route["domain"]] + ([alias] if alias else [])))
    access = config.get("access", {})
    if access.get("mode") == "hostname" and access.get("cloudflareProxy"):
        found.append((access["hostname"], [access["hostname"]]))
    return found


def paths(name, directory=CERT_DIR):
    directory = Path(directory)
    return directory / f"{name}.crt", directory / f"{name}.key", directory / f"{name}.json"


def read_info(name, directory=CERT_DIR):
    """An installed certificate's {name, domains, expires, notAfter, fingerprint}, or None."""
    certificate, key, info = paths(name, directory)
    try:
        data = json.loads(info.read_text())
    except (OSError, ValueError):
        return None
    if not (isinstance(data, dict) and certificate.exists() and key.exists()):
        return None
    return data


def needs(info, domains, clock=time.time):
    """Why an installed certificate won't do for these names, or None if it will."""
    if info is None:
        return "missing"
    if not set(domains) <= set(info.get("domains") or []):
        return "names"
    if not isinstance(info.get("notAfter"), (int, float)) or info["notAfter"] - clock() < RENEW_SECONDS:
        return "expiring"
    return None


def check_names(name, domains):
    if not isinstance(name, str) or not re.fullmatch(HOSTNAME, name, re.ASCII):
        raise OriginError("That isn't a website's hostname.")
    if (not isinstance(domains, list) or not domains or len(domains) > MAX_NAMES or name not in domains
            or any(not isinstance(item, str) or not re.fullmatch(HOSTNAME, item, re.ASCII) for item in domains)
            or len(set(domains)) != len(domains)):
        raise OriginError(f"A certificate covers 1 to {MAX_NAMES} hostnames, including {name}.")
    return name, domains


class OriginCertificates:
    """The agent's side: keys, certificate requests, and installed certificates."""

    def __init__(self, directory=CERT_DIR, group="caddy", clock=time.time):
        self.directory = Path(directory)
        self.group = group
        self.clock = clock

    def openssl(self, *arguments, data=None):
        if not shutil.which("openssl"):
            raise OriginError("openssl isn't installed. Install it with: sudo apt install openssl")
        result = subprocess.run(["openssl", *arguments], input=data, capture_output=True, text=True, timeout=30,
                                env={**os.environ, "LC_ALL": "C"})
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines()
            raise OriginError(f"openssl {arguments[0]} failed: {detail[-1] if detail else 'no output'}")
        return result.stdout

    def write(self, path, content, mode, group=None):
        self.directory.mkdir(mode=0o755, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o755)
        fd, pending = tempfile.mkstemp(dir=self.directory, prefix=".kvm-edge-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as destination:
                destination.write(content)
                destination.flush()
                os.fsync(destination.fileno())
            gid = None
            if group:
                try:
                    gid = grp.getgrnam(group).gr_gid
                except KeyError:
                    gid = None  # Caddy isn't installed: nothing else needs to read it yet.
            if gid is not None and os.geteuid() == 0:
                os.chown(pending, -1, gid)
                os.chmod(pending, mode)
            else:
                os.chmod(pending, mode if not group else 0o600)
            os.replace(pending, path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def pending_key(self, name):
        return self.directory / f".{name}.key.pending"

    def request(self, name, domains):
        """A new key for name, kept until its certificate arrives, and the request to have signed."""
        check_names(name, domains)
        for old in self.directory.glob(".*.key.pending") if self.directory.exists() else []:
            if self.clock() - old.stat().st_mtime > PENDING_SECONDS:
                old.unlink(missing_ok=True)
        key = self.openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        self.write(self.pending_key(name), key, 0o600)
        csr = self.openssl("req", "-new", "-key", str(self.pending_key(name)), "-subj", f"/CN={name}",
                           "-addext", "subjectAltName=" + ",".join(f"DNS:{item}" for item in domains))
        return {"csr": csr}

    def describe(self, pem):
        """(not after, fingerprint, names, issuer, public key) of a PEM certificate."""
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as handle:
            handle.write(pem)
            handle.flush()
            text = self.openssl("x509", "-in", handle.name, "-noout", "-enddate", "-issuer", "-ext", "subjectAltName")
            public = self.openssl("x509", "-in", handle.name, "-noout", "-pubkey")
        ends = re.search(r"^notAfter=(.+)$", text, re.M)
        issuer = re.search(r"^issuer=(.*)$", text, re.M)
        names = re.findall(r"DNS:([A-Za-z0-9.*-]+)", text)
        if not ends:
            raise OriginError("The certificate has no expiry date.")
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        return ssl.cert_time_to_seconds(ends.group(1).strip()), fingerprint, [item.lower() for item in names], \
            (issuer.group(1) if issuer else ""), public

    def install(self, name, domains, certificate, cloudflare_id=""):
        """Install the certificate Cloudflare signed for the request made for name. cloudflare_id
        is Cloudflare's id for it, kept so it can be revoked when it's replaced."""
        check_names(name, domains)
        if not isinstance(certificate, str) or len(certificate) > MAX_CERTIFICATE:
            raise OriginError("That isn't a certificate.")
        if not isinstance(cloudflare_id, str) or not re.fullmatch(CLOUDFLARE_ID, cloudflare_id):
            raise OriginError("That isn't a Cloudflare certificate id.")
        blocks = CERTIFICATE_BLOCK.findall(certificate)
        if len(blocks) != 1:
            raise OriginError("Send exactly one PEM certificate.")
        pem = blocks[0].replace("\r\n", "\n") + "\n"
        key = self.pending_key(name)
        if not key.exists():
            raise OriginError(f"There's no certificate request waiting for {name}. Request it again.")
        not_after, fingerprint, names, issuer, public = self.describe(pem)
        if public != self.openssl("pkey", "-in", str(key), "-pubout"):
            raise OriginError(f"That certificate isn't for the key made for {name}.")
        missing = [item for item in domains if item not in names]
        if missing:
            raise OriginError(f"The certificate doesn't cover {', '.join(missing)}.")
        if not_after <= self.clock():
            raise OriginError("The certificate has already expired.")
        if "cloudflare" not in issuer.lower():
            raise OriginError("The certificate wasn't issued by Cloudflare's Origin CA.")
        crt_path, key_path, info_path = paths(name, self.directory)
        self.write(key_path, key.read_text(), 0o640, group=self.group)
        self.write(crt_path, pem, 0o644)
        info = {"name": name, "domains": names, "notAfter": int(not_after),
                "expires": datetime.fromtimestamp(not_after, timezone.utc).strftime("%Y-%m-%d"),
                "fingerprint": fingerprint, "installed": int(self.clock()), "cloudflareId": cloudflare_id or None}
        self.write(info_path, json.dumps(info, indent=2) + "\n", 0o644)
        key.unlink(missing_ok=True)
        return {"certificate": info}

    def installed(self):
        """Every installed certificate's information."""
        if not self.directory.exists():
            return []
        found = [read_info(path.stem, self.directory) for path in sorted(self.directory.glob("*.json"))]
        return [info for info in found if info]

    def prune(self, keep):
        """Remove certificates and keys for names not in keep. Returns the names removed."""
        removed = []
        for info in self.installed():
            if info.get("name") not in keep:
                for path in paths(info["name"], self.directory):
                    path.unlink(missing_ok=True)
                removed.append(info["name"])
        return removed
