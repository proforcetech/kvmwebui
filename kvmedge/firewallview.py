"""Everything on the host that filters traffic, read for the Firewall page's overview, for the agent.

KVM Edge's own tables are one part. libvirt, Docker, ufw, firewalld and others keep tables of
their own, and a packet any of them drops stays dropped. So the overview lists every nftables
table with who it most likely belongs to, which hooks it sits on, and whether a hook drops by
default. KVM Edge owns only its own tables, and says so: the owner of any other table is a guess
from its name and its chains' names.

Docker's firewall backend matters too. With iptables-legacy, Docker's rules aren't in nftables at
all, and KVM Edge can't see them.

When the host firewall logs drops (firewall.logDrops), the kernel log has a line for each, up to
10 a minute, with the prefix DROP_PREFIX. drops() reads them back.
"""

import json
import re


DROP_PREFIX = "kvm-edge-drop: "
KVM_EDGE_TABLES = {("inet", "kvmwebui_host"), ("ip", "kvmwebui"), ("ip6", "kvmwebui6")}
IPTABLES_TABLES = {"filter", "nat", "mangle", "raw", "security"}
MAX_TABLES = 64
MAX_DROPS = 100
FIELD = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT)=(\S*)")
STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[^\s]*)\s")


def owner(family, name, chains):
    """(kind, text) for who keeps a table: certain for KVM Edge's own, a guess for the rest."""
    if (family, name) in KVM_EDGE_TABLES:
        return "kvm-edge", "KVM Edge"
    if name.startswith("libvirt"):
        return "libvirt", "libvirt, for its own networks"
    if name.startswith("docker"):
        return "docker", "Docker (its nftables backend)"
    if name == "firewalld":
        return "firewalld", "firewalld"
    if name in IPTABLES_TABLES:
        if any(chain.startswith("ufw") for chain in chains):
            return "ufw", "ufw, through iptables"
        if any(chain.startswith("DOCKER") for chain in chains):
            return "docker", "Docker and others, through iptables"
        if any(chain.startswith("LIBVIRT") for chain in chains):
            return "libvirt", "libvirt, through iptables"
        return "iptables", "Something using iptables"
    return "other", "Not known"


def inventory(listing):
    """Every nftables table: [{family, name, owner, ownerText, managed, rules, hooks, drops}]."""
    try:
        items = json.loads(listing or "{}").get("nftables", [])
    except ValueError:
        return None
    tables, order = {}, []
    for item in items:
        if not isinstance(item, dict):
            continue
        if "table" in item:
            key = (item["table"].get("family"), item["table"].get("name"))
            if key not in tables and len(tables) < MAX_TABLES:
                tables[key] = {"chains": [], "hooks": [], "rules": 0}
                order.append(key)
        elif "chain" in item:
            chain = item["chain"]
            found = tables.get((chain.get("family"), chain.get("table")))
            if found is None:
                continue
            found["chains"].append(str(chain.get("name")))
            if chain.get("hook"):
                found["hooks"].append({"chain": chain.get("name"), "hook": chain.get("hook"),
                                       "policy": chain.get("policy", "accept"), "priority": chain.get("prio")})
        elif "rule" in item:
            rule = item["rule"]
            found = tables.get((rule.get("family"), rule.get("table")))
            if found is not None:
                found["rules"] += 1
    result = []
    for family, name in order:
        found = tables[(family, name)]
        kind, text = owner(family, name, found["chains"])
        result.append({"family": family, "name": name, "owner": kind, "ownerText": text, "managed": kind == "kvm-edge",
                       "rules": found["rules"], "hooks": found["hooks"],
                       "drops": sorted({hook["hook"] for hook in found["hooks"] if hook["policy"] == "drop"})})
    return result


def docker_backend(info, iptables_version, user_chain):
    """How Docker filters container traffic, and whether KVM Edge can work with it."""
    if info is None:
        return {"present": False}
    backend = ((info.get("FirewallBackend") or {}).get("Driver") or "iptables") if isinstance(info, dict) else "iptables"
    legacy = "legacy" in (iptables_version or "")
    notes = []
    if backend.startswith("nftables"):
        notes.append("Docker keeps its rules in nftables tables of its own. KVM Edge lets VM traffic through with its own "
                     "rules, not Docker's DOCKER-USER chain, which this backend doesn't have.")
    elif legacy:
        notes.append("iptables here is the legacy kind, so Docker's rules aren't in nftables: they don't show below, and "
                     "KVM Edge's counters can't include them.")
    if not user_chain and not backend.startswith("nftables"):
        notes.append("Docker's DOCKER-USER chain isn't there, so KVM Edge can't let VM traffic through Docker's firewall. "
                     "Restart Docker to recreate it.")
    return {"present": True, "backend": backend, "iptables": (iptables_version or "").strip() or None,
            "legacy": legacy, "userChain": bool(user_chain), "notes": notes,
            "published": "Published container ports are forwarded by Docker's own rules, before this host's input "
                         "firewall: they're reachable unless published on 127.0.0.1 or filtered in DOCKER-USER."}


def drops(log):
    """The newest logged drops, newest first: [{at, in, src, dst, protocol, port, sourcePort}]."""
    found = []
    for line in (log or "").splitlines():
        if DROP_PREFIX not in line:
            continue
        fields = dict(FIELD.findall(line.split(DROP_PREFIX, 1)[1]))
        stamp = STAMP.match(line)
        found.append({"at": stamp.group(1) if stamp else None, "in": fields.get("IN") or None,
                      "src": fields.get("SRC"), "dst": fields.get("DST"), "protocol": (fields.get("PROTO") or "").lower() or None,
                      "port": int(fields["DPT"]) if fields.get("DPT", "").isdigit() else None,
                      "sourcePort": int(fields["SPT"]) if fields.get("SPT", "").isdigit() else None})
    return found[-MAX_DROPS:][::-1]
