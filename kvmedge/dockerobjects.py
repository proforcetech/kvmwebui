"""Docker's networks and volumes, for the root agent.

Networks are listed with their subnets and the containers on them, made
(bridge, optionally internal, with a subnet and gateway of your choosing),
removed, and joined or left by containers, with aliases and a fixed address.
A new subnet is checked against Docker's other networks and the host's own:
its interfaces, routes and libvirt networks, so a container network can't
shadow the LAN or a VM network.

Volumes are listed with the containers that mount them, so ones nothing uses
stand out; made; measured on request (Docker walks every file); and deleted,
which is reviewed first, since their data goes with them. There's no file
browser: a volume's files are reached through a container.
"""

import ipaddress
import re

from .discovery import host_facts, in_use_networks
from .docker import BUILTIN_NETWORKS as BUILTIN, DockerError, check_container
from .docker import list_networks as networks, list_volumes as volumes, short_name as container_name

NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}"
MAX_ALIASES = 8
ALIAS = r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
MIN_PREFIX, MAX_PREFIX = 8, 29


def need(condition, message):
    if not condition:
        raise DockerError(message)


def check_name(name, what):
    need(isinstance(name, str) and re.fullmatch(NAME, name),
         f"Name the {what} with letters, digits, _, . and -, starting with a letter or digit.")
    return name


def usage(docker):
    """Each volume's size and how many containers use it, which Docker works out by walking its files."""
    try:
        found = docker.request("GET", "/system/df", {"type": "volume"}, timeout=300)
    except DockerError:
        found = docker.request("GET", "/system/df", timeout=300)  # Older Docker measures everything.
    sizes = {}
    for item in (found or {}).get("Volumes") or []:
        data = item.get("UsageData") or {}
        sizes[item.get("Name")] = {"size": data.get("Size") if data.get("Size", -1) >= 0 else None,
                                   "references": data.get("RefCount")}
    return {"usage": sizes}


# ---------- networks

def host_networks():
    """(network, description) for every IPv4 network on the host, but Docker's own bridges."""
    facts = host_facts(refresh=True)
    docker_bridges = [item["name"] for item in facts.get("interfaces") or []
                      if item["name"] == "docker0" or item["name"].startswith("br-")]
    return list(in_use_networks(facts.get("interfaces") or [], facts.get("routes") or [],
                                facts.get("libvirt") or {"networks": []}, skip_bridges=docker_bridges))


def check_subnet(subnet, gateway, existing, host):
    """A subnet and gateway for a new network, clear of Docker's other networks and the host's."""
    try:
        network = ipaddress.IPv4Network(subnet, strict=True)
    except (ValueError, TypeError):
        raise DockerError(f"{subnet} isn't an IPv4 subnet such as 172.30.0.0/24, with no host bits set.") from None
    need(MIN_PREFIX <= network.prefixlen <= MAX_PREFIX, f"Choose a subnet from /{MIN_PREFIX} to /{MAX_PREFIX}.")
    need(network.is_private, f"{network} isn't a private range: choose one in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.")
    for item in existing:
        for config in item["subnets"]:
            try:
                other = ipaddress.ip_network(config["subnet"], strict=False)
            except ValueError:
                continue
            need(other.version != 4 or not network.overlaps(other),
                 f"{network} overlaps Docker network {item['name']} ({other}).")
    for other, description in host:
        need(not network.overlaps(other), f"{network} overlaps {description} on this host: containers couldn't reach it.")
    if gateway:
        try:
            address = ipaddress.IPv4Address(gateway)
        except ValueError:
            raise DockerError(f"{gateway} isn't an IPv4 address.") from None
        need(address in network and address not in (network.network_address, network.broadcast_address),
             f"The gateway has to be an address in {network}.")
    return str(network)


def create_network(docker, name, internal, subnet, gateway, host=host_networks):
    check_name(name, "network")
    need(name not in BUILTIN, f"{name} is one of Docker's own networks.")
    need(type(internal) is bool, "Say whether the network is internal, as true or false.")
    need(isinstance(subnet, str) and isinstance(gateway, str), "Give the subnet and gateway as text, or leave them empty.")
    need(subnet or not gateway, "A gateway needs a subnet.")
    existing = networks(docker.request("GET", "/networks") or [], [])
    need(name not in {item["name"] for item in existing}, f"There's a Docker network called {name} already.")
    body = {"Name": name, "Driver": "bridge", "Internal": internal, "CheckDuplicate": True,
            "Labels": {"kvm-edge.managed": "1"}}
    if subnet:
        config = {"Subnet": check_subnet(subnet, gateway, existing, host())}
        if gateway:
            config["Gateway"] = gateway
        body["IPAM"] = {"Driver": "default", "Config": [config]}
    created = docker.request("POST", "/networks/create", body=body)
    docker.log(f"Docker network {name} created{f' ({subnet})' if subnet else ''}{', internal' if internal else ''}")
    notes = [f"Docker warns: {created['Warning']}"] if created.get("Warning") else []
    if internal:
        notes.append("It's internal: containers on it reach each other, but not other networks or the internet.")
    return {"message": f"Created the network {name}.", "notes": notes}


def find_network(docker, name):
    check_name(name, "network")
    found = next((item for item in docker.request("GET", "/networks") or [] if item.get("Name") == name), None)
    need(found, f"There's no Docker network {name}.")
    return found


def remove_network(docker, name):
    found = find_network(docker, name)
    need(name not in BUILTIN, f"{name} is one of Docker's own networks, which stay.")
    project = (found.get("Labels") or {}).get("com.docker.compose.project")
    need(not project, f"It belongs to the stack {project}, which removes it when it's taken down.")
    on = [container_name(item) for item in docker.request("GET", "/containers/json", {"all": "1"}) or []
          if name in ((item.get("NetworkSettings") or {}).get("Networks") or {})]
    need(not on, f"{', '.join(sorted(on))} {'is' if len(on) == 1 else 'are'} on it: disconnect or remove "
                 f"{'it' if len(on) == 1 else 'them'} first.")
    docker.request("DELETE", f"/networks/{found['Id']}")
    docker.log(f"Docker network {name} removed")
    return {"message": f"Removed the network {name}.", "notes": []}


def connect(docker, network, container, aliases, address):
    need(network not in ("host", "none"), f"Containers can't join {network} while running; it's chosen when they're made.")
    found = find_network(docker, network)
    check_container(container)
    need(isinstance(aliases, list) and len(aliases) <= MAX_ALIASES
         and all(isinstance(alias, str) and re.fullmatch(ALIAS, alias) for alias in aliases),
         f"Give up to {MAX_ALIASES} aliases: names other containers on the network reach it by.")
    need(isinstance(address, str), "Give the address as text, or leave it empty.")
    need(network != "bridge" or not (aliases or address), "Docker's default bridge has no aliases or fixed addresses: "
                                                          "make a network of your own for them.")
    endpoint = {}
    if aliases:
        endpoint["Aliases"] = aliases
    if address:
        subnets = [ipaddress.ip_network(config["Subnet"], strict=False)
                   for config in (found.get("IPAM") or {}).get("Config") or [] if config.get("Subnet")]
        need(subnets, f"{network} has no subnet, which a fixed address needs.")
        try:
            chosen = ipaddress.IPv4Address(address)
        except ValueError:
            raise DockerError(f"{address} isn't an IPv4 address.") from None
        inside = next((subnet for subnet in subnets if chosen in subnet), None)
        need(inside and chosen not in (inside.network_address, inside.broadcast_address),
             f"{address} isn't an address in {network}'s subnet ({', '.join(map(str, subnets))}).")
        gateways = {config.get("Gateway") for config in (found.get("IPAM") or {}).get("Config") or []}
        need(address not in gateways, f"{address} is {network}'s gateway.")
        endpoint["IPAMConfig"] = {"IPv4Address": address}
    inspect = docker.request("GET", f"/containers/{container}/json")
    name = (inspect.get("Name") or "").lstrip("/")
    need(network not in ((inspect.get("NetworkSettings") or {}).get("Networks") or {}), f"{name} is on {network} already.")
    docker.request("POST", f"/networks/{found['Id']}/connect", body={"Container": container, "EndpointConfig": endpoint})
    docker.log(f"Docker container {name} connected to {network}")
    return {"message": f"Connected {name} to {network}.", "notes": []}


def disconnect(docker, network, container):
    found = find_network(docker, network)
    check_container(container)
    inspect = docker.request("GET", f"/containers/{container}/json")
    name = (inspect.get("Name") or "").lstrip("/")
    joined = (inspect.get("NetworkSettings") or {}).get("Networks") or {}
    need(network in joined, f"{name} isn't on {network}.")
    notes = [f"{name} is on no network now: it reaches nothing until it joins one."] if len(joined) == 1 else []
    docker.request("POST", f"/networks/{found['Id']}/disconnect", body={"Container": container, "Force": False})
    docker.log(f"Docker container {name} disconnected from {network}")
    return {"message": f"Disconnected {name} from {network}.", "notes": notes}


# ---------- volumes

def create_volume(docker, name):
    check_name(name, "volume")
    need(not any(item.get("Name") == name for item in (docker.request("GET", "/volumes") or {}).get("Volumes") or []),
         f"There's a volume called {name} already.")
    docker.request("POST", "/volumes/create", body={"Name": name, "Driver": "local", "Labels": {"kvm-edge.managed": "1"}})
    docker.log(f"Docker volume {name} created")
    return {"message": f"Created the volume {name}.", "notes": []}


def volume_plan(docker, name):
    """What deleting a volume would take: refused while a container, even a stopped one, mounts it."""
    check_name(name, "volume")
    found = next((item for item in (docker.request("GET", "/volumes") or {}).get("Volumes") or []
                  if item.get("Name") == name), None)
    need(found, f"There's no volume {name}.")
    used = volumes([found], docker.request("GET", "/containers/json", {"all": "1"}) or [])[0]["usedBy"]
    one = len(used) == 1
    need(not used, f"{', '.join(entry['container'] for entry in used)} {'mounts' if one else 'mount'} it: "
                   f"remove {'that container' if one else 'them'} first.")
    return found


def remove_volume(docker, name):
    volume_plan(docker, name)
    docker.request("DELETE", f"/volumes/{name}")
    docker.log(f"Docker volume {name} deleted")
    return {"message": f"Deleted the volume {name} and its data.", "notes": []}


def describe(docker):
    """Networks and volumes for the Containers page."""
    containers = docker.request("GET", "/containers/json", {"all": "1"}) or []
    return {"networks": networks(docker.request("GET", "/networks") or [], containers),
            "volumes": volumes((docker.request("GET", "/volumes") or {}).get("Volumes") or [], containers)}
