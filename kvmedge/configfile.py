"""The configuration as a file (Phase 19e): exported from one host, imported into this or another.

An export is the saved configuration as JSON: networks, port forwards, websites,
DNS records, firewall rules and remote-access settings. It leaves out website
passwords' hashes unless asked for them, so the file can be read, kept in Git or
shared. Everything else KVM Edge keeps (accounts, tokens, backup and alert
settings) is never in it: `kvm-edge export` is the encrypted backup of all of it.

An import is checked as any change is, with the differences shown, and is saved
as a new revision. Nothing is applied: that's reviewed and done as usual. A
website whose hash was left out keeps this host's, when it has the same website
and user; otherwise the import is refused, as dropping a password would open it.
"""

from copy import deepcopy
from datetime import datetime, timezone

from .model import InvalidConfig, upgrade

FORMAT = "kvm-edge-config/1"
LEFT_OUT = "(left out of the export)"


class ConfigFileError(ValueError):
    pass


def export(saved, hashes=False, host=None, clock=None):
    """The file for a saved configuration ({"revision", "config"})."""
    config = deepcopy(saved["config"])
    left_out = 0
    for route in config.get("routes", []):
        auth = route.get("basicAuth")
        if isinstance(auth, dict) and not hashes:
            auth["passwordHash"] = LEFT_OUT
            left_out += 1
    when = datetime.fromtimestamp(clock(), timezone.utc) if clock else datetime.now(timezone.utc)
    return {"format": FORMAT, "exportedAt": when.isoformat(timespec="seconds"), "host": host,
            "revision": saved["revision"], "passwordHashes": bool(hashes) or not left_out, "config": config}


def restore(file, current):
    """The configuration an export holds, upgraded, with left-out hashes taken from current. Raises
    ConfigFileError when it isn't an export, or a website's password can't be kept."""
    if not isinstance(file, dict) or file.get("format") != FORMAT or not isinstance(file.get("config"), dict):
        raise ConfigFileError("That isn't a KVM Edge configuration export: choose a .kvm-edge-config.json file.")
    try:
        config = upgrade(deepcopy(file["config"]))
    except (InvalidConfig, KeyError, TypeError, AttributeError) as error:
        raise ConfigFileError(f"This release can't read that configuration: {error}") from None
    known = {route.get("id"): route.get("basicAuth") for route in current.get("routes", []) if isinstance(route, dict)}
    missing = []
    for route in config.get("routes", []) if isinstance(config.get("routes"), list) else []:
        auth = route.get("basicAuth") if isinstance(route, dict) else None
        if not isinstance(auth, dict) or auth.get("passwordHash") != LEFT_OUT:
            continue
        here = known.get(route.get("id"))
        if isinstance(here, dict) and here.get("username") == auth.get("username"):
            auth["passwordHash"] = here["passwordHash"]
        else:
            missing.append(str(route.get("domain") or route.get("id")))
    if missing:
        raise ConfigFileError(
            f"{', '.join(missing)} {'has' if len(missing) == 1 else 'have'} a password the export left out, and this "
            "host doesn't have the same website and user to keep one from. Export it again with password hashes.")
    return config
