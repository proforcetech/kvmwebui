"""Background work for a host behind a home router.

Two jobs, each only when it's wanted:
- Look up the router's public address, and when it changes, save it as a new
  revision (marked "detected"), update the firewall if nothing else is waiting
  to be applied, and repoint Cloudflare records that pointed at the old address.
- With UPnP turned on, keep the router forwarding the applied revision's ports
  to this host, renewing them before their lease runs out.

Nothing here runs, or talks to anything outside this host, unless the ingress
address is private.
"""

from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
import time

from . import publicip, upnp
from .model import InvalidConfig, behind_router, validate
from .store import StaleRevision


DETECT_SECONDS = 600
ROUTER_SECONDS = 1200  # Well inside upnp.LEASE.
RETRY_SECONDS = 120
TICK_SECONDS = 15


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Watcher:
    def __init__(self, store, state_path, *, applied, deploy, follow_dns, gateway_address=lambda: None,
                 lookup=publicip.lookup, find_gateway=upnp.find_gateway, clock=time.monotonic):
        """applied() gives the configuration the host runs, or None when nothing is
        applied; deploy(before, revision) applies a revision whose only change is a
        detected address and says what happened; follow_dns(old, new) repoints
        public records."""
        self.store = store
        self.path = Path(state_path)
        self.applied = applied
        self.deploy = deploy
        self.follow_dns = follow_dns
        self.gateway_address = gateway_address
        self.lookup = lookup
        self.find_gateway = find_gateway
        self.clock = clock
        self.work = threading.Lock()
        self.wakeup = threading.Event()
        self.stopping = False
        saved = self.load()
        self.mapped = saved.get("mapped", [])  # Router forwards KVM Edge made, so it can remove them.
        self.last_change = saved.get("lastChange")
        self.public = None  # The latest lookup: address, checkedAt, error.
        self.router = None  # The latest UPnP sync.
        self.detect_key = self.detect_at = None
        self.router_key = self.router_at = None

    # ---------- what the UI shows

    def state(self):
        return {"public": self.public, "lastChange": self.last_change, "router": self.router}

    # ---------- the loop

    def start(self):
        threading.Thread(target=self.run, name="kvm-edge-watch", daemon=True).start()

    def stop(self):
        self.stopping = True
        self.wakeup.set()

    def wake(self):
        """Look again soon, after a save or a deploy."""
        self.wakeup.set()

    def run(self):
        while not self.stopping:
            try:
                self.tick()
            except Exception as error:  # noqa: BLE001 - one bad pass mustn't end the thread.
                print(f"KVM Edge background check failed: {error!r}", flush=True)
            self.wakeup.wait(TICK_SECONDS)
            self.wakeup.clear()

    def tick(self):
        """Do whatever is due. Each job runs when its inputs change or its time comes."""
        ingress = self.store.get()["config"]["network"]
        key = (ingress["ingressAddress"], ingress["publicAddressAuto"])
        if key != self.detect_key or (self.detect_at is not None and self.clock() >= self.detect_at):
            self.detect_key = key
            self.detect()
        wanted = self.wanted()
        if wanted != self.router_key or (self.router_at is not None and self.clock() >= self.router_at):
            self.sync_router(wanted)

    # ---------- the public address

    def detect(self, force=False):
        """Look up the public address when the host is behind a router and it's
        wanted, or when someone asks. Returns the state."""
        with self.work:
            saved = self.store.get()
            ingress = saved["config"]["network"]
            auto = ingress["publicAddressAuto"]
            if not behind_router(ingress) or not (auto or force):
                self.public = None
                self.detect_at = None
                return self.state()
            try:
                address = self.lookup()
            except publicip.LookupFailed as error:
                self.public = {"address": None, "checkedAt": now(), "error": str(error)}
                self.detect_at = self.clock() + RETRY_SECONDS
                return self.state()
            self.public = {"address": address, "checkedAt": now(), "error": None}
            self.detect_at = self.clock() + DETECT_SECONDS
            if auto and address != ingress["publicAddress"]:
                self.adopt(saved, address)
            return self.state()

    def detect_now(self):
        return self.detect(force=True)

    def adopt(self, saved, address):
        old = saved["config"]["network"]["publicAddress"]
        config = deepcopy(saved["config"])
        config["network"]["publicAddress"] = address
        try:
            validate(config)
            committed = self.store.commit(saved["revision"], config, by="detected")
        except StaleRevision:
            self.detect_at = self.clock() + 5  # Someone saved at the same moment: look again shortly.
            return
        except (InvalidConfig, OSError) as error:
            self.public["error"] = f"Couldn't save the detected address: {error}"
            return
        change = {"at": now(), "from": old, "to": address, "revision": committed["revision"],
                  "firewall": self.deploy(saved["revision"], committed["revision"]),
                  "dns": self.follow_dns(old, address) if old else None}
        self.last_change = change
        self.save()

    # ---------- the router

    def wanted(self):
        """The forwards the router should hold, from the configuration the host runs."""
        config = self.applied()
        if not config:
            return ()
        ingress = config["network"]
        if not (ingress.get("upnp") and behind_router(ingress)):
            return ()
        return (ingress["ingressAddress"], tuple(upnp.mappings(config)))

    def sync_router(self, wanted=None):
        with self.work:
            wanted = self.wanted() if wanted is None else wanted
            self.router_key = wanted
            if not wanted and not self.mapped:
                self.router, self.router_at = None, None
                return self.state()
            client, ports = wanted if wanted else (self.mapped[0]["client"], ())
            self.router_at = self.clock() + ROUTER_SECONDS
            try:
                gateway = self.find_gateway(client, self.gateway_address())
                try:
                    external = gateway.external_address()
                except upnp.UpnpError:
                    external = ""
                results, self.mapped = upnp.sync(gateway, client, ports, self.mapped)
            except upnp.UpnpError as error:
                self.router = {"enabled": bool(wanted), "checkedAt": now(), "error": str(error), "external": "",
                               "note": None, "ports": {}}
                self.router_at = self.clock() + RETRY_SECONDS
                return self.state()
            self.save()
            if not wanted and not self.mapped:
                self.router, self.router_at = None, None  # Every forward KVM Edge made is gone.
                return self.state()
            public = (self.public or {}).get("address") or self.store.get()["config"]["network"]["publicAddress"]
            self.router = {"enabled": bool(wanted), "checkedAt": now(), "error": None, "external": external,
                           "note": upnp.external_note(external, public), "ports": results}
            if any(result["status"] != "ok" for result in results.values()):
                self.router_at = self.clock() + RETRY_SECONDS
            return self.state()

    # ---------- what survives a restart

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".router-")
        try:
            with os.fdopen(fd, "w") as destination:
                json.dump({"mapped": self.mapped, "lastChange": self.last_change}, destination, indent=2)
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)
