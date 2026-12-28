"""The host's networks in one picture: who is on each, what's published, and what collides."""

import copy
import unittest

from kvmedge import topology
from tests.test_model import GUEST_ID, NETWORK_ID, example_config

WEB = "11111111-2222-3333-4444-555555555555"


def host_facts():
    return {
        "available": True,
        "interfaces": [
            {"name": "lo", "addresses": ["127.0.0.1/8"], "loopback": True, "kind": None, "master": None},
            {"name": "eth0", "addresses": ["192.0.2.10/24"], "loopback": False, "kind": None, "master": None},
            {"name": "virbr-kvm", "addresses": ["192.168.120.1/24"], "loopback": False, "kind": "bridge", "master": None},
            {"name": "virbr0", "addresses": ["192.168.122.1/24"], "loopback": False, "kind": "bridge", "master": None},
            {"name": "docker0", "addresses": ["172.17.0.1/16"], "loopback": False, "kind": "bridge", "master": None},
            {"name": "br-0123456789ab", "addresses": ["172.18.0.1/16"], "loopback": False, "kind": "bridge", "master": None},
            {"name": "wg0", "addresses": ["10.8.0.2/24"], "loopback": False, "kind": "wireguard", "master": None},
            {"name": "vnet0", "addresses": [], "loopback": False, "kind": "tun", "master": "virbr-kvm"},
        ],
        "routes": [{"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"},
                   {"dst": "192.0.2.0/24", "dev": "eth0"},
                   {"dst": "10.20.0.0/16", "dev": "wg0"}],
        "defaultRoute": {"interface": "eth0", "gateway": "192.0.2.1", "address": "192.0.2.10"},
        "listening": [{"protocol": "tcp", "port": 22, "address": "0.0.0.0"},
                      {"protocol": "tcp", "port": 8081, "address": "0.0.0.0"},
                      {"protocol": "udp", "port": 53, "address": "192.168.122.1"}],
        "libvirt": {"available": True, "networks": [
            {"name": "kvm-edge", "bridge": "virbr-kvm", "subnet": "192.168.120.0/24", "mode": "open"},
            {"name": "default", "bridge": "virbr0", "subnet": "192.168.122.0/24", "mode": "nat"}], "domains": []},
    }


def vm(name, uuid, nics, state="running"):
    return {"name": name, "uuid": uuid, "state": state, "interfaces": [
        {"mac": mac, "type": "network", "network": net, "bridge": None} for mac, net in nics]}


def vms_state():
    return {"available": True, "vms": [vm("web", WEB, [("52:54:00:00:00:01", "kvm-edge")]),
                                       vm("lab", "22222222-2222-3333-4444-555555555555",
                                          [("52:54:00:00:00:99", "default")], state="shut-off")]}


def docker_state():
    return {"available": True, "networks": [
        {"name": "bridge", "id": "f" * 64, "driver": "bridge", "subnets": [{"subnet": "172.17.0.0/16"}]},
        {"name": "host", "id": "e" * 64, "driver": "host", "subnets": []},
        {"name": "shop_default", "id": "0123456789ab" + "0" * 52, "driver": "bridge",
         "subnets": [{"subnet": "172.18.0.0/16"}], "project": "shop"}],
        "containers": [
            {"name": "shop-web-1", "id": "a" * 64, "state": "running", "networks": ["shop_default"],
             "ownAddresses": [{"network": "shop_default", "driver": "bridge", "address": "172.18.0.2"}],
             "ports": [{"public": 8081, "private": 80, "protocol": "tcp", "address": "0.0.0.0", "exposure": "everywhere"}]},
            {"name": "pihole", "id": "b" * 64, "state": "running", "networks": ["host"], "hostNetwork": True,
             "ownAddresses": [], "ports": []},
        ]}


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.config = example_config()
        self.host, self.vms, self.docker = host_facts(), vms_state(), docker_state()

    def build(self):
        self.found = topology.build(self.config, self.host, self.vms, self.docker)
        self.segments = {segment["id"]: segment for segment in self.found["segments"]}
        return self.found

    def messages(self, kind=None):
        return [item["message"] for item in self.found["conflicts"] if kind in (None, item["kind"])]

    def test_every_network_and_who_is_on_it(self):
        self.build()
        ours = self.segments[f"kvm-edge:{NETWORK_ID}"]
        self.assertEqual((ours["subnets"], ours["bridge"], ours["managed"]), (["192.168.120.0/24"], "virbr-kvm", True))
        self.assertEqual([(member["kind"], member["name"], member["address"]) for member in ours["members"]],
                         [("vm", "web", "192.168.120.10")])
        # libvirt's own network, which KVM Edge doesn't manage, with the VM on it; KVM Edge's isn't listed twice.
        self.assertEqual(self.segments["libvirt:default"]["members"][0]["name"], "lab")
        self.assertNotIn("libvirt:kvm-edge", self.segments)
        shop = self.segments["docker:shop_default"]
        self.assertEqual((shop["bridge"], shop["project"], shop["members"][0]["address"]),
                         ("br-0123456789ab", "shop", "172.18.0.2"))
        self.assertEqual(self.segments["docker:bridge"]["bridge"], "docker0")
        self.assertNotIn("docker:host", self.segments)
        # The host's own interfaces, unless a network above is on them; the uplink carries the default route.
        self.assertEqual(sorted(key for key in self.segments if key.startswith("host:")), ["host:eth0", "host:wg0"])
        self.assertTrue(self.segments["host:eth0"]["uplink"])
        self.assertEqual([member["name"] for member in self.segments["host:eth0"]["members"]], ["pihole"])
        self.assertEqual(self.found["conflicts"], [])
        self.assertEqual(self.found["sources"], {"host": True, "libvirt": True, "vms": True, "docker": True})

    def test_published_ports_by_whom(self):
        self.build()
        ports = {(entry["protocol"], entry["port"], entry["owner"]): entry for entry in self.found["ports"]}
        self.assertEqual(ports[("tcp", 2222, "forward")]["target"], "192.168.120.10:22")
        self.assertEqual(ports[("tcp", 2222, "forward")]["address"], "192.0.2.10")
        self.assertEqual(ports[("tcp", 443, "caddy")]["target"], "1 website")
        self.assertEqual(ports[("tcp", 8081, "docker")]["name"], "Container shop-web-1")
        # Docker's proxy listening on its own port isn't a second owner.
        self.assertNotIn(("tcp", 8081, "host"), ports)
        self.assertIn(("tcp", 22, "host"), ports)

    def test_subnets_that_overlap(self):
        # A Docker network on KVM Edge's subnet, and one inside a route through the VPN.
        self.docker["networks"].append({"name": "clash", "id": "c" * 64, "driver": "bridge",
                                        "subnets": [{"subnet": "192.168.120.0/24"}]})
        self.docker["networks"].append({"name": "vpnish", "id": "d" * 64, "driver": "bridge",
                                        "subnets": [{"subnet": "10.20.5.0/24"}]})
        self.build()
        found = self.messages("subnet")
        self.assertIn("192.168.120.0/24 (KVM Edge network kvm-edge) overlaps 192.168.120.0/24 (Docker network clash).", found)
        self.assertIn("10.20.5.0/24 (Docker network vpnish) overlaps 10.20.0.0/16 (a route via wg0).", found)
        self.assertEqual(len(found), 2)
        # The free subnets avoid all of them.
        self.assertNotIn("192.168.120.0/24", self.found["free"]["subnets"])
        self.assertEqual(self.found["free"]["subnets"][0], "192.168.121.0/24")

    def test_a_port_two_owners_claim(self):
        self.docker["containers"][0]["ports"].append({"public": 2222, "private": 22, "protocol": "tcp",
                                                     "address": "0.0.0.0", "exposure": "everywhere"})
        self.config["access"] = {**self.config["access"], "mode": "address", "address": "192.0.2.10", "port": 8443}
        self.host["listening"].append({"protocol": "tcp", "port": 8443, "address": "127.0.0.1"})
        self.build()
        found = self.messages("port")
        self.assertEqual(found, ["TCP port 2222 is claimed by Container shop-web-1 and by Port forward to web: "
                                 "only one of them gets the connections."])
        # A forward to a port the host listens on.
        self.config["forwards"].append({"id": "4" * 32, "guestId": GUEST_ID, "protocol": "tcp", "externalPort": 22,
                                        "targetPort": 22, "from": []})
        self.build()
        self.assertIn("TCP port 22 is claimed by Port forward to web and by a service on this host: only one of them "
                      "gets the connections.", self.messages("port"))
        self.assertNotIn(8443, self.found["free"]["tcpPorts"])
        # A container on the websites' port.
        self.docker["containers"][0]["ports"].append({"public": 443, "private": 443, "protocol": "tcp",
                                                     "address": "0.0.0.0", "exposure": "everywhere"})
        self.build()
        self.assertIn("TCP port 443 is claimed by Caddy (websites) and by Container shop-web-1: only one of them gets "
                      "the connections.", self.messages("port"))
        self.assertEqual(self.found["free"]["tcpPorts"][:2], [8080, 8082])

    def test_ports_on_different_addresses_dont_collide(self):
        self.docker["containers"][0]["ports"] = [{"public": 2222, "private": 22, "protocol": "tcp",
                                                 "address": "127.0.0.1", "exposure": "local"}]
        self.build()
        self.assertEqual(self.messages("port"), [])

    def test_a_mac_two_vms_share_and_an_address_two_owners_use(self):
        self.vms["vms"][1]["interfaces"][0]["mac"] = "52:54:00:00:00:01"
        self.docker["containers"][0]["ownAddresses"][0]["address"] = "192.0.2.10"
        self.build()
        self.assertEqual(self.messages("mac"), ["MAC address 52:54:00:00:00:01 is on web, lab: on one network, "
                                                "they'd take each other's traffic."])
        self.assertEqual(self.messages("address"), ["192.0.2.10 is used by this host (eth0) and container shop-web-1."])

    def test_a_reservation_without_its_vm_still_counts(self):
        self.vms["vms"] = []
        self.config["guests"].append({**copy.deepcopy(self.config["guests"][0]), "id": "9" * 32, "name": "twin",
                                      "mac": "52:54:00:00:00:02"})
        self.build()
        members = self.segments[f"kvm-edge:{NETWORK_ID}"]["members"]
        self.assertEqual([(member["kind"], member["name"]) for member in members],
                         [("reservation", "twin"), ("reservation", "web")])
        self.assertEqual(self.messages("address"), ["192.168.120.10 is used by the reservation for twin and "
                                                    "the reservation for web."])

    def test_without_docker_or_libvirt_whats_known_is_still_shown(self):
        self.found = topology.build(self.config, {"available": False}, {"available": False},
                                    {"available": False, "reason": "missing"})
        self.assertEqual(self.found["sources"], {"host": False, "libvirt": False, "vms": False, "docker": False})
        self.assertEqual([segment["name"] for segment in self.found["segments"]], ["kvm-edge"])
        self.assertEqual(self.found["segments"][0]["members"][0]["kind"], "reservation")
        self.assertEqual({entry["owner"] for entry in self.found["ports"]}, {"forward", "caddy"})


if __name__ == "__main__":
    unittest.main()
