"""Websites for part of a site, with several upstreams, health checks, headers, and containers (Phase 17e)."""

from copy import deepcopy
import unittest

from kvmedge import health
from kvmedge.model import HOST_TARGET, ROUTE_DEFAULTS, InvalidConfig, changes, upgrade, validate
from kvmedge.origincerts import wanted
from kvmedge.renderers import render
from tests.test_model import GUEST_ID, example_config


def route(**extra):
    return {**deepcopy(ROUTE_DEFAULTS), "id": "4" * 32, "guestId": HOST_TARGET, "domain": "app.example.com",
            "targetPort": 9000, **extra}


def problems(data):
    with self_raises() as caught:
        validate(data)
    return [item["message"] for item in caught.exception.errors]


class self_raises:
    def __enter__(self):
        self.exception = None
        return self

    def __exit__(self, kind, value, traceback):
        if kind is None:
            raise AssertionError("validate() accepted it")
        if not issubclass(kind, InvalidConfig):
            return False
        self.exception = value
        return True


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.data = example_config()

    def test_old_routes_get_the_new_fields(self):
        data = example_config()
        for key in ("path", "targets", "headers"):
            del data["routes"][0][key]
        upgraded = upgrade(data)
        self.assertEqual((upgraded["routes"][0]["path"], upgraded["routes"][0]["targets"]), ("", []))
        upgraded["routes"][0]["targets"].append("changed")
        self.assertEqual(ROUTE_DEFAULTS["targets"], [])  # Each route gets its own list.

    def test_a_path_shares_the_hostname_and_the_rest_answers_404_without_a_route(self):
        self.data["routes"].append(route(path="/api/", stripPath=True))
        validate(self.data)
        caddy = render(self.data, "Caddyfile")
        self.assertEqual(caddy.count("app.example.com {"), 1)
        self.assertIn("\t@part1 path /api /api/*\n\thandle @part1 {\n\t\turi strip_prefix /api\n"
                      "\t\treverse_proxy 127.0.0.1:9000\n\t}\n\thandle {\n\t\treverse_proxy 192.168.120.10:8080\n\t}", caddy)
        self.data["routes"].pop(0)
        self.assertIn('\thandle {\n\t\trespond "Not found" 404\n\t}', render(self.data, "Caddyfile"))

    def test_longer_paths_go_first(self):
        self.data["routes"] += [route(path="/api"), route(id="5" * 32, path="/api/v2", targetPort=9001)]
        caddy = render(self.data, "Caddyfile")
        self.assertLess(caddy.index("path /api/v2 /api/v2/*"), caddy.index("path /api /api/*"))

    def test_paths_are_checked(self):
        for path in ("api", "/", "/a b", "/../etc", "/a//b", '/a"b'):
            data = example_config()
            data["routes"].append(route(path=path))
            self.assertTrue(problems(data), path)
        data = example_config()
        data["routes"].append(route(stripPath=True))  # No path, and the whole site already has a route.
        self.assertIn("Only a route for a path can strip it.", problems(data))
        self.assertIn("This hostname already has a route.", problems(data))
        data = example_config()
        data["routes"] += [route(path="/api"), route(id="5" * 32, path="/api/", targetPort=9001)]
        self.assertIn("This hostname already has a route.", problems(data))

    def test_routes_for_one_hostname_share_its_site_settings(self):
        self.data["routes"].append(route(path="/api", cloudflareProxy=True))
        self.assertTrue(any("set Cloudflare's proxy the same" in text for text in problems(self.data)))
        self.data["routes"][0]["cloudflareProxy"] = True
        validate(self.data)
        self.assertEqual(wanted(self.data), [("app.example.com", ["app.example.com"])])

    def test_several_upstreams_are_shared_and_checked(self):
        self.data["routes"][0].update(targets=[{"guestId": HOST_TARGET, "targetPort": 8081}], lbPolicy="least_conn",
                                      healthPath="/healthz")
        validate(self.data)
        caddy = render(self.data, "Caddyfile")
        self.assertIn("\treverse_proxy 192.168.120.10:8080 127.0.0.1:8081 {\n\t\tlb_policy least_conn\n"
                      "\t\thealth_uri /healthz\n\t\thealth_interval 30s\n\t}", caddy)
        self.data["routes"][0]["upstreamHttps"] = True
        self.assertIn("reverse_proxy https://192.168.120.10:8080 https://127.0.0.1:8081 {", render(self.data, "Caddyfile"))
        text = changes(example_config(), self.data)
        self.assertTrue(any("2 upstreams, least conn" in line["text"] and "checked at /healthz" in line["text"]
                            for line in text), text)

    def test_upstreams_are_checked(self):
        bad = [
            [{"guestId": "nope", "targetPort": 80}],
            [{"guestId": GUEST_ID, "targetPort": 8080}],  # The same as the first.
            [{"guestId": HOST_TARGET, "targetPort": 443}],
            [{"guestId": GUEST_ID, "targetPort": 0}],
            [{"guestId": GUEST_ID}],
            [{"guestId": GUEST_ID, "targetPort": 8000 + n} for n in range(9)],
        ]
        for targets in bad:
            data = example_config()
            data["routes"][0]["targets"] = targets
            self.assertTrue(problems(data), targets)
        data = example_config()
        data["routes"][0]["lbPolicy"] = "fastest"
        self.assertTrue(problems(data))

    def test_headers_are_quoted_and_checked(self):
        self.data["routes"][0]["headers"] = [
            {"direction": "up", "name": "X-Real-IP", "value": "{remote_host}"},
            {"direction": "down", "name": "Strict-Transport-Security", "value": "max-age=31536000"},
        ]
        validate(self.data)
        caddy = render(self.data, "Caddyfile")
        self.assertIn('\t\theader_up X-Real-IP "{remote_host}"\n\t\theader_down Strict-Transport-Security "max-age=31536000"',
                      caddy)
        for header in ({"direction": "up", "name": "X Y", "value": "a"},
                       {"direction": "up", "name": "X", "value": 'a" }\nimport evil'},
                       {"direction": "up", "name": "X", "value": "{unclosed"},
                       {"direction": "up", "name": "X", "value": "back\\slash"},
                       {"direction": "sideways", "name": "X", "value": "a"},
                       {"direction": "up", "name": "X"}):
            data = example_config()
            data["routes"][0]["headers"] = [header]
            self.assertTrue(problems(data), header)

    def test_a_container_is_named_on_a_route_to_this_host(self):
        self.data["routes"].append(route(domain="api.example.com", container="api-1"))
        validate(self.data)
        self.assertTrue(any("api.example.com → container api-1:9000" in line["text"]
                            for line in changes(example_config(), self.data)))
        self.data["routes"][0]["container"] = "web"  # That route goes to a VM.
        self.assertIn("A container is reached through a port it publishes on this host.", problems(self.data))
        self.data["routes"][0]["container"] = "../x"
        self.assertIn("That isn't a container's name.", problems(self.data))


class UpstreamHealthTests(unittest.TestCase):
    guests = {GUEST_ID: {"name": "web"}}

    def test_one_upstream_is_its_own_result(self):
        answer = health.result("bad", "Nothing listens.")
        self.assertIs(health.several([({"guestId": GUEST_ID, "targetPort": 80}, answer)], self.guests), answer)

    def test_the_site_works_while_any_upstream_answers(self):
        ok, bad = health.result("ok", "HTTP 200"), health.result("bad", "Nothing listens on port 81.")
        first, second = {"guestId": GUEST_ID, "targetPort": 80}, {"guestId": HOST_TARGET, "targetPort": 81}
        both = health.several([(first, ok), (second, ok)], self.guests)
        self.assertEqual((both["status"], both["message"]), ("ok", "All 2 upstreams answer."))
        half = health.several([(first, ok), (second, bad)], self.guests)
        self.assertEqual((half["status"], half["label"]), ("warning", "1 of 2 up"))
        self.assertIn("this host:81: Nothing listens on port 81.", half["message"])
        self.assertEqual([item["upstream"] for item in half["upstreams"]], ["web:80", "this host:81"])
        none = health.several([(first, bad), (second, bad)], self.guests)
        self.assertEqual((none["status"], none["label"]), ("bad", "None up"))

    def test_the_health_path_is_what_gets_asked_for(self):
        calls = []

        def http(ip, port, domain, https=False, path="/"):
            calls.append((ip, port, path))
            return health.result("ok", "HTTP 200")

        config = example_config()
        config["routes"][0].update(targets=[{"guestId": HOST_TARGET, "targetPort": 8081}], healthPath="/healthz")
        facts = {"domains": {}, "libvirtKnown": False}
        status = health.check(config, facts, tcp=lambda *a: "open", http=http, certificate=lambda *a: health.result("ok", "ok"),
                              neighbors=lambda: {}, caddy=lambda: "active", caddy_admin=lambda: False,
                              clock=lambda: 0)
        self.assertEqual(sorted(calls), [("127.0.0.1", 8081, "/healthz"), ("192.168.120.10", 8080, "/healthz")])
        self.assertEqual(status["routes"][config["routes"][0]["id"]]["upstream"]["message"], "All 2 upstreams answer.")


if __name__ == "__main__":
    unittest.main()
