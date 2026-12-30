"""API tokens for scripts (19d): the token file, and requests made with them."""

import io
import json
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import app
from kvmedge import apitokens, roles
from tests.test_app_auth import AuthBase

VM = "6f1c1f4e-5d0a-4a43-9a51-0d3c9c1b2a10"
OTHER_VM = "0b7c4a35-2a3e-4b8f-9d11-5f0e6c7d8a92"


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class TokenFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.clock = Clock()
        self.tokens = apitokens.ApiTokens(Path(self.dir.name) / "api-tokens.json", clock=self.clock)

    def bearer(self, token):
        return f"Bearer {token}"

    def test_a_token_is_kept_as_a_hash_and_checked(self):
        token, item = self.tokens.create("admin", "backup-script", "backup", days=30)
        self.assertRegex(token, r"^kvme_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$")
        text = self.tokens.path.read_text()
        self.assertNotIn(token.split("_", 2)[2], text)
        self.assertEqual(stat.S_IMODE(self.tokens.path.stat().st_mode), 0o600)
        found = self.tokens.check(self.bearer(token), "local")
        self.assertEqual((found["name"], found["role"], found["scope"], found["lastAddress"]),
                         ("backup-script", "backup", None, "local"))
        self.assertNotIn("hash", found)
        for header in (None, "", token, f"Basic {token}", f"Bearer {token}x", f"Bearer {token[:-1]}A" if token[-1] != "A" else
                       f"Bearer {token[:-1]}B", "Bearer kvme_000000000000_" + "a" * 43):
            with self.subTest(header=header):
                self.assertIsNone(self.tokens.check(header))
        self.clock.now += 30 * 86400
        self.assertIsNone(self.tokens.check(self.bearer(token)))  # Expired.
        self.assertEqual(item["expires"], 1_000_000 + 30 * 86400)

    def test_rotating_keeps_the_old_secret_for_the_grace_period(self):
        old, item = self.tokens.create("admin", "ci", "operator")
        new, rotated = self.tokens.rotate(item["id"], 60)
        self.assertNotEqual(old, new)
        self.assertTrue(self.tokens.check(self.bearer(old)))
        self.assertTrue(self.tokens.check(self.bearer(new)))
        self.clock.now += 3601
        self.assertIsNone(self.tokens.check(self.bearer(old)))
        self.assertTrue(self.tokens.check(self.bearer(new)))
        newer, _ = self.tokens.rotate(item["id"])  # No grace: the last one stops at once.
        self.assertIsNone(self.tokens.check(self.bearer(new)))
        self.tokens.revoke(item["id"])
        self.assertIsNone(self.tokens.check(self.bearer(newer)))
        with self.assertRaises(apitokens.TokenError):
            self.tokens.revoke(item["id"])

    def test_what_a_token_can_be(self):
        for name, role, scope, days, field in (
                ("", "viewer", None, None, "name"), ("x" * 61, "viewer", None, None, "name"),
                ("ok", "owner", None, None, "role"), ("ok", "viewer", None, 0, "days"), ("ok", "viewer", None, True, "days"),
                ("ok", "viewer", {"vms": [], "stacks": []}, None, "scope"), ("ok", "viewer", {"vms": ["web"]}, None, "scope"),
                ("ok", "viewer", {"hosts": []}, None, "scope"), ("ok", "viewer", {"stacks": ["Web"]}, None, "scope")):
            with self.subTest(name=name, role=role, scope=scope, days=days), self.assertRaises(apitokens.TokenError) as caught:
                self.tokens.create("admin", name, role, scope, days)
            self.assertEqual(caught.exception.field, field)
        self.tokens.create("admin", "ok", "viewer", {"vms": [VM, VM], "stacks": ["web"]})
        self.assertEqual(self.tokens.list()[0]["scope"], {"vms": [VM], "stacks": ["web"]})
        with self.assertRaises(apitokens.TokenError):
            self.tokens.create("admin", "ok", "viewer")  # The same name.


class Scope(unittest.TestCase):
    SCOPE = {"vms": [VM], "stacks": ["web"]}

    def test_a_limited_token_reaches_only_its_vms_and_stacks(self):
        cases = [
            ("vm:power", VM, {}, True), ("vm:power", OTHER_VM, {}, False), ("GET /api/vms/{uuid}/disks", VM, None, True),
            ("GET /api/vms/{uuid}/disks", OTHER_VM, None, False), ("/api/vms/power-many", None, {"uuids": [VM]}, True),
            ("/api/vms/power-many", None, {"uuids": [VM, OTHER_VM]}, False), ("/api/vms/power-many", None, {"uuids": []}, False),
            ("/api/docker/stack-action", None, {"name": "web"}, True), ("/api/docker/stack-action", None, {"name": "db"}, False),
            ("/api/backups/run", None, {"uuids": [VM]}, True), ("/api/backups/run-stacks", None, {"stacks": ["db"]}, False),
            ("/api/docker/container", None, {"id": "a" * 12}, False), ("GET /api/vms", None, None, True),
            ("GET /api/status", None, None, False), ("GET /api/tasks", None, None, False), ("/api/apply", None, {}, False),
        ]
        for route, uuid, payload, allowed in cases:
            with self.subTest(route=route, uuid=uuid, payload=payload):
                self.assertEqual(roles.in_scope(self.SCOPE, route, uuid, payload), allowed)
        self.assertTrue(roles.in_scope(None, "/api/apply"))

    def test_lists_show_only_whats_in_scope(self):
        body = {"vms": [{"uuid": VM, "name": "web"}, {"uuid": OTHER_VM, "name": "db"}],
                "docker": {"available": True, "containers": [{"name": "web-1", "project": "web"}, {"name": "x", "project": None}],
                           "stacks": [{"name": "web"}, {"name": "db"}], "images": [{"id": "i"}],
                           "registries": {"registries": [1]}}}
        shown = roles.scoped_reply(self.SCOPE, body)
        self.assertEqual([vm["name"] for vm in shown["vms"]], ["web"])
        self.assertEqual(shown["docker"], {"available": True, "containers": [{"name": "web-1", "project": "web"}],
                                           "stacks": [{"name": "web"}], "images": [], "registries": {}})
        self.assertIs(roles.scoped_reply(None, body), body)


class Requests(AuthBase):
    def make(self, name, role, scope=None):
        status, body = self.call("POST", "/api/tokens", {"name": name, "role": role, "scope": scope, "days": 30})
        self.assertEqual(status, 200, body)
        self.assertNotIn("token", json.dumps(body["tokens"]))  # The list never has the secret.
        return body["token"], body["created"]

    def with_token(self, token, method, path, body=None):
        """A request a script makes: no cookie, and no Origin header."""
        return self.call(method, path, body, cookie=False, origin="", headers={"Authorization": f"Bearer {token}"})

    def test_a_token_acts_with_its_role_and_is_audited_by_name(self):
        self.create_account()
        token, item = self.make("deploy-bot", "operator")
        self.server.vms.get = lambda refresh=False: {"available": True, "vms": [{"uuid": VM, "name": "web"}]}
        self.assertEqual(self.with_token(token, "GET", "/api/vms")[1]["vms"], [{"uuid": VM, "name": "web"}])
        status, reply = self.with_token(token, "POST", f"/api/vms/{VM}/power", {"action": "start"})
        self.assertNotEqual(status, 403, reply)  # No agent here; it got past the checks.
        status, reply = self.with_token(token, "POST", f"/api/vms/{VM}/settings", {"name": "x"})
        self.assertEqual((status, reply["error"]), (403, "Your account is an Operator, which can't do that."))
        for path in ("/api/account/password", "/api/tokens", "/api/users/invite"):
            with self.subTest(path=path):
                self.assertEqual(self.with_token(token, "POST", path, {})[0], 403)
        self.assertEqual(self.with_token(token, "GET", "/api/tokens")[0], 403)
        events = self.call("GET", "/api/audit?actor=token")[1]["events"]
        self.assertTrue(events)
        self.assertEqual({(event["actor"]["kind"], event["actor"]["name"], event["actor"]["session"]) for event in events},
                         {("token", "deploy-bot", item["id"])})
        # Refused requests are recorded too.
        self.assertEqual({event["action"] for event in events},
                         {"vm.power", "vm.settings", "account.password", "token.create", "user.invite"})
        filtered = self.call("GET", "/api/audit?action=vm.settings")[1]["events"]
        self.assertEqual([event["outcome"] for event in filtered], ["denied"])
        # The token's last use is shown, never its secret.
        listed = self.call("GET", "/api/tokens")[1]["tokens"]
        self.assertEqual((listed[0]["name"], listed[0]["lastAddress"]), ("deploy-bot", "local"))
        self.assertNotIn(token.split("_", 2)[2], self.server.audit.path.read_text())

    def test_a_wrong_or_revoked_token_is_refused_and_counted(self):
        self.create_account()
        token, item = self.make("ci", "viewer")
        self.assertEqual(self.with_token(token, "GET", "/api/vms")[0] != 401, True)
        self.assertEqual(self.call("POST", "/api/tokens/revoke", {"id": item["id"]})[0], 200)
        status, reply = self.with_token(token, "GET", "/api/vms")
        self.assertEqual(status, 401)
        self.assertNotIn("signIn", reply)
        for _ in range(4):
            self.with_token("kvme_000000000000_" + "a" * 43, "GET", "/api/vms")
        self.assertEqual(self.with_token(token, "GET", "/api/vms")[0], 429)

    def test_a_limited_token_sees_and_acts_on_only_its_vms(self):
        self.create_account()
        token, _ = self.make("one-vm", "operator", {"vms": [VM]})
        self.server.vms.get = lambda refresh=False: {"available": True, "vms": [{"uuid": VM, "name": "web"},
                                                                                {"uuid": OTHER_VM, "name": "db"}]}
        self.assertEqual([vm["name"] for vm in self.with_token(token, "GET", "/api/vms")[1]["vms"]], ["web"])
        self.assertNotEqual(self.with_token(token, "POST", f"/api/vms/{VM}/power", {"action": "start"})[0], 403)
        status, reply = self.with_token(token, "POST", f"/api/vms/{OTHER_VM}/power", {"action": "start"})
        self.assertEqual((status, reply["error"]), (403, roles.SCOPE_REFUSAL))
        self.assertEqual(self.with_token(token, "GET", f"/api/vms/{OTHER_VM}/snapshots")[0], 403)
        self.assertEqual(self.with_token(token, "GET", "/api/status")[0], 403)
        # The owner sees everything.
        self.assertEqual(len(self.call("GET", "/api/vms")[1]["vms"]), 2)

    def test_a_bearer_header_isnt_needed_or_counted_without_accounts(self):
        status, _ = self.call("GET", "/api/status", headers={"Authorization": "Bearer nonsense"})
        self.assertNotEqual(status, 401)

    def test_resetting_sign_in_removes_the_tokens(self):
        self.create_account()
        self.make("ci", "viewer")
        state = self.server.accounts.path.parent
        with redirect_stdout(io.StringIO()):
            app.reset_sign_in(state)
        self.assertFalse((state / "api-tokens.json").exists())


if __name__ == "__main__":
    unittest.main()
