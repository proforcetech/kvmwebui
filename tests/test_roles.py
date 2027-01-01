"""Accounts with roles: what each may do, invitations, and the account file from before (19c)."""

import json
import unittest

import app
from kvmedge import auth, roles
from tests.test_app_auth import PASSWORD, AuthBase

UUID = "6f1c1f4e-5d0a-4a43-9a51-0d3c9c1b2a10"
OTHER = "another long password"


def every_route():
    """Every route the server answers, named as the role table names them."""
    found = {f"GET {path}" for path in app.GET_ROUTES} | {f"vm:{ending}" for ending in app.VM_AUDITED}
    found |= {"GET /api/vms/{uuid}/console", "GET /api/docker/containers/{id}/shell"}
    found |= {path for path in app.AUDITED if path not in ("restore", "shell")} | {"restore", "shell"}
    return found


class RoleTable(unittest.TestCase):
    def test_every_route_the_table_names_exists(self):
        missing = roles.EVERY_ROUTE - every_route()
        self.assertEqual(missing, set(), "The role table names routes the server doesn't have.")

    def test_what_each_role_may_do(self):
        cases = [
            # (route, payload, roles allowed)
            ("GET /api/vms", None, {"owner", "admin", "operator", "backup", "viewer"}),
            ("GET /api/config/export", None, {"owner", "admin"}),
            ("GET /api/audit", None, {"owner", "admin"}),
            ("GET /api/users", None, {"owner"}),
            ("/api/users/invite", {}, {"owner"}),
            ("vm:power", {"action": "start"}, {"owner", "admin", "operator"}),
            ("vm:console", {}, {"owner", "admin", "operator"}),
            ("vm:settings", {}, {"owner", "admin"}),
            ("vm:device", {}, {"owner", "admin"}),
            ("vm:snapshot-create", {}, {"owner", "admin", "operator"}),
            ("vm:snapshot-revert", {}, {"owner", "admin"}),
            ("/api/docker/container", {"action": "restart"}, {"owner", "admin", "operator"}),
            ("/api/docker/container", {"action": "remove"}, {"owner", "admin"}),
            ("/api/docker/stack-action", {"action": "up"}, {"owner", "admin", "operator"}),
            ("/api/docker/stack-action", {"action": "down"}, {"owner", "admin"}),
            ("/api/docker/stack-save", {}, {"owner", "admin"}),
            ("/api/docker/inspect-reveal", {}, {"owner", "admin"}),
            ("/api/docker/container-spec", {}, {"owner", "admin"}),
            ("/api/docker/logs", {}, {"owner", "admin", "operator"}),
            ("shell", {}, {"owner", "admin"}),
            ("/api/docker/build", {}, {"owner", "admin"}),
            ("/api/host/network/apply", {}, {"owner", "admin"}),
            ("/api/backups/run", {}, {"owner", "admin", "backup"}),
            ("/api/backups/restore", {}, {"owner", "admin"}),
            ("/api/backups/list", {}, {"owner", "admin", "operator", "backup", "viewer"}),
            ("/api/account/password", {}, {"owner", "admin", "operator", "backup", "viewer"}),
            ("/api/apply", {}, {"owner", "admin"}),
        ]
        for route, payload, allowed in cases:
            for role in roles.ROLES:
                with self.subTest(route=route, payload=payload, role=role):
                    self.assertEqual(roles.permitted(role, route, payload), role in allowed)
        self.assertFalse(roles.permitted(None, "GET /api/vms"))
        self.assertFalse(roles.permitted("root", "GET /api/vms"))

    def test_an_action_that_isnt_a_string_isnt_an_operators(self):
        for action in (["start"], {"start": 1}, None, 1):
            self.assertFalse(roles.permitted("operator", "/api/docker/container", {"action": action}))


class Roles(AuthBase):
    def code_for(self, secret):
        self.now += 30
        return auth.totp_code(secret, int(self.now // 30))

    def invite(self, username, role):
        status, body = self.call("POST", "/api/users/invite", {"username": username, "role": role})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["link"].endswith(f"#invite={body['invite']}"))
        return body["invite"]

    def accept(self, code, password=OTHER):
        """Accept the invitation in another browser: its cookie, and the authenticator secret."""
        self.cookie = None
        status, checked = self.call("POST", "/api/invite/check", {"invite": code})
        self.assertEqual(status, 200, checked)
        details = {"invite": code, "password": password, "confirm": password}
        status, setup = self.call("POST", "/api/invite/begin", details)
        self.assertEqual(status, 200, setup)
        status, body = self.call("POST", "/api/invite/accept", {**details, "secret": setup["secret"],
                                                               "code": self.code_for(setup["secret"])})
        self.assertEqual(status, 200, body)
        return checked, body, setup["secret"]

    def as_owner(self):
        self.cookie = None
        self.sign_in()

    def test_an_invited_viewer_reads_but_changes_nothing(self):
        self.create_account()
        code = self.invite("vera", "viewer")
        checked, body, _ = self.accept(code)
        self.assertEqual(checked, {"username": "vera", "role": "viewer", "roleLabel": "Viewer"})
        self.assertEqual((body["username"], body["role"], len(body["recoveryCodes"])), ("vera", "viewer", 8))
        self.assertEqual(body["can"], {"admin": False, "operate": False, "backUp": False, "users": False})
        status, session = self.call("GET", "/api/session")
        self.assertEqual((session["username"], session["role"], session["signedIn"]), ("vera", "viewer", True))
        self.assertEqual(self.call("GET", "/api/vms")[0] != 403, True)
        for method, path, payload in (("POST", f"/api/vms/{UUID}/power", {"action": "start"}),
                                      ("POST", f"/api/vms/{UUID}/settings", {"name": "x"}),
                                      ("POST", "/api/docker/container", {"id": "a" * 12, "action": "stop"}),
                                      ("POST", "/api/backups/run", {"uuids": [UUID]}),
                                      ("POST", "/api/docker/inspect-reveal", {"id": "a" * 12}),
                                      ("POST", "/api/users/invite", {"username": "eve", "role": "owner"}),
                                      ("PUT", "/api/config", {"revision": 1, "config": {}}),
                                      ("GET", "/api/config/export", None), ("GET", "/api/audit", None),
                                      ("GET", "/api/users", None), ("GET", "/api/metrics/token", None)):
            with self.subTest(path=path):
                status, reply = self.call(method, path, payload)
                self.assertEqual(status, 403, reply)
                self.assertEqual(reply["error"], "Your account is a Viewer, which can't do that.")
        # The invitation was used up.
        self.assertEqual(self.call("POST", "/api/invite/check", {"invite": code})[0], 422)

    def test_viewers_dont_get_websites_password_hashes(self):
        self.create_account()
        stored = self.server.store.get()
        stored = {**stored, "config": {**stored["config"], "routes": [
            {"hostname": "a.example.com", "basicAuth": {"user": "web", "passwordHash": "$2a$14$secret"}}]}}
        self.server.store.get = lambda: stored
        self.assertIn("$2a$14$secret", json.dumps(self.call("GET", "/api/config")[1]))
        code = self.invite("vera", "viewer")
        self.accept(code)
        reply = self.call("GET", "/api/config")[1]
        self.assertNotIn("$2a$14$secret", json.dumps(reply))
        self.assertEqual(reply["config"]["routes"][0]["basicAuth"]["user"], "web")

    def test_an_operator_runs_vms_and_containers_but_doesnt_change_them(self):
        self.create_account()
        self.accept(self.invite("otto", "operator"))
        allowed = (("POST", f"/api/vms/{UUID}/power", {"action": "start"}),
                   ("POST", "/api/docker/container", {"id": "a" * 12, "action": "restart"}),
                   ("POST", "/api/docker/stack-action", {"name": "web", "action": "restart"}))
        for method, path, payload in allowed:
            with self.subTest(path=path):
                self.assertNotEqual(self.call(method, path, payload)[0], 403)  # No agent here: 503, not refused.
        for method, path, payload in (("POST", f"/api/vms/{UUID}/settings", {"name": "x"}),
                                      ("POST", f"/api/vms/{UUID}/device", {"xml": "<disk/>"}),
                                      ("POST", "/api/docker/container", {"id": "a" * 12, "action": "remove"}),
                                      ("POST", "/api/docker/stack-save", {"name": "web", "compose": "services: {}"}),
                                      ("POST", "/api/docker/containers/" + "a" * 12 + "/shell", {}),
                                      ("POST", "/api/backups/restore", {})):
            with self.subTest(path=path):
                status, reply = self.call(method, path, payload)
                self.assertEqual(status, 403, reply)
                self.assertEqual(reply["error"], "Your account is an Operator, which can't do that.")

    def test_a_backup_operator_takes_backups_but_doesnt_restore(self):
        self.create_account()
        self.accept(self.invite("bea", "backup"))
        self.assertNotEqual(self.call("POST", "/api/backups/run", {"uuids": [UUID], "destination": "x"})[0], 403)
        for path in ("/api/backups/restore", "/api/backups/delete", "/api/backups/destinations", f"/api/vms/{UUID}/power"):
            with self.subTest(path=path):
                self.assertEqual(self.call("POST", path, {})[0], 403)

    def test_an_admin_does_everything_but_manage_accounts(self):
        self.create_account()
        self.accept(self.invite("ada", "admin"))
        self.assertNotEqual(self.call("POST", f"/api/vms/{UUID}/settings", {"name": "x"})[0], 403)
        self.assertEqual(self.call("GET", "/api/config/export")[0], 200)
        self.assertEqual(self.call("GET", "/api/users")[0], 403)
        self.assertEqual(self.call("POST", "/api/users/role", {"username": "ada", "role": "owner"})[0], 403)

    def test_role_changes_and_removal_sign_the_account_out(self):
        self.create_account()
        owner = self.cookie
        self.accept(self.invite("otto", "operator"))
        operator = self.cookie
        self.cookie = owner
        status, body = self.call("POST", "/api/users/role", {"username": "otto", "role": "viewer"})
        self.assertEqual(status, 200, body)
        self.assertEqual({item["username"]: item["role"] for item in body["users"]}, {"admin": "owner", "otto": "viewer"})
        self.cookie = operator
        self.assertEqual(self.call("GET", "/api/vms")[0], 401)
        # Signing in again, otto is a viewer.
        self.cookie = None
        self.call("POST", "/api/session", {"username": "otto", "password": OTHER})
        self.assertEqual(self.call("GET", "/api/session")[1]["stage"], "second-factor")
        self.cookie = owner
        status, body = self.call("POST", "/api/users/remove", {"username": "otto"})
        self.assertEqual(status, 200, body)
        self.assertEqual([item["username"] for item in body["users"]], ["admin"])
        self.assertEqual(self.call("POST", "/api/session", {"username": "otto", "password": OTHER}, cookie=False)[0], 401)

    def test_there_is_always_an_owner(self):
        self.create_account()
        for path, payload in (("/api/users/role", {"username": "admin", "role": "admin"}),
                              ("/api/users/remove", {"username": "admin"})):
            status, reply = self.call("POST", path, payload)
            self.assertEqual(status, 422, reply)
        owner = self.cookie
        self.accept(self.invite("ada", "admin"))
        self.cookie = owner
        status, reply = self.call("POST", "/api/account/delete", {"password": PASSWORD})
        self.assertEqual(status, 422, reply)
        self.assertIn("only owner", reply["error"])
        self.call("POST", "/api/users/role", {"username": "ada", "role": "owner"})
        # Now the first owner can step down, and keep their session.
        status, reply = self.call("POST", "/api/users/role", {"username": "admin", "role": "viewer"})
        self.assertEqual(status, 200, reply)
        self.assertEqual(self.call("GET", "/api/session")[1]["role"], "viewer")

    def test_deleting_ones_own_account_leaves_the_others(self):
        self.create_account()
        owner = self.cookie
        self.accept(self.invite("vera", "viewer"))
        status, reply = self.call("POST", "/api/account/delete", {"password": OTHER})
        self.assertEqual((status, reply["account"], reply["signedIn"]), (200, True, False))
        self.cookie = owner
        self.assertEqual([item["username"] for item in self.call("GET", "/api/users")[1]["users"]], ["admin"])

    def test_invitations_are_checked_and_can_be_withdrawn(self):
        self.create_account()
        for payload in ({"username": "admin", "role": "viewer"}, {"username": "x y", "role": "viewer"},
                        {"username": "vera", "role": "root"}):
            with self.subTest(payload=payload):
                self.assertEqual(self.call("POST", "/api/users/invite", payload)[0], 422)
        code = self.invite("vera", "viewer")
        self.assertNotIn(code, self.server.accounts.path.read_text())  # Kept as a hash.
        invites = self.call("GET", "/api/users")[1]["invites"]
        self.assertEqual([(item["username"], item["role"], item["by"]) for item in invites], [("vera", "viewer", "admin")])
        self.assertEqual(self.call("POST", "/api/users/withdraw", {"id": invites[0]["id"]})[0], 200)
        self.assertEqual(self.call("POST", "/api/invite/check", {"invite": code}, cookie=False)[0], 422)
        code = self.invite("vera", "viewer")
        self.now += auth.INVITE_SECONDS + 1
        self.assertEqual(self.call("POST", "/api/invite/check", {"invite": code}, cookie=False)[0], 422)
        self.assertEqual(self.call("GET", "/api/users")[1]["invites"], [])

    def test_an_invitation_sets_up_its_own_authenticator(self):
        self.create_account()
        code = self.invite("vera", "viewer")
        self.cookie = None
        details = {"invite": code, "password": OTHER, "confirm": OTHER}
        setup = self.call("POST", "/api/invite/begin", details)[1]
        status, reply = self.call("POST", "/api/invite/accept", {**details, "secret": setup["secret"], "code": "000000"})
        self.assertEqual(status, 422, reply)
        self.assertEqual(self.call("POST", "/api/invite/begin", {**details, "password": "vera", "confirm": "vera"})[0], 422)
        self.assertEqual(self.call("POST", "/api/invite/check", {"invite": code})[0], 200)  # Still usable.

    def test_the_account_file_from_before_is_its_owner(self):
        self.create_account()
        path = self.server.accounts.path
        data = json.loads(path.read_text())
        before = {key: value for key, value in data["users"][0].items() if key not in ("role", "created", "createdBy")}
        path.write_text(json.dumps(before))  # One account at the top level, as before several.
        self.cookie = None
        self.sign_in()
        session = self.call("GET", "/api/session")[1]
        self.assertEqual((session["username"], session["role"]), ("admin", "owner"))
        self.invite("vera", "viewer")
        data = json.loads(path.read_text())
        self.assertEqual((data["version"], [item["username"] for item in data["users"]]), (2, ["admin"]))
        self.assertEqual(data["users"][0]["role"], "owner")


if __name__ == "__main__":
    unittest.main()
