"""Sign-in and remote access through the HTTP interface."""

from http.client import HTTPConnection
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

import app
from kvmedge import auth
from tests.test_model import example_config

PASSWORD = "correct horse battery"
REMOTE = "kvm.example.com"


class AuthBase(unittest.TestCase):
    """A UI server on a free port, and helpers to make accounts and sign in."""

    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.root = Path(self.handle.name)
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, self.root / "ui", self.root / "missing.sock")
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.patches = [mock.patch("kvmedge.discovery.host_facts", return_value={
            "available": False, "interfaces": [], "listening": [], "libvirt": {"networks": [], "domains": []}}),
            mock.patch.object(app.Handler, "log_message")]
        for patch in self.patches:
            patch.start()
        self.cookie = None
        self.now = 1_000_000.0
        self.server.accounts.clock = lambda: self.now
        self.secret = None

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.server.shutdown()
        self.server.server_close()
        self.handle.cleanup()

    def call(self, method, path, body=None, host=None, origin=None, cookie=True, forwarded=None, headers=None):
        host = host or f"127.0.0.1:{self.port}"
        headers = {"Host": host, **(headers or {})}
        if cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if forwarded:
            headers["X-Forwarded-For"] = forwarded
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
            headers["Origin"] = origin or (f"https://{host}" if host == REMOTE else f"http://{host}")
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        set_cookie = response.getheader("Set-Cookie")
        connection.close()
        if set_cookie and cookie:
            value = set_cookie.split(";", 1)[0]
            self.cookie = None if value.endswith("=") else value
        self.last_cookie_header = set_cookie
        kind = response.getheader("Content-Type", "")
        return response.status, json.loads(payload) if kind.startswith("application/json") else payload

    def save(self, config):
        revision = self.call("GET", "/api/config")[1]["revision"]
        return self.call("PUT", "/api/config", {"revision": revision, "config": config})

    def remote_config(self):
        config = example_config()
        config["access"] = {"mode": "hostname", "hostname": REMOTE, "address": "", "port": 8443, "allowFrom": [],
                            "cloudflareProxy": False, "idleMinutes": 720, "maxHours": 168, "viewOnly": False}
        return config

    def code(self):
        """The authenticator's current code, after moving on so no code is used twice."""
        self.now += 30
        return auth.totp_code(self.secret, int(self.now // 30))

    def create_account(self):
        credentials = {"username": "admin", "password": PASSWORD, "confirm": PASSWORD}
        status, setup = self.call("POST", "/api/account/begin", credentials)
        self.assertEqual(status, 200, setup)
        self.secret = setup["secret"]
        status, body = self.call("POST", "/api/account", {**credentials, "secret": self.secret, "code": self.code()})
        self.assertEqual(status, 200, body)
        return body

    def sign_in(self, host=None):
        status, body = self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD}, host=host)
        self.assertEqual((status, body), (200, {"stage": "second-factor"}))
        status, body = self.call("POST", "/api/session/verify", {"code": self.code()}, host=host)
        self.assertEqual(status, 200, body)


class AuthAppTests(AuthBase):
    def test_without_an_account_only_local_requests_work(self):
        self.assertEqual(self.call("GET", "/api/session")[1], {
            "account": False, "signedIn": True, "stage": None, "remote": False, "viewOnly": False, "clientAddress": None,
            "accessUrl": None, "role": "owner", "can": {"admin": True, "operate": True, "backUp": True, "users": True},
            "oidc": None})
        self.assertEqual(self.call("GET", "/api/config")[0], 200)
        status, body = self.save(self.remote_config())
        self.assertEqual(status, 422)
        self.assertEqual(body["errors"][0]["section"], "access")
        self.assertEqual(self.call("GET", "/", host=REMOTE)[0], 403)  # Not configured, so unknown.

    def test_an_ssh_tunnel_on_another_local_port_works(self):
        # ssh -L 9090:127.0.0.1:8080: the browser asks for 127.0.0.1:9090, whatever port the UI listens on.
        for host in ("127.0.0.1:9090", "localhost:9090", "[::1]:8443", "127.0.0.1", "LOCALHOST:9090"):
            with self.subTest(host=host):
                status, saved = self.call("GET", "/api/config", host=host)
                self.assertEqual(status, 200)
                self.assertEqual(self.call("PUT", "/api/config", {"revision": saved["revision"], "config": saved["config"]},
                                           host=host)[0], 200)
        # Only loopback names: anything else is DNS rebinding, or another site.
        for host in ("127.0.0.2:8080", "127.0.0.1.evil.example:8080", "localhost.evil.example", "127.0.0.1:8080:1",
                     "127.0.0.1:port"):
            with self.subTest(host=host):
                self.assertEqual(self.call("GET", "/api/config", host=host)[0], 403)
        # A page on another local port can't make changes here: its Origin isn't the Host it asked.
        saved = self.call("GET", "/api/config")[1]
        status, _ = self.call("PUT", "/api/config", {"revision": saved["revision"], "config": saved["config"]},
                              host="127.0.0.1:9090", origin="http://127.0.0.1:9999")
        self.assertEqual(status, 403)

    def test_remote_access_waits_for_an_account(self):
        self.create_account()
        self.assertEqual(self.save(self.remote_config())[0], 200)
        self.server.accounts.path.unlink()  # As if the account were reset from the command line.
        status, body = self.call("GET", "/", host=REMOTE)
        self.assertEqual(status, 403)
        self.assertIn("needs a sign-in account", body["error"])

    def test_creating_an_account_needs_a_working_authenticator(self):
        credentials = {"username": "admin", "password": PASSWORD, "confirm": PASSWORD}
        status, body = self.call("POST", "/api/account/begin", {**credentials, "confirm": "something else"})
        self.assertEqual((status, body["field"]), (422, "confirm"))
        status, body = self.call("POST", "/api/account/begin", {**credentials, "password": "short", "confirm": "short"})
        self.assertEqual((status, body["field"]), (422, "password"))
        status, setup = self.call("POST", "/api/account/begin", credentials)
        self.assertTrue(setup["qr"].startswith("<svg"))
        self.assertIn(setup["secret"], setup["uri"])
        self.assertFalse(self.server.accounts.exists())  # Nothing is saved until the code works.
        self.secret = setup["secret"]
        wrong = "000000" if auth.totp_code(self.secret, int((self.now + 30) // 30)) != "000000" else "111111"
        status, body = self.call("POST", "/api/account", {**credentials, "secret": self.secret, "code": wrong})
        self.assertEqual((status, body["field"]), (422, "code"))
        self.assertFalse(self.server.accounts.exists())
        status, created = self.call("POST", "/api/account", {**credentials, "secret": self.secret, "code": self.code()})
        self.assertEqual(status, 200)
        self.assertEqual((created["username"], created["totp"], len(created["recoveryCodes"])), ("admin", True, 8))
        self.assertEqual(self.call("GET", "/api/config")[0], 200)  # Signed in straight away.
        self.assertEqual(self.call("POST", "/api/account/begin", credentials)[0], 409)

    def test_every_request_needs_sign_in_once_an_account_exists(self):
        created = self.create_account()
        self.assertEqual(created["username"], "admin")
        self.assertIn("HttpOnly; SameSite=Strict", self.last_cookie_header)
        self.assertNotIn("Secure", self.last_cookie_header)  # Plain HTTP through the SSH tunnel.
        self.assertEqual(self.call("GET", "/api/config")[0], 200)
        self.assertEqual(self.call("GET", "/api/config", cookie=False)[0], 401)
        self.assertEqual(self.call("GET", "/app.js", cookie=False)[0], 200)  # The sign-in page itself.
        status, session = self.call("GET", "/api/session", cookie=False)
        self.assertEqual(session, {"account": True, "signedIn": False, "stage": None, "remote": False, "viewOnly": False,
                                   "clientAddress": None,
                                   "accessUrl": None, "role": None, "can": None, "oidc": None})  # No username before signing in.
        self.assertEqual(self.call("POST", "/api/session/end", {})[0], 200)
        self.assertIsNone(self.cookie)
        self.assertEqual(self.call("GET", "/api/config")[0], 401)
        self.assertEqual(self.call("POST", "/api/session", {"username": "admin", "password": "nope nope nope"})[0], 401)
        self.sign_in()
        self.assertEqual(self.call("GET", "/api/config")[0], 200)
        self.assertEqual(self.call("POST", "/api/account", {"username": "b", "password": PASSWORD,
                                                            "confirm": PASSWORD})[0], 409)

    def test_sessions_live_only_in_memory(self):
        self.create_account()
        self.assertEqual(self.call("GET", "/api/config")[0], 200)
        token = self.cookie.split("=", 1)[1]
        stored = "".join(path.read_text() for path in (self.root / "ui").rglob("*") if path.is_file())
        self.assertNotIn(token, stored)
        self.assertNotIn(auth.Sessions.key(token), stored)
        self.server.sessions = auth.Sessions()  # What restarting the UI does.
        self.assertEqual(self.call("GET", "/api/config")[0], 401)

    def test_remote_requests_through_caddy(self):
        self.create_account()
        self.save(self.remote_config())
        self.cookie = None
        self.assertEqual(self.call("GET", "/", host=REMOTE)[0], 200)
        self.assertEqual(self.call("GET", "/api/config", host=REMOTE)[0], 401)
        status, _ = self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD}, host=REMOTE,
                              origin=f"http://{REMOTE}")
        self.assertEqual(status, 403)  # Remote pages are HTTPS, so a plain-HTTP origin is someone else.
        self.sign_in(host=REMOTE)
        self.assertIn("Secure", self.last_cookie_header)
        status, session = self.call("GET", "/api/session", host=REMOTE)
        self.assertTrue(session["remote"])
        self.assertEqual(session["accessUrl"], f"https://{REMOTE}")
        self.assertEqual(self.call("GET", "/api/config", host=REMOTE)[0], 200)
        status, body = self.call("POST", "/api/account", {"username": "x", "password": PASSWORD,
                                                          "confirm": PASSWORD}, host=REMOTE)
        self.assertEqual(status, 409)
        self.assertEqual(self.call("GET", "/", host="evil.example.com")[0], 403)
        status, body = self.call("POST", "/api/account/delete", {"password": PASSWORD}, host=REMOTE)
        self.assertEqual(status, 422)
        self.assertIn("Turn off remote access first", body["error"])

    def test_view_only_remote_access_refuses_changes_but_not_the_ssh_tunnel(self):
        self.create_account()
        config = self.remote_config()
        config["access"]["viewOnly"] = True
        self.assertEqual(self.save(config)[0], 200)
        local, self.cookie = self.cookie, None
        self.sign_in(host=REMOTE)  # Signing in is still allowed.
        status, session = self.call("GET", "/api/session", host=REMOTE)
        self.assertTrue(session["viewOnly"])
        self.assertEqual(self.call("GET", "/api/config", host=REMOTE)[0], 200)
        revision = self.call("GET", "/api/config", host=REMOTE)[1]["revision"]
        status, body = self.call("PUT", "/api/config", {"revision": revision, "config": self.remote_config()}, host=REMOTE)
        self.assertEqual((status, body["error"]), (403, "Remote access is view only. Make changes through the SSH tunnel."))
        self.assertEqual(self.call("POST", "/api/session/end", {}, host=REMOTE)[0], 200)  # So is signing out.
        self.cookie = local
        self.assertFalse(self.call("GET", "/api/session")[1]["viewOnly"])
        self.assertEqual(self.save(self.remote_config())[0], 200)  # Through the tunnel, changes still work.

    def test_remote_sessions_end_by_the_policy(self):
        self.create_account()
        config = self.remote_config()
        config["access"]["idleMinutes"] = 5
        self.assertEqual(self.save(config)[0], 200)
        self.server.sessions.clock = lambda: self.now
        local, self.cookie = self.cookie, None
        self.sign_in(host=REMOTE)
        self.now += 301
        self.assertEqual(self.call("GET", "/api/config", host=REMOTE)[0], 401)
        self.cookie = local
        self.assertEqual(self.call("GET", "/api/config")[0], 200)

    def test_behind_cloudflares_proxy_the_visitors_own_address_counts(self):
        self.create_account()
        config = self.remote_config()
        config["access"].update(cloudflareProxy=True, allowFrom=["198.51.100.0/24"])
        self.assertEqual(self.save(config)[0], 200)
        self.sign_in(host=REMOTE)
        cloudflare = "173.245.48.5"  # Where Caddy says the connection came from: Cloudflare's proxy.

        def session(forwarded, visitor):
            return self.call("GET", "/api/session", host=REMOTE, forwarded=forwarded,
                             headers={"CF-Connecting-IP": visitor} if visitor else None)

        status, body = session(cloudflare, "198.51.100.7")
        self.assertEqual((status, body["clientAddress"]), (200, "198.51.100.7"))
        # A visitor through Cloudflare who isn't on the list is turned away here, as Caddy can't tell.
        status, body = session(cloudflare, "203.0.113.9")
        self.assertEqual((status, body["error"]), (403, "Remote access isn't allowed from your address."))
        self.assertEqual(session(cloudflare, "2001:db8::7")[0], 403)
        # The header only counts from Cloudflare: anyone else's copy is ignored (Caddy checks them itself).
        status, body = session("203.0.113.9", "198.51.100.7")
        self.assertEqual(body["clientAddress"], "203.0.113.9")
        self.assertEqual(session(cloudflare, "not an address")[1]["clientAddress"], cloudflare)
        self.assertEqual(session(cloudflare, None)[1]["clientAddress"], cloudflare)

    def test_sign_in_attempts_through_cloudflare_are_counted_per_visitor(self):
        self.create_account()
        config = self.remote_config()
        config["access"]["cloudflareProxy"] = True
        self.save(config)
        for _ in range(12):
            self.call("POST", "/api/session", {"username": "admin", "password": "wrong password"}, host=REMOTE,
                      forwarded="173.245.48.5", headers={"CF-Connecting-IP": "203.0.113.9"})
        status, _ = self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD}, host=REMOTE,
                              forwarded="173.245.48.5", headers={"CF-Connecting-IP": "203.0.113.9"})
        self.assertEqual(status, 429)
        # Another visitor through the same Cloudflare address isn't held up by them.
        status, body = self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD}, host=REMOTE,
                                 forwarded="173.245.48.5", headers={"CF-Connecting-IP": "198.51.100.7"})
        self.assertEqual((status, body), (200, {"stage": "second-factor"}))

    def test_an_address_list_that_shuts_you_out_is_refused(self):
        self.create_account()
        self.save(self.remote_config())
        self.sign_in(host=REMOTE)
        session = self.call("GET", "/api/session", host=REMOTE, forwarded="203.0.113.9")[1]
        self.assertEqual(session["clientAddress"], "203.0.113.9")

        def put(allow, forwarded="203.0.113.9"):
            config = self.remote_config()
            config["access"]["allowFrom"] = allow
            revision = self.call("GET", "/api/config", host=REMOTE)[1]["revision"]
            return self.call("PUT", "/api/config", {"revision": revision, "config": config}, host=REMOTE,
                             forwarded=forwarded)

        status, body = put(["198.51.100.0/24"])
        self.assertEqual(status, 422)
        self.assertEqual(body["errors"][0]["field"], "allowFrom")
        self.assertIn("You're connecting from 203.0.113.9", body["error"])
        self.assertEqual(put(["198.51.100.0/24", "203.0.113.0/24"])[0], 200)
        # The SSH tunnel never goes through Caddy, so it can save any list.
        config = self.remote_config()
        config["access"]["allowFrom"] = ["198.51.100.0/24"]
        status, saved = self.save(config)
        self.assertEqual(status, 200)
        # Restoring that revision through remote access would shut this browser out too.
        current = self.call("GET", "/api/config", host=REMOTE)[1]["revision"]
        self.assertEqual(put([])[0], 200)
        status, body = self.call("POST", f"/api/revisions/{current}/restore", {"revision": current + 1},
                                 host=REMOTE, forwarded="203.0.113.9")
        self.assertEqual(status, 422)
        self.assertIn("You're connecting from 203.0.113.9", body["error"])

    def test_remote_access_lasts_until_off_is_applied(self):
        self.create_account()
        applied = self.remote_config()
        self.save(applied)

        class Agent:
            def call(self, command):
                return {"ok": True, "applied": {"revision": 1, "appliedAt": "", "config": applied}}

        self.server.agent = Agent()
        off = self.remote_config()
        off["access"]["mode"] = "off"
        self.assertEqual(self.save(off)[0], 200)
        self.server.remote_hosts.at = None
        self.assertEqual(self.call("GET", "/", host=REMOTE)[0], 200)  # Caddy still serves it, so can you.
        applied["access"]["mode"] = "off"
        self.server.remote_hosts.at = None
        self.assertEqual(self.call("GET", "/", host=REMOTE)[0], 403)

    def test_two_factor_sign_in_and_recovery(self):
        codes = self.create_account()["recoveryCodes"]
        self.call("POST", "/api/session/end", {})
        self.assertEqual(self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD})[1],
                         {"stage": "second-factor"})
        self.assertEqual(self.call("GET", "/api/config")[0], 401)  # Half signed in isn't signed in.
        self.assertEqual(self.call("GET", "/api/session")[1]["stage"], "second-factor")
        self.assertEqual(self.call("POST", "/api/session/verify", {"code": "12345"})[0], 401)
        status, verified = self.call("POST", "/api/session/verify", {"code": self.code()})
        self.assertEqual((status, verified["usedRecovery"]), (200, False))
        self.assertEqual(self.call("GET", "/api/config")[0], 200)

        self.call("POST", "/api/session/end", {})
        self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD})
        status, verified = self.call("POST", "/api/session/verify", {"code": codes[0]})
        self.assertEqual((status, verified["usedRecovery"], verified["recoveryLeft"]), (200, True, 7))
        status, fresh = self.call("POST", "/api/account/recovery", {"password": PASSWORD})
        self.assertEqual(len(fresh["recoveryCodes"]), 8)
        self.assertEqual(self.call("POST", "/api/account/totp/disable", {"password": PASSWORD})[0], 404)

    def test_moving_to_a_new_phone(self):
        self.create_account()
        self.assertEqual(self.call("POST", "/api/account/totp/start", {"password": "wrong password"})[0], 422)
        self.assertEqual(self.call("POST", "/api/account/totp/finish", {"code": self.code()})[1]["error"],
                         "Start again.")
        status, setup = self.call("POST", "/api/account/totp/start", {"password": PASSWORD})
        self.assertTrue(setup["qr"].startswith("<svg"))
        old, self.secret = self.secret, setup["secret"]
        status, moved = self.call("POST", "/api/account/totp/finish", {"code": self.code()})
        self.assertEqual((status, moved["totp"], len(moved["recoveryCodes"])), (200, True, 8))
        self.call("POST", "/api/session/end", {})
        self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD})
        self.now += 30
        self.assertEqual(self.call("POST", "/api/session/verify",
                                   {"code": auth.totp_code(old, int(self.now // 30))})[0], 401)
        self.assertEqual(self.call("POST", "/api/session/verify", {"code": self.code()})[0], 200)

    def test_password_change_signs_out_other_browsers(self):
        self.create_account()
        mine = self.cookie
        self.cookie = None  # A second browser.
        self.sign_in()
        other = self.cookie
        self.cookie = mine
        status, body = self.call("POST", "/api/account/password", {"password": PASSWORD, "newPassword": "short",
                                                                   "confirm": "short"})
        self.assertEqual((status, body["field"]), (422, "newPassword"))
        status, _ = self.call("POST", "/api/account/password", {"password": PASSWORD,
                                                                "newPassword": "staple paper clip",
                                                                "confirm": "staple paper clip"})
        self.assertEqual(status, 200)
        self.assertNotEqual(self.cookie, mine)  # Renewed.
        self.assertEqual(self.call("GET", "/api/config")[0], 200)
        self.cookie = other
        self.assertEqual(self.call("GET", "/api/config")[0], 401)

    def test_guessing_is_throttled(self):
        self.create_account()
        self.cookie = None
        for _ in range(5):
            self.assertEqual(self.call("POST", "/api/session", {"username": "admin", "password": "guess guess"})[0],
                             401)
        status, body = self.call("POST", "/api/session", {"username": "admin", "password": PASSWORD})
        self.assertEqual(status, 429)
        self.cookie = None
        self.assertEqual(self.call("POST", "/api/session/verify", {"code": "123456"})[0], 401)  # No half session.
        self.assertIn("Try again in", body["error"])

    def test_delete_account_and_reset(self):
        self.create_account()
        self.assertEqual(self.call("POST", "/api/account/delete", {"password": "wrong password"})[0], 422)
        status, body = self.call("POST", "/api/account/delete", {"password": PASSWORD})
        self.assertEqual((status, body["account"]), (200, False))
        self.assertEqual(self.call("GET", "/api/config", cookie=False)[0], 200)
        self.create_account()
        output = io.StringIO()
        with redirect_stdout(output):
            app.reset_sign_in(self.root / "ui")
        self.assertIn("removed", output.getvalue())
        self.assertFalse(self.server.accounts.exists())


if __name__ == "__main__":
    unittest.main()
