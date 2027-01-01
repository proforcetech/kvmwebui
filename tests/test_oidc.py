"""Sign-in through an OpenID Connect provider (19f): settings, the flow, and the ID token's checks."""

import json
import stat
import tempfile
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path

import app
from kvmedge import auth, oidc
from tests.fakeoidc import Provider
from tests.test_app_auth import PASSWORD, AuthBase


class Settings(unittest.TestCase):
    def setUp(self):
        self.provider = Provider().start()
        self.addCleanup(self.provider.stop)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.oidc = oidc.Oidc(Path(self.dir.name) / "oidc.json")

    def test_the_provider_is_checked_and_its_secret_kept_private(self):
        saved = self.oidc.save(self.provider.issuer + "/", "kvm-edge", "shh", "Authentik")
        self.assertEqual(saved, {"issuer": self.provider.issuer, "clientId": "kvm-edge", "label": "Authentik",
                                 "hasSecret": True, "checked": saved["checked"]})
        self.assertEqual(stat.S_IMODE(self.oidc.path.stat().st_mode), 0o600)
        # Saved again without a secret: the one kept for the same client stays.
        self.oidc.save(self.provider.issuer, "kvm-edge", None, "Authentik")
        self.assertEqual(json.loads(self.oidc.path.read_text())["clientSecret"], "shh")
        self.oidc.save(self.provider.issuer, "other-client", None, "Authentik")
        self.assertEqual(json.loads(self.oidc.path.read_text())["clientSecret"], "")

    def test_what_isnt_a_provider_is_refused(self):
        for issuer in ("http://idp.example.com", "ftp://127.0.0.1", "https://user:pw@idp.example.com", "", None):
            with self.subTest(issuer=issuer), self.assertRaises(oidc.OidcError):
                self.oidc.save(issuer, "kvm-edge", "", "x")
        self.provider.issuer_override = "https://elsewhere.example.com"
        with self.assertRaises(oidc.OidcError) as caught:
            self.oidc.save(self.provider.issuer, "kvm-edge", "", "x")
        self.assertIn("https://elsewhere.example.com", str(caught.exception))
        with self.assertRaises(oidc.OidcError):
            self.oidc.save("http://127.0.0.1:1", "kvm-edge", "", "x")  # Nothing there.
        self.assertIsNone(self.oidc.public())


class Tokens(unittest.TestCase):
    """The ID token's checks, one way of getting each wrong at a time."""

    def setUp(self):
        self.provider = Provider().start()
        self.addCleanup(self.provider.stop)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.oidc = oidc.Oidc(Path(self.dir.name) / "oidc.json")
        self.oidc.save(self.provider.issuer, "kvm-edge", "shh", "Authentik")
        self.data = self.oidc.load()

    def claims(self, **changes):
        now = int(time.time())
        return {"iss": self.provider.issuer, "aud": "kvm-edge", "sub": "u-1", "nonce": "n", "iat": now, "exp": now + 300,
                **changes}

    def check(self, token):
        return self.oidc.check_id_token(token, self.data, "n")

    def test_a_good_token_and_each_bad_one(self):
        self.assertEqual(self.check(self.provider.sign(self.claims()))["sub"], "u-1")
        self.assertEqual(self.check(self.provider.sign(self.claims(), alg="HS256"))["sub"], "u-1")
        bad = {
            "another issuer": self.provider.sign(self.claims(iss="https://elsewhere.example.com")),
            "another client": self.provider.sign(self.claims(aud="other")),
            "several audiences, not ours as azp": self.provider.sign(self.claims(aud=["kvm-edge", "other"])),
            "expired": self.provider.sign(self.claims(exp=int(time.time()) - 600)),
            "from the future": self.provider.sign(self.claims(iat=int(time.time()) + 3600)),
            "another nonce": self.provider.sign(self.claims(nonce="m")),
            "no subject": self.provider.sign(self.claims(sub="")),
            "unsigned": self.provider.sign(self.claims(), alg="none"),
            "unknown key": self.provider.sign(self.claims(), kid="k9"),
        }
        for why, token in bad.items():
            with self.subTest(why), self.assertRaises(oidc.OidcError):
                self.check(token)
        head, body, tail = self.provider.sign(self.claims()).split(".")
        forged = json.loads(oidc.b64decode(body)) | {"sub": "admin"}
        with self.assertRaises(oidc.OidcError):
            self.check(f"{head}.{oidc.b64encode(json.dumps(forged).encode())}.{tail}")
        self.assertEqual(self.check(self.provider.sign(self.claims(aud=["kvm-edge", "x"], azp="kvm-edge")))["sub"], "u-1")


class Flow(AuthBase):
    def setUp(self):
        super().setUp()
        self.provider = Provider().start()
        self.addCleanup(self.provider.stop)

    def raw(self, method, path, body=None, cookies=()):
        """A request with exactly these cookies: (status, headers, JSON or None)."""
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if cookies:
            headers["Cookie"] = "; ".join(cookies)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"})
        connection = HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        connection.close()
        kind = response.getheader("Content-Type", "")
        return response.status, response.msg, json.loads(payload) if kind.startswith("application/json") else None

    @staticmethod
    def set_cookie(headers, name):
        for line in headers.get_all("Set-Cookie") or []:
            pair = line.split(";", 1)[0]
            if pair.startswith(f"{name}="):
                return pair
        return None

    def set_up_provider(self):
        status, body = self.call("POST", "/api/oidc", {"issuer": self.provider.issuer, "clientId": "kvm-edge",
                                                       "clientSecret": "shh", "label": "Authentik"})
        self.assertEqual(status, 200, body)
        self.assertEqual(body["redirectUris"], [f"http://127.0.0.1:{self.port}/api/oidc/callback"])
        self.assertNotIn("shh", json.dumps(body))

    def go(self, purpose, session=None, sub="u-1001", binding=None):
        """Start, sign in at the provider, and come back: (Location, the callback's headers)."""
        cookies = [session] if session else []
        status, headers, body = self.raw("POST", "/api/oidc/start", {"purpose": purpose}, cookies)
        self.assertEqual(status, 200, body)
        bound = self.set_cookie(headers, app.OIDC_COOKIE)
        self.assertIn("SameSite=Lax", next(line for line in headers.get_all("Set-Cookie") if line.startswith(bound)))
        state, code = self.provider.authorize(body["url"], sub=sub)
        status, headers, _ = self.raw("GET", f"/api/oidc/callback?state={state}&code={code}", cookies=[binding or bound])
        self.assertEqual(status, 303)
        return headers["Location"], headers

    def test_link_then_sign_in_with_the_provider_and_kvm_edges_own_code(self):
        self.create_account()
        self.set_up_provider()
        owner = self.cookie_header()
        location, _ = self.go("link", owner)
        self.assertEqual(location, "/?oidc=linked#access")
        self.assertEqual(self.call("GET", "/api/session")[1]["oidc"], {"label": "Authentik"})
        self.assertEqual(self.server.accounts.summary("admin")["linked"], "vera@example.com")
        # Signing in: the provider, then KVM Edge's own code, then signed in as the linked account.
        location, headers = self.go("signin")
        self.assertEqual(location, "/?oidc=code")
        self.cookie = self.set_cookie(headers, "kvmedge_session")
        session = self.call("GET", "/api/session")[1]
        self.assertEqual((session["signedIn"], session["stage"]), (False, "second-factor"))
        self.assertEqual(self.call("GET", "/api/vms")[0], 401)
        status, body = self.call("POST", "/api/session/verify", {"code": self.code()})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.call("GET", "/api/session")[1]["username"], "admin")
        events = self.call("GET", "/api/audit?action=session.provider")[1]["events"]
        self.assertEqual([(event["outcome"], event["details"]["purpose"], event["details"]["username"]) for event in events],
                         [("ok", "signin", "admin"), ("ok", "link", "admin")])

    def test_an_identity_no_account_is_linked_to_is_refused(self):
        self.create_account()
        self.set_up_provider()
        location, headers = self.go("signin", sub="stranger")
        self.assertEqual(location, "/?oidc=unknown")
        self.assertIsNone(self.set_cookie(headers, "kvmedge_session"))
        events = self.call("GET", "/api/audit?action=session.provider")[1]["events"]
        self.assertEqual([event["outcome"] for event in events], ["denied"])

    def test_the_state_is_bound_to_the_browser_and_used_once(self):
        self.create_account()
        self.set_up_provider()
        # Another browser's binding: refused.
        self.assertEqual(self.go("signin", binding="kvmedge_oidc=someone-elses")[0], "/?oidc=browser")
        # The same state twice: the second is refused.
        status, headers, body = self.raw("POST", "/api/oidc/start", {"purpose": "signin"})
        bound = self.set_cookie(headers, "kvmedge_oidc")
        state, code = self.provider.authorize(body["url"])
        self.assertEqual(self.raw("GET", f"/api/oidc/callback?state={state}&code={code}", cookies=[bound])[1]["Location"],
                         "/?oidc=unknown")
        self.assertEqual(self.raw("GET", f"/api/oidc/callback?state={state}&code={code}", cookies=[bound])[1]["Location"],
                         "/?oidc=expired")
        # The person cancelled at the provider.
        status, headers, body = self.raw("POST", "/api/oidc/start", {"purpose": "signin"})
        state, _ = self.provider.authorize(body["url"])
        self.assertEqual(self.raw("GET", f"/api/oidc/callback?state={state}&error=access_denied",
                                  cookies=[self.set_cookie(headers, "kvmedge_oidc")])[1]["Location"], "/?oidc=refused")

    def test_one_identity_one_account_and_unlinking(self):
        self.create_account()
        self.set_up_provider()
        owner = self.cookie_header()
        self.go("link", owner)
        code = self.call("POST", "/api/users/invite", {"username": "vera", "role": "viewer"})[1]["invite"]
        details = {"invite": code, "password": "another long password", "confirm": "another long password"}
        self.cookie = None
        setup = self.call("POST", "/api/invite/begin", details)[1]
        self.now += 30
        self.call("POST", "/api/invite/accept", {**details, "secret": setup["secret"],
                                                 "code": auth.totp_code(setup["secret"], int(self.now // 30))})
        vera = self.cookie_header()
        self.assertEqual(self.go("link", vera)[0], "/?oidc=taken")  # The owner has that identity.
        self.cookie = owner
        status, body = self.call("POST", "/api/users/oidc-unlink", {"username": "admin"})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.go("link", vera)[0], "/?oidc=linked#access")
        self.cookie = vera
        self.assertEqual(self.call("GET", "/api/oidc")[0], 403)  # Settings are for owners.
        status, body = self.call("POST", "/api/account/oidc/unlink", {})
        self.assertEqual((status, body["linked"]), (200, None))
        self.assertIsNone(self.server.accounts.summary("vera")["linked"])

    def test_removing_the_provider_stops_its_sign_in(self):
        self.create_account()
        self.set_up_provider()
        self.go("link", self.cookie_header())
        self.assertEqual(self.call("POST", "/api/oidc/remove", {})[0], 200)
        self.assertIsNone(self.call("GET", "/api/session")[1]["oidc"])
        status, _, body = self.raw("POST", "/api/oidc/start", {"purpose": "signin"})
        self.assertEqual(status, 422, body)

    def cookie_header(self):
        return self.cookie


if __name__ == "__main__":
    unittest.main()
