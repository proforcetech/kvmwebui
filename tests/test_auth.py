"""Accounts, authenticator codes, sessions, and throttling."""

import stat
import tempfile
import unittest
from pathlib import Path

from kvmedge import auth

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890", RFC 6238's SHA-1 key.


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class TotpTests(unittest.TestCase):
    def test_rfc_6238_vectors(self):
        for seconds, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"),
                              (2000000000, "279037")):
            self.assertEqual(auth.totp_code(RFC_SECRET, seconds // 30), code)

    def test_drift_and_reuse(self):
        now = 1234567890
        code = auth.totp_code(RFC_SECRET, now // 30 - 1)
        step = auth.match_totp(RFC_SECRET, code, now)
        self.assertEqual(step, now // 30 - 1)  # One step of clock drift is fine.
        self.assertIsNone(auth.match_totp(RFC_SECRET, code, now, last_step=step))  # Used once already.
        self.assertIsNone(auth.match_totp(RFC_SECRET, auth.totp_code(RFC_SECRET, now // 30 - 2), now))
        self.assertIsNone(auth.match_totp(RFC_SECRET, "12345", now))
        self.assertEqual(auth.match_totp(RFC_SECRET, "005 924", now), now // 30)

    def test_uri_and_secret(self):
        secret = auth.new_secret()
        self.assertEqual(len(secret), 32)
        self.assertEqual(auth.totp_uri(secret, "admin"),
                         f"otpauth://totp/KVM%20Edge%3Aadmin?secret={secret}&issuer=KVM%20Edge")


class AccountTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.accounts = auth.Accounts(Path(self.dir.name) / "auth.json", clock=self.clock)
        self.secret = auth.new_secret()

    def tearDown(self):
        self.dir.cleanup()

    def code(self, offset=0):
        return auth.totp_code(self.secret, int(self.clock.now // 30) + offset)

    def wrong(self):
        return "000000" if self.code() != "000000" else "111111"

    def create(self, username="admin", password="correct horse battery"):
        return self.accounts.create(username, password, self.secret, self.code())

    def test_account_needs_a_working_authenticator(self):
        self.assertFalse(self.accounts.exists())
        with self.assertRaises(auth.AuthError) as caught:
            self.accounts.create("admin", "correct horse battery", self.secret, self.wrong())
        self.assertEqual(caught.exception.field, "code")
        with self.assertRaises(auth.AuthError):
            self.accounts.create("admin", "correct horse battery", "not a secret", self.code())
        self.assertFalse(self.accounts.exists())
        codes = self.accounts.create(" Admin ", "correct horse battery", self.secret, self.code())
        self.assertEqual(len(codes), 8)
        self.assertTrue(self.accounts.ready())
        self.assertEqual(stat.S_IMODE(self.accounts.path.stat().st_mode), 0o600)
        self.assertNotIn("correct horse", self.accounts.path.read_text())
        self.assertTrue(self.accounts.check_password("admin", "correct horse battery"))
        self.assertFalse(self.accounts.check_password("admin", "wrong password!"))
        self.assertFalse(self.accounts.check_password("root", "correct horse battery"))
        self.assertEqual(self.accounts.summary("admin"), {"username": "admin", "role": "owner", "totp": True, "recoveryLeft": 8,
                                                            "linked": None})
        with self.assertRaises(auth.AuthError):
            self.accounts.create("other", "another long password", self.secret, self.code(1))

    def test_password_and_username_rules(self):
        for username, password, field in (("admin", "short", "password"), ("1admin", "long enough pass", "username"),
                                          ("administrator", "Administrator", "password")):
            with self.assertRaises(auth.AuthError) as caught:
                self.accounts.check_new(username, password)
            self.assertEqual(caught.exception.field, field)
        self.assertEqual(self.accounts.check_new(" Admin", "long enough pass"), "admin")

    def test_second_factor_and_recovery_codes(self):
        codes = self.create()
        self.assertIsNone(self.accounts.check_second_factor("admin", self.code()))  # The setup code can't be replayed.
        self.clock.now += 30
        self.assertEqual(self.accounts.check_second_factor("admin", self.code()), "totp")
        self.assertEqual(self.accounts.check_second_factor("admin", codes[0].upper().replace("-", " ")), "recovery")
        self.assertIsNone(self.accounts.check_second_factor("admin", codes[0]))  # One use each.
        self.assertEqual(self.accounts.summary("admin")["recoveryLeft"], 7)
        fresh = self.accounts.replace_recovery_codes("admin", "correct horse battery")
        self.assertIsNone(self.accounts.check_second_factor("admin", codes[1]))
        self.assertEqual(self.accounts.check_second_factor("admin", fresh[1]), "recovery")

    def test_moving_to_a_new_phone(self):
        self.create()
        old = self.secret
        self.secret = auth.new_secret()
        with self.assertRaises(auth.AuthError):
            self.accounts.replace_totp("admin", self.secret, self.wrong())
        self.accounts.replace_totp("admin", self.secret, self.code())
        self.clock.now += 30
        self.assertIsNone(self.accounts.check_second_factor("admin", auth.totp_code(old, int(self.clock.now // 30))))
        self.assertEqual(self.accounts.check_second_factor("admin", self.code()), "totp")
        self.assertTrue(self.accounts.ready())  # There's no way to turn it off.

    def test_change_password_and_delete(self):
        self.create()
        with self.assertRaises(auth.AuthError) as caught:
            self.accounts.change_password("admin", "correct horse battery", "short")
        self.assertEqual(caught.exception.field, "newPassword")
        self.accounts.change_password("admin", "correct horse battery", "staple paper clip")
        self.assertTrue(self.accounts.check_password("admin", "staple paper clip"))
        with self.assertRaises(auth.AuthError):
            self.accounts.delete("admin", "correct horse battery")
        self.accounts.delete("admin", "staple paper clip")
        self.assertFalse(self.accounts.exists())


class SessionTests(unittest.TestCase):
    def test_expiry_promotion_and_revocation(self):
        clock = Clock()
        sessions = auth.Sessions(clock)
        half = sessions.create("password")
        self.assertEqual(sessions.get(half)["stage"], "password")
        clock.now += auth.SECOND_FACTOR_SECONDS + 1
        self.assertIsNone(sessions.get(half))  # A half-finished sign-in expires quickly.
        half = sessions.create("password")
        full = sessions.promote(half)
        self.assertIsNone(sessions.get(half))
        self.assertEqual(sessions.get(full)["stage"], "full")
        clock.now += auth.SESSION_IDLE - 1
        self.assertIsNotNone(sessions.get(full))  # Use keeps it alive...
        other = sessions.create("full")
        for _ in range(20):
            clock.now += auth.SESSION_IDLE - 1
            sessions.get(full)
        self.assertIsNone(sessions.get(full))  # ...but not beyond the maximum age.
        self.assertIsNone(sessions.get(other))
        a, b = sessions.create("full"), sessions.create("full")
        sessions.revoke_all(keep=a)
        self.assertIsNotNone(sessions.get(a))
        self.assertIsNone(sessions.get(b))
        self.assertIsNone(sessions.get(None))


class ThrottleTests(unittest.TestCase):
    def test_per_client_and_overall_limits(self):
        clock = Clock()
        throttle = auth.Throttle(clock)
        for _ in range(5):
            self.assertEqual(throttle.wait("a"), 0)
            throttle.failed("a")
        self.assertGreater(throttle.wait("a"), 0)
        self.assertEqual(throttle.wait("b"), 0)
        clock.now += throttle.WINDOW
        self.assertEqual(throttle.wait("a"), 0)
        for index in range(30):
            throttle.failed(f"client-{index}")
        self.assertGreater(throttle.wait("new"), 0)
        throttle.succeeded("a")


if __name__ == "__main__":
    unittest.main()
