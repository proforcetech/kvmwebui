"""Alerts: checked settings, what each kind of webhook receives, email over SMTP, and retries."""

import io
import json
import smtplib
import unittest
import urllib.error

from kvmedge import alerts
from kvmedge.alerts import AlertError, Alerts, check_email, check_webhook, describe


FAILED = {"kind": "failed", "host": "kvm1", "vm": "web", "destination": "NAS", "schedule": "Nightly",
          "error": "Couldn't write to /mnt/nas: No space left on device.", "time": "2026-12-21T03:30:04Z",
          "name": None, "size": 0}


class Opener:
    def __init__(self, failures=()):
        self.requests, self.failures = [], list(failures)

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        if self.failures:
            raise self.failures.pop(0)
        return io.BytesIO(b"ok")


class FakeSmtp:
    sent = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.log = host, port, []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def starttls(self, context=None):
        self.log.append("starttls")

    def login(self, user, password):
        if password != "app-password":
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
        self.log.append(("login", user))

    def send_message(self, message):
        FakeSmtp.sent.append((self.host, self.port, self.log, message))


class CheckTests(unittest.TestCase):
    def test_webhooks(self):
        self.assertEqual(check_webhook(" https://hooks.slack.com/services/T0/B0/xyz "), "https://hooks.slack.com/services/T0/B0/xyz")
        self.assertEqual(check_webhook("http://192.168.1.9:8080/kvm"), "http://192.168.1.9:8080/kvm")
        for url, message in [("http://ntfy.sh/kvm", "Use https://"), ("ftp://x.example.com", "as a URL"),
                             ("https://user:pw@example.com/hook", "as a URL"), ("https://example.com/a\r\nX: y", "as a URL"),
                             ("", "Enter the webhook")]:
            with self.subTest(url=url), self.assertRaisesRegex(AlertError, message):
                check_webhook(url)

    def test_email_settings(self):
        clean = check_email({"host": "smtp.example.com", "user": "me@example.com", "password": "app-password",
                             "sender": "kvm@example.com", "to": "a@example.com; b@example.com"})
        self.assertEqual((clean["port"], clean["security"], clean["to"]), (587, "starttls", ["a@example.com", "b@example.com"]))
        # Saving again without the password keeps it.
        self.assertEqual(check_email({**clean, "password": "", "to": "a@example.com"}, clean)["password"], "app-password")
        base = {"host": "smtp.example.com", "sender": "kvm@example.com", "to": "a@example.com"}
        for change, message in [({"security": "none"}, "need STARTTLS or TLS"), ({"to": "a@example.com\r\nBcc: x@y.z"}, "recipients"),
                                ({"sender": "a@example.com, b@example.com"}, "one sender"), ({"user": "me"}, "password"),
                                ({"host": "-oX"}, "hostname or an IP"), ({"to": ",".join(f"u{i}@example.com" for i in range(6))}, "up to 5")]:
            with self.subTest(change=change), self.assertRaisesRegex(AlertError, message):
                check_email({**base, **change})
        self.assertEqual(check_email({**base, "host": "192.168.1.2", "security": "none"})["port"], 25)

    def test_messages(self):
        subject, text = describe(FAILED)
        self.assertEqual(subject, "[KVM Edge] Backup of web failed")
        self.assertIn("The scheduled backup “Nightly” of web to NAS failed on kvm1", text)
        self.assertIn("No space left on device", text)
        subject, text = describe({**FAILED, "kind": "done", "schedule": None, "size": 3 * 1024 ** 3})
        self.assertEqual(subject, "[KVM Edge] Backed up web")
        self.assertIn("The backup of web to NAS finished on kvm1 at 2026-12-21T03:30:04Z, 3,072 MiB.", text)


class SendTests(unittest.TestCase):
    def test_each_webhook_format(self):
        bodies = {}
        for kind in alerts.FORMATS:
            opener = Opener()
            Alerts(opener=opener).send({"webhook": {"format": kind, "url": "https://hooks.example.com/x"}}, FAILED)
            [request] = opener.requests
            self.assertEqual((request.get_method(), request.full_url), ("POST", "https://hooks.example.com/x"))
            bodies[kind] = (request.data.decode(), dict(request.header_items()))
        self.assertEqual(json.loads(bodies["json"][0])["event"], "backup.failed")
        self.assertEqual(json.loads(bodies["json"][0])["vm"], "web")
        self.assertTrue(json.loads(bodies["slack"][0])["text"].startswith("*[KVM Edge] Backup of web failed*\n"))
        self.assertTrue(json.loads(bodies["discord"][0])["content"].startswith("**[KVM Edge]"))
        text, headers = bodies["ntfy"]
        self.assertTrue(text.startswith("The scheduled backup"))
        self.assertEqual((headers["Title"], headers["Priority"], headers["Tags"]),
                         ("[KVM Edge] Backup of web failed", "high", "warning"))

    def test_failures_are_retried_then_explained(self):
        def refused():
            return urllib.error.HTTPError("https://hooks.example.com/x", 404, "Not Found", {}, io.BytesIO(b"no_service"))
        waits = []
        opener = Opener([urllib.error.URLError("timed out"), refused(), refused()])
        results = Alerts(opener=opener, sleep=waits.append).send(
            {"webhook": {"format": "json", "url": "https://hooks.example.com/x"}}, FAILED)
        self.assertEqual(results, {"webhook": "The webhook answered 404: no_service."})
        self.assertEqual((len(opener.requests), waits), (3, list(alerts.RETRIES)))
        opener = Opener([urllib.error.URLError("timed out")])
        self.assertEqual(Alerts(opener=opener, sleep=waits.append).send(
            {"webhook": {"format": "json", "url": "https://hooks.example.com/x"}}, FAILED), {"webhook": None})

    def test_email(self):
        FakeSmtp.sent = []
        settings = check_email({"host": "smtp.example.com", "user": "me@example.com", "password": "app-password",
                                "sender": "kvm@example.com", "to": "a@example.com, b@example.com"})
        results = Alerts(smtp=FakeSmtp, smtp_ssl=FakeSmtp).send({"email": settings}, FAILED)
        self.assertEqual(results, {"email": None})
        [(host, port, log, message)] = FakeSmtp.sent
        self.assertEqual((host, port, log), ("smtp.example.com", 587, ["starttls", ("login", "me@example.com")]))
        self.assertEqual((message["To"], message["Subject"]), ("a@example.com, b@example.com", "[KVM Edge] Backup of web failed"))
        self.assertIn("No space left on device", message.get_content())
        results = Alerts(smtp=FakeSmtp, smtp_ssl=FakeSmtp, sleep=lambda _: None).send(
            {"email": {**settings, "password": "wrong"}}, FAILED)
        self.assertEqual(results, {"email": "The mail server refused the user name or password."})


if __name__ == "__main__":
    unittest.main()
