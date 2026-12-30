"""Telling someone when a backup fails, or the host needs them: a webhook, an email, or both.

Webhooks speak plain JSON, or the formats Slack (and Mattermost), Discord, and
ntfy expect. Email goes through an SMTP server with STARTTLS or TLS. A webhook's
URL often holds its secret (Slack's do), so it's kept like a password: the agent
stores it, and the UI only sees its host.
"""

from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import hashlib
import hmac
import ipaddress
import json
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import destinations
from .safehttp import no_downgrade_opener


FORMATS = {"json": "JSON", "slack": "Slack or Mattermost", "discord": "Discord", "ntfy": "ntfy"}
SECURITY = {"starttls": 587, "tls": 465, "none": 25}
ADDRESS = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
MAX_RECIPIENTS = 5
MAX_ITEMS = 20  # Alerts in one message.
TIMEOUT = 20
RETRIES = (5, 30)  # Seconds to wait before trying again.


class AlertError(RuntimeError):
    """Something to tell the user about alerts."""


def private(host):
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return host.endswith((".lan", ".local", ".home.arpa", ".internal"))


def check_webhook(url):
    if not isinstance(url, str) or not url.strip() or len(url) > 1024:
        raise AlertError("Enter the webhook's URL.")
    url = url.strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or any(c in url for c in " \r\n"):
        raise AlertError("Enter the webhook as a URL, such as https://hooks.slack.com/services/…")
    try:
        destinations.check_host(parts.hostname)
    except destinations.DestinationError as error:
        raise AlertError(str(error)) from error
    if parts.scheme == "http" and not private(parts.hostname):
        raise AlertError("Use https:// for a webhook on the internet. http:// is only for your own network.")
    return url


def signature(secret, timestamp, body):
    """What X-KVM-Edge-Signature carries: an HMAC-SHA256 of "TIMESTAMP." and the body, keyed with the secret."""
    return "sha256=" + hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def check_addresses(value, what):
    items = [item.strip() for item in (value or "").replace(";", ",").split(",") if item.strip()] \
        if isinstance(value, str) else None
    if not items or len(items) > MAX_RECIPIENTS or not all(ADDRESS.fullmatch(item) for item in items):
        raise AlertError(f"Enter {what} as email addresses, such as admin@example.com, up to {MAX_RECIPIENTS}.")
    return items


def check_email(entry, existing=None):
    if not isinstance(entry, dict):
        raise AlertError("Send the email settings.")
    security = entry.get("security") or "starttls"
    if not isinstance(security, str) or security not in SECURITY:
        raise AlertError("Choose STARTTLS, TLS, or no encryption.")
    try:
        host = destinations.check_host(entry.get("host"))
        port = destinations.check_port(entry.get("port"), SECURITY[security])
    except destinations.DestinationError as error:
        raise AlertError(str(error)) from error
    if security == "none" and not private(host):
        raise AlertError("Mail servers on the internet need STARTTLS or TLS, or the password crosses it readable.")
    user = entry.get("user") or ""
    if not isinstance(user, str) or len(user) > 128 or any(c in user for c in "\r\n"):
        raise AlertError("Enter the user name for the mail server, or leave it empty.")
    password = entry.get("password") or (existing or {}).get("password") or ""
    if not isinstance(password, str) or len(password) > 256:
        raise AlertError("The password is too long.")
    if user and not password:
        raise AlertError("Enter the password for the mail server.")
    sender = check_addresses(entry.get("sender"), "the sender")
    if len(sender) != 1:
        raise AlertError("Enter one sender address.")
    return {"host": host, "port": port, "security": security, "user": user, "password": password,
            "sender": sender[0], "to": check_addresses(entry.get("to"), "the recipients")}


def check_items(items):
    """Alerts for one message, from the web UI: [{"state": "firing"|"resolved", "title", "detail", "since"}]."""
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        raise AlertError(f"Send from 1 to {MAX_ITEMS} alerts.")
    clean = []
    for item in items:
        if not isinstance(item, dict) or item.get("state") not in ("firing", "resolved"):
            raise AlertError("Each alert is firing or resolved.")
        title, detail, since = item.get("title"), item.get("detail") or "", item.get("since")
        if not isinstance(title, str) or not title.strip() or len(title) > 300 or not isinstance(detail, str) \
                or len(detail) > 2000 or not (since is None or (isinstance(since, str) and len(since) <= 40)):
            raise AlertError("Each alert needs a title of up to 300 characters, and a detail of up to 2000.")
        clean.append({"state": item["state"], "title": " ".join(title.split()), "detail": detail.strip(),
                      "since": since})
    return clean


def urgent(event):
    return event["kind"] == "failed" or (event["kind"] == "alerts" and
                                         any(item["state"] == "firing" for item in event["items"]))


def describe(event):
    """(subject, text) for an event: {"kind": "failed"|"done"|"test", "vm", "destination", ...}, or
    {"kind": "alerts", "items": [...]} (check_items)."""
    host = event.get("host") or "this host"
    if event["kind"] == "test":
        return (f"[KVM Edge] Test alert from {host}",
                f"This is a test alert from KVM Edge on {host}. Alerts will arrive like this.")
    if event["kind"] == "alerts":
        items = event["items"]
        firing = [item for item in items if item["state"] == "firing"]
        if len(items) == 1:
            subject = f"[KVM Edge] {'' if firing else 'Resolved: '}{items[0]['title']} on {host}"
        else:
            parts = [f"{len(firing)} alert{'' if len(firing) == 1 else 's'}" if firing else "",
                     f"{len(items) - len(firing)} resolved" if len(firing) < len(items) else ""]
            subject = f"[KVM Edge] {' and '.join(part for part in parts if part)} on {host}"
        lines = [f"{'FIRING' if item['state'] == 'firing' else 'RESOLVED'}: {item['title']}"
                 + (f"\n{item['detail']}" if item["detail"] and item["state"] == "firing" else "")
                 + (f"\nSince {item['since']}." if item.get("since") else "") for item in items]
        return subject, "\n\n".join(lines) + f"\n\nFrom KVM Edge on {host}. Alerts are on its Alerts page."
    what = f"The {'scheduled backup “' + event['schedule'] + '”' if event.get('schedule') else 'backup'} of {event['vm']}" \
           f" to {event['destination']}"
    if event["kind"] == "failed":
        return (f"[KVM Edge] Backup of {event['vm']} failed",
                f"{what} failed on {host} at {event['time']}.\n\n{event.get('error') or 'No reason was given.'}\n\n"
                "Its history is on the Backups page.")
    size = event.get("size")
    return (f"[KVM Edge] Backed up {event['vm']}",
            f"{what} finished on {host} at {event['time']}" + (f", {size / 1024 ** 2:,.0f} MiB." if size else "."))


class Alerts:
    def __init__(self, opener=None, smtp=smtplib.SMTP, smtp_ssl=smtplib.SMTP_SSL, sleep=time.sleep, clock=time.time):
        self.opener = opener or no_downgrade_opener().open
        self.smtp, self.smtp_ssl, self.sleep, self.clock = smtp, smtp_ssl, sleep, clock

    def send(self, settings, event, retries=RETRIES):
        """Send to every channel set up; returns {channel: None or the error}."""
        results = {}
        for channel, send in (("webhook", self.webhook), ("email", self.email)):
            if not settings.get(channel):
                continue
            for wait in (*retries, None):
                try:
                    send(settings[channel], event)
                    results[channel] = None
                    break
                except AlertError as error:
                    results[channel] = str(error)
                    if wait is None:
                        break
                    self.sleep(wait)
        return results

    def webhook(self, settings, event):
        subject, text = describe(event)
        kind = settings.get("format", "json")
        headers = {"User-Agent": "KVM-Edge", "Content-Type": "application/json"}
        if kind == "slack":
            body = json.dumps({"text": f"*{subject}*\n{text}"})
        elif kind == "discord":
            body = json.dumps({"content": f"**{subject}**\n{text}"[:2000]})
        elif kind == "ntfy":
            body = text
            headers.update({"Content-Type": "text/plain; charset=utf-8", "Title": subject.encode("ascii", "replace").decode(),
                            "Priority": "high" if urgent(event) else "default",
                            "Tags": "warning" if urgent(event) else
                            "white_check_mark" if event["kind"] == "alerts" else "floppy_disk"})
        elif event["kind"] == "alerts":
            body = json.dumps({"event": "alerts", "subject": subject, "text": text, "host": event.get("host"),
                               "alerts": event["items"]})
        else:
            body = json.dumps({"event": f"backup.{event['kind']}", "subject": subject, "text": text,
                               **{key: event.get(key) for key in ("host", "vm", "destination", "schedule", "error", "time",
                                                                  "name", "size")}})
        data = body.encode()
        if settings.get("secret"):
            # The receiver checks the signature with the same secret, and that the time is recent.
            stamp = str(int(self.clock()))
            headers.update({"X-KVM-Edge-Timestamp": stamp, "X-KVM-Edge-Signature": signature(settings["secret"], stamp, data)})
        request = urllib.request.Request(settings["url"], data=data, headers=headers, method="POST")
        try:
            with self.opener(request, timeout=TIMEOUT) as response:
                response.read(4096)
        except urllib.error.HTTPError as error:
            detail = error.read(300).decode(errors="replace").strip()
            error.close()
            raise AlertError(f"The webhook answered {error.code}{': ' + detail if detail else ''}.") from error
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise AlertError(f"Couldn't reach the webhook: {reason}.") from error

    def email(self, settings, event):
        subject, text = describe(event)
        message = EmailMessage()
        message["Subject"], message["From"], message["To"] = subject, settings["sender"], ", ".join(settings["to"])
        message["Date"], message["Message-ID"] = formatdate(localtime=True), make_msgid(domain="kvm-edge.invalid")
        message.set_content(text)
        context = ssl.create_default_context()
        try:
            if settings["security"] == "tls":
                server = self.smtp_ssl(settings["host"], settings["port"], timeout=TIMEOUT, context=context)
            else:
                server = self.smtp(settings["host"], settings["port"], timeout=TIMEOUT)
            with server:
                if settings["security"] == "starttls":
                    server.starttls(context=context)
                if settings["user"]:
                    server.login(settings["user"], settings["password"])
                server.send_message(message)
        except smtplib.SMTPAuthenticationError as error:
            raise AlertError("The mail server refused the user name or password.") from error
        except smtplib.SMTPNotSupportedError as error:
            raise AlertError("The mail server doesn't offer STARTTLS. Try TLS, usually on port 465.") from error
        except (smtplib.SMTPException, ssl.SSLError, OSError) as error:
            raise AlertError(f"Couldn't send the email: {error}.") from error
