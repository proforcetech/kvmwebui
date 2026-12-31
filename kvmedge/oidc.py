"""Sign-in through an OpenID Connect provider (19f): Authentik, Keycloak, Google, Entra ID and others.

The provider stands in for the password only. An owner sets the provider up; each person links their
provider identity to their own KVM Edge account, and an identity that isn't linked to an account is
refused. KVM Edge still asks for its own authenticator code after the provider, so every account keeps
two-factor sign-in, and the role stays the one an owner chose in KVM Edge.

The flow is the authorization code flow with PKCE (RFC 7636), a nonce, and a state that's bound to the
browser by a short-lived cookie. The ID token comes straight from the provider's token endpoint, over
HTTPS, and its signature is checked as well: RS256/384/512 against the provider's published keys, or
HS256 with the client secret. Other algorithms are refused.

The settings, with the client secret, live in oidc.json in the UI's state directory (mode 0600).
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from kvmedge.auth import AuthError

PENDING_SECONDS = 600
MAX_PENDING = 200
MAX_REPLY = 1024 * 1024
TIMEOUT = 10
SKEW = 120
LABEL = re.compile(r"[\w .,'()&+-]{1,40}")
CLIENT_ID = re.compile(r"[\x21-\x7e]{1,200}")
DIGEST_INFO = {  # DER prefixes of DigestInfo, for RSASSA-PKCS1-v1_5 (RFC 8017, section 9.2).
    "RS256": (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
    "RS384": (hashlib.sha384, bytes.fromhex("3041300d060960864801650304020205000430")),
    "RS512": (hashlib.sha512, bytes.fromhex("3051300d060960864801650304020305000440")),
}
MIN_RSA_BITS = 2048


class OidcError(AuthError):
    """code says what happened, for the page to explain: "expired", "browser" or "failed"."""

    def __init__(self, message, field=None, code="failed"):
        super().__init__(message, field)
        self.code = code


def b64decode(text):
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise OidcError("The provider sent a token that isn't well formed.")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def check_url(url, what):
    """An HTTPS URL, or HTTP to this host itself (for a provider on the same machine). OidcError otherwise."""
    if not isinstance(url, str) or len(url) > 2000:
        raise OidcError(f"The {what} isn't a URL.", "issuer")
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if parts.scheme != "https" and not (parts.scheme == "http" and loopback):
        raise OidcError(f"The {what} must use https://.", "issuer")
    if not host or parts.username or parts.password or parts.fragment:
        raise OidcError(f"The {what} isn't a URL KVM Edge can use.", "issuer")
    return url


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, data=None, headers=None):
    """JSON from the provider: GET, or POST of a form when data is given. OidcError on any failure."""
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    request = urllib.request.Request(url, data=body, headers={"Accept": "application/json", **(headers or {})})
    if body is not None:
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    opener = urllib.request.build_opener(NoRedirects)
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            raw = response.read(MAX_REPLY + 1)
    except urllib.error.HTTPError as error:
        with error:
            detail = error.read(MAX_REPLY)
        try:
            reason = json.loads(detail).get("error_description") or json.loads(detail).get("error")
        except (ValueError, AttributeError):
            reason = None
        raise OidcError(f"The provider answered {error.code}{f': {reason}' if isinstance(reason, str) else ''}.") from None
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise OidcError(f"KVM Edge couldn't reach the provider: {getattr(error, 'reason', error)}.") from None
    if len(raw) > MAX_REPLY:
        raise OidcError("The provider's answer is too large.")
    try:
        found = json.loads(raw)
    except ValueError:
        raise OidcError("The provider's answer isn't JSON.") from None
    if not isinstance(found, dict):
        raise OidcError("The provider's answer isn't what OpenID Connect describes.")
    return found


def rsa_verify(key, alg, signed, signature):
    """Whether signature is an RSASSA-PKCS1-v1_5 signature of signed by the JWK key."""
    try:
        n = int.from_bytes(b64decode(key["n"]), "big")
        e = int.from_bytes(b64decode(key["e"]), "big")
    except (KeyError, TypeError, OidcError):
        return False
    if n.bit_length() < MIN_RSA_BITS or e < 3:
        return False
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    digest, prefix = DIGEST_INFO[alg]
    wanted = prefix + digest(signed).digest()
    padded = b"\x00\x01" + b"\xff" * (size - len(wanted) - 3) + b"\x00" + wanted
    value = int.from_bytes(signature, "big")
    if value >= n:
        return False
    return hmac.compare_digest(pow(value, e, n).to_bytes(size, "big"), padded)


class Oidc:
    def __init__(self, path, clock=time.time, fetch=fetch):
        self.path = Path(path)
        self.clock = clock
        self.fetch = fetch
        self.lock = threading.RLock()
        self.pending = {}  # state -> {nonce, verifier, purpose, username, binding, redirect, created}
        self.keys = None  # The provider's published keys, as last fetched.

    # ---------- settings

    def load(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return None
        return data if isinstance(data, dict) and data.get("issuer") else None

    def write(self, data):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, pending = tempfile.mkstemp(dir=self.path.parent, prefix=".oidc-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as destination:
                json.dump(data, destination, indent=2)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(pending, self.path)
        finally:
            Path(pending).unlink(missing_ok=True)

    def public(self):
        """The settings without the client secret, or None."""
        data = self.load()
        if not data:
            return None
        return {"issuer": data["issuer"], "clientId": data["clientId"], "label": data["label"],
                "hasSecret": bool(data.get("clientSecret")), "checked": data.get("checked")}

    def label(self):
        data = self.load()
        return data["label"] if data else None

    def save(self, issuer, client_id, client_secret, label):
        """Check the provider's discovery document and keep the settings. client_secret None keeps the one
        saved for the same client; "" means a public client, with PKCE only."""
        if isinstance(issuer, str):
            issuer = issuer.strip().rstrip("/")
        check_url(issuer, "issuer URL")
        if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id.strip()):
            raise OidcError("Enter the client ID the provider gave KVM Edge.", "clientId")
        client_id = client_id.strip()
        label = label.strip() if isinstance(label, str) and label.strip() else "your sign-in provider"
        if not LABEL.fullmatch(label):
            raise OidcError("Name the provider with up to 40 letters, numbers and spaces.", "label")
        with self.lock:
            before = self.load() or {}
            if client_secret is None:
                same = before.get("issuer") == issuer and before.get("clientId") == client_id
                client_secret = before.get("clientSecret", "") if same else ""
            if not isinstance(client_secret, str) or len(client_secret) > 500:
                raise OidcError("The client secret is too long.", "clientSecret")
            found = self.fetch(f"{issuer}/.well-known/openid-configuration")
            if found.get("issuer") != issuer:
                raise OidcError(f"The provider says its issuer is {found.get('issuer')!r}, not {issuer!r}. Enter that.",
                                "issuer")
            endpoints = {}
            for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                endpoints[key] = check_url(found.get(key), key.replace("_", " "))
            methods = found.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
            self.write({"issuer": issuer, "clientId": client_id, "clientSecret": client_secret, "label": label,
                        "endpoints": endpoints, "authMethods": [item for item in methods if isinstance(item, str)],
                        "checked": int(self.clock())})
            self.keys = None
            return self.public()

    def remove(self):
        with self.lock:
            self.path.unlink(missing_ok=True)
            self.pending.clear()
            self.keys = None

    # ---------- the flow

    def start(self, purpose, redirect, username=None):
        """Where to send the browser, and the binding to set in its cookie: (url, binding)."""
        data = self.load()
        if not data:
            raise OidcError("Sign-in through a provider isn't set up.")
        now = self.clock()
        with self.lock:
            self.pending = {key: item for key, item in self.pending.items() if now - item["created"] < PENDING_SECONDS}
            if len(self.pending) >= MAX_PENDING:
                raise OidcError("Too many sign-ins are under way. Try again in a few minutes.")
            state, nonce, verifier, binding = (secrets.token_urlsafe(32) for _ in range(4))
            self.pending[state] = {"nonce": nonce, "verifier": verifier, "purpose": purpose, "username": username,
                                   "binding": hashlib.sha256(binding.encode()).hexdigest(), "redirect": redirect,
                                   "created": now, "issuer": data["issuer"]}
        query = urllib.parse.urlencode({
            "response_type": "code", "client_id": data["clientId"], "redirect_uri": redirect, "scope": "openid profile email",
            "state": state, "nonce": nonce, "code_challenge": b64encode(hashlib.sha256(verifier.encode()).digest()),
            "code_challenge_method": "S256"})
        endpoint = data["endpoints"]["authorization_endpoint"]
        return f"{endpoint}{'&' if '?' in endpoint else '?'}{query}", binding

    def finish(self, state, binding, code):
        """The provider sent the browser back: check it, and return {purpose, username, issuer, subject, display}."""
        with self.lock:
            pending = self.pending.pop(state, None) if isinstance(state, str) else None
        if not pending or self.clock() - pending["created"] >= PENDING_SECONDS:
            raise OidcError("That sign-in took too long or was already used. Start again.", code="expired")
        if not isinstance(binding, str) or not hmac.compare_digest(pending["binding"],
                                                                   hashlib.sha256(binding.encode()).hexdigest()):
            raise OidcError("That sign-in was started in another browser. Start again here.", code="browser")
        data = self.load()
        if not data or data["issuer"] != pending["issuer"]:
            raise OidcError("The sign-in provider changed meanwhile. Start again.")
        if not isinstance(code, str) or not 0 < len(code) <= 2000:
            raise OidcError("The provider didn't send a code.")
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": pending["redirect"],
                "client_id": data["clientId"], "code_verifier": pending["verifier"]}
        headers = {}
        if data.get("clientSecret"):
            if "client_secret_basic" in data["authMethods"] or "client_secret_post" not in data["authMethods"]:
                pair = f"{urllib.parse.quote(data['clientId'], safe='')}:{urllib.parse.quote(data['clientSecret'], safe='')}"
                headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
            else:
                form["client_secret"] = data["clientSecret"]
        reply = self.fetch(data["endpoints"]["token_endpoint"], form, headers)
        claims = self.check_id_token(reply.get("id_token"), data, pending["nonce"])
        display = next((claims[key] for key in ("email", "preferred_username", "name")
                        if isinstance(claims.get(key), str) and claims[key]), claims["sub"])
        return {"purpose": pending["purpose"], "username": pending["username"], "issuer": claims["iss"],
                "subject": claims["sub"], "display": display[:120]}

    def provider_keys(self, data, refresh=False):
        with self.lock:
            if self.keys is None or refresh:
                found = self.fetch(data["endpoints"]["jwks_uri"]).get("keys")
                self.keys = [key for key in found if isinstance(key, dict)] if isinstance(found, list) else []
            return self.keys

    def check_signature(self, header, signed, signature, data):
        alg = header.get("alg")
        if alg == "HS256":
            secret = data.get("clientSecret") or ""
            return bool(secret) and hmac.compare_digest(hmac.new(secret.encode(), signed, hashlib.sha256).digest(), signature)
        if alg not in DIGEST_INFO:
            raise OidcError(f"The provider signs with {alg!r}. Choose RS256 for KVM Edge's client in the provider.")
        kid = header.get("kid")
        for refresh in (False, True):  # A key KVM Edge hasn't seen may be a new one: fetch them again, once.
            keys = [key for key in self.provider_keys(data, refresh) if key.get("kty") == "RSA"
                    and key.get("use", "sig") == "sig" and (kid is None or key.get("kid") == kid)]
            if any(rsa_verify(key, alg, signed, signature) for key in keys):
                return True
            if keys:
                return False
        return False

    def check_id_token(self, token, data, nonce):
        if not isinstance(token, str) or token.count(".") != 2 or len(token) > 16384:
            raise OidcError("The provider didn't send an ID token.")
        head, body, tail = token.split(".")
        try:
            header, claims = json.loads(b64decode(head)), json.loads(b64decode(body))
        except ValueError:
            raise OidcError("The provider sent a token that isn't well formed.") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise OidcError("The provider sent a token that isn't well formed.")
        if not self.check_signature(header, f"{head}.{body}".encode(), b64decode(tail), data):
            raise OidcError("The ID token's signature doesn't match the provider's keys.")
        now = self.clock()
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        checks = [
            (claims.get("iss") == data["issuer"], "it's from another issuer"),
            (data["clientId"] in audiences, "it's for another client"),
            (len(audiences) == 1 or claims.get("azp") == data["clientId"], "it's for another client"),
            (isinstance(claims.get("exp"), (int, float)) and now < claims["exp"] + SKEW, "it has expired"),
            (not isinstance(claims.get("iat"), (int, float)) or claims["iat"] <= now + SKEW, "it's from the future"),
            (isinstance(claims.get("nonce"), str) and hmac.compare_digest(claims["nonce"], nonce), "it's for another sign-in"),
            (isinstance(claims.get("sub"), str) and 0 < len(claims["sub"]) <= 255, "it names no one"),
        ]
        for passed, why in checks:
            if not passed:
                raise OidcError(f"The provider's ID token can't be used: {why}.")
        return claims
