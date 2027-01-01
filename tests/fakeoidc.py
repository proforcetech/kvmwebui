"""An OpenID Connect provider for tests: discovery, keys, and a token endpoint, on 127.0.0.1."""

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from kvmedge import oidc


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def whole(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def probably_prime(n, rounds=24):
    if n < 4:
        return n in (2, 3)
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if probably_prime(candidate):
            return candidate


_KEY = None


def rsa_key():
    """An RSA-2048 key, made once per test run: (n, e, d)."""
    global _KEY
    if _KEY is None:
        e = 65537
        while True:
            p, q = prime(1024), prime(1024)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e and (p * q).bit_length() == 2048:
                break
        _KEY = (p * q, e, pow(e, -1, phi))
    return _KEY


def rs256(data, key):
    n, _, d = key
    size = (n.bit_length() + 7) // 8
    digest, prefix = oidc.DIGEST_INFO["RS256"]
    wanted = prefix + digest(data).digest()
    padded = b"\x00\x01" + b"\xff" * (size - len(wanted) - 3) + b"\x00" + wanted
    return pow(int.from_bytes(padded, "big"), d, n).to_bytes(size, "big")


class Provider:
    """Run with start(); authorize() stands in for the person signing in at the provider."""

    def __init__(self, client_id="kvm-edge", client_secret="shh", alg="RS256"):
        self.client_id, self.client_secret, self.alg = client_id, client_secret, alg
        self.key = rsa_key()
        self.codes = {}  # code -> what was authorized
        self.claims = {}  # extra or replaced claims for the next token
        self.issuer_override = None
        self.person = {"sub": "u-1001", "email": "vera@example.com"}  # Who signs in at /authorize.
        self.requests = []
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                provider.requests.append(("GET", self.path))
                if self.path == "/.well-known/openid-configuration":
                    return self.reply(200, provider.discovery())
                if self.path.startswith("/authorize?"):
                    # The person is signed in already: straight back, as a provider does then.
                    state, code = provider.authorize(self.path, **provider.person)
                    back = provider.codes[code]["redirect"]
                    self.send_response(302)
                    self.send_header("Location", f"{back}?{urllib.parse.urlencode({'state': state, 'code': code})}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return None
                if self.path == "/jwks":
                    n, e, _ = provider.key
                    return self.reply(200, {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
                                                      "n": b64(whole(n)), "e": b64(whole(e))}]})
                return self.reply(404, {"error": "not_found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
                provider.requests.append(("POST", self.path, form, self.headers.get("Authorization")))
                if self.path != "/token":
                    return self.reply(404, {"error": "not_found"})
                return self.reply(*provider.token(form, self.headers.get("Authorization")))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def discovery(self):
        return {"issuer": self.issuer_override or self.issuer, "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token", "jwks_uri": f"{self.issuer}/jwks",
                "token_endpoint_auth_methods_supported": ["client_secret_basic"]}

    def authorize(self, url, sub="u-1001", email="vera@example.com"):
        """The person signs in at the provider: the state and code the browser is sent back with."""
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert query["client_id"] == self.client_id and query["code_challenge_method"] == "S256", query
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"sub": sub, "email": email, "nonce": query["nonce"], "challenge": query["code_challenge"],
                            "redirect": query["redirect_uri"]}
        return query["state"], code

    def token(self, form, authorization):
        expected = "Basic " + base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
        if self.client_secret and authorization != expected:
            return 401, {"error": "invalid_client"}
        grant = self.codes.pop(form.get("code"), None)
        if not grant or form.get("redirect_uri") != grant["redirect"]:
            return 400, {"error": "invalid_grant"}
        if b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest()) != grant["challenge"]:
            return 400, {"error": "invalid_grant", "error_description": "PKCE"}
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": self.client_id, "sub": grant["sub"], "email": grant["email"],
                  "nonce": grant["nonce"], "iat": now, "exp": now + 300, **self.claims}
        return 200, {"access_token": "x", "token_type": "Bearer", "id_token": self.sign(claims)}

    def sign(self, claims, alg=None, kid="k1"):
        alg = alg or self.alg
        header = {"alg": alg, "typ": "JWT", **({"kid": kid} if kid else {})}
        signed = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
        if alg == "RS256":
            signature = rs256(signed.encode(), self.key)
        elif alg == "HS256":
            signature = hmac.new(self.client_secret.encode(), signed.encode(), hashlib.sha256).digest()
        else:
            signature = b""
        return f"{signed}.{b64(signature)}"
