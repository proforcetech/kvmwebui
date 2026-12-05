"""Why Caddy hasn't got a certificate for a hostname, from its own log.

Caddy logs one JSON object per line. While it works on a certificate it logs
"obtaining certificate" (or "renewing certificate"), then either success or the
reason Let's Encrypt gave, and how long it waits before trying again. Only the
latest attempt for each name matters: a later success clears it.
"""

from datetime import datetime, timezone
import json
import re
import time


STARTS = {"obtaining certificate", "renewing certificate"}
SUCCESSES = {"certificate obtained successfully", "certificate renewed successfully"}
FAILURES = {"challenge failed", "validating authorization", "could not get certificate from issuer"}
RETRY = "will retry"
RETRY_NAME = re.compile(r"\[([^\]\s]+)\] (?:Obtain|Renew):")
MAX_DETAIL = 240


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def entries(lines):
    """Caddy's certificate log entries, skipping anything else in the journal."""
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and str(entry.get("logger", "")).startswith("tls"):
            yield entry


def failure_text(entry):
    """What went wrong, as the ACME problem type and detail when there is one."""
    problem = entry.get("problem")
    if isinstance(problem, dict):
        return f"{problem.get('type', '')} {problem.get('detail', '')}".strip()
    return str(entry.get("error", "")).strip()


def explain(text, name):
    """Plain words for a failure, saying what to check."""
    if "urn:ietf:params:acme:error" not in text:
        if re.search(r"dial tcp|no such host|i/o timeout|performing request|connection refused", text):
            return ("Caddy couldn't reach Let's Encrypt to ask for a certificate. Check that this host can reach "
                    "the internet over HTTPS.")
        detail = text[:MAX_DETAIL] + ("…" if len(text) > MAX_DETAIL else "")
        return f"Caddy couldn't get a certificate: {detail}"
    if "error:rateLimited" in text:
        return ("Let's Encrypt's rate limit for this name was reached after repeated failures. Fix the cause, "
                "then wait: Caddy tries again on its own once the limit resets, usually within an hour.")
    if "error:caa" in text:
        return f"A CAA record on {name}'s domain doesn't allow Let's Encrypt. Add letsencrypt.org to it, or remove it."
    if "error:rejectedIdentifier" in text:
        return f"Let's Encrypt won't issue a certificate for {name}."
    if "error:dns" in text or "NXDOMAIN" in text or "no valid A records" in text:
        return (f"Let's Encrypt couldn't find {name} in DNS. Create its A record, pointing at your public address, "
                "and wait a few minutes for it to spread.")
    if "error:connection" in text:
        return ("Let's Encrypt couldn't connect to this host from the internet. Check that the hostname's DNS points "
                "at your public address, and that TCP ports 80 and 443 reach this host (forwarded by your router, "
                "if there is one, and open in any firewall).")
    if "error:unauthorized" in text or "error:tls" in text or "error:incorrectResponse" in text:
        return (f"Let's Encrypt reached {name}, but the answer didn't come from this host. Its DNS may point at "
                "another machine, or your router may forward port 80 or 443 somewhere else.")
    detail = text[:MAX_DETAIL] + ("…" if len(text) > MAX_DETAIL else "")
    return f"Let's Encrypt refused the certificate: {detail}"


def reasons(lines, names, clock=time.time):
    """{name: {"at", "message", "retryAt"}} for each name whose latest certificate
    attempt failed. retryAt is when Caddy tries again, or None if it didn't say."""
    wanted = set(names)
    found = {}
    fresh = set()  # Names whose current attempt has a reason already: the first one is the most specific.
    for entry in entries(lines):
        message = entry.get("msg")
        name = entry.get("identifier")
        at = entry.get("ts") if isinstance(entry.get("ts"), (int, float)) else clock()
        if message == RETRY:
            match = RETRY_NAME.search(str(entry.get("error", "")))
            seconds = entry.get("retrying_in")
            if match and match.group(1) in found and isinstance(seconds, (int, float)):
                found[match.group(1)]["retryAt"] = at + seconds
            continue
        if name not in wanted:
            continue
        if message in STARTS:
            fresh.discard(name)
        elif message in SUCCESSES:
            found.pop(name, None)
            fresh.discard(name)
        elif message in FAILURES and name not in fresh:
            text = failure_text(entry)
            if "context canceled" in text:
                continue  # A reload stopped the attempt; the new configuration starts another.
            found[name] = {"at": at, "message": explain(text, name), "retryAt": None}
            fresh.add(name)
    now = clock()
    result = {}
    for name, item in found.items():
        message = item["message"]
        if item["retryAt"] and item["retryAt"] > now:
            minutes = max(1, round((item["retryAt"] - now) / 60))
            message += f" Caddy tries again in about {minutes} minute{'s' if minutes != 1 else ''}."
        result[name] = {"at": stamp(item["at"]), "message": message,
                        "retryAt": stamp(item["retryAt"]) if item["retryAt"] else None}
    return result
