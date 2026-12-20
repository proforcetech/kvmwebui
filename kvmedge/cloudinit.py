"""cloud-init settings for a new VM, checked and written as a NoCloud seed disc.

`user-data` is written as JSON after the `#cloud-config` line: JSON is valid
YAML, so nothing a person types can change the document's structure.
"""

import hashlib
import json
import re
import secrets
import uuid

from . import seediso
from .machines import VmError

USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
# Names a cloud image already uses for something else.
RESERVED_USERS = {"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy",
                  "www-data", "backup", "list", "irc", "nobody", "systemd-network", "systemd-resolve", "messagebus",
                  "sshd", "_apt", "syslog", "uuidd", "tcpdump", "polkitd", "libvirt-qemu"}
KEY = re.compile(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com"
                 r"|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}(?: [^\x00-\x1f\x7f]{1,200})?")
MAX_KEYS = 10
MIN_PASSWORD, MAX_PASSWORD = 8, 128
CRYPT_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


class SeedError(VmError):
    pass


def sha512_crypt(password, salt=None, rounds=5000):
    """The `$6$` SHA-512 password hash that /etc/shadow uses (Ulrich Drepper's
    SHA-crypt). Python 3.13 removed the crypt module, so it's written out here."""
    salt = salt or "".join(secrets.choice(CRYPT_ALPHABET) for _ in range(16))
    key, salt_bytes = password.encode(), salt.encode()[:16]

    def repeat(digest, length):
        return (digest * (length // len(digest) + 1))[:length]

    alternate = hashlib.sha512(key + salt_bytes + key).digest()
    first = hashlib.sha512(key + salt_bytes + repeat(alternate, len(key)))
    length = len(key)
    while length:
        first.update(alternate if length & 1 else key)
        length >>= 1
    result = first.digest()
    key_run = repeat(hashlib.sha512(key * len(key)).digest(), len(key))
    salt_run = repeat(hashlib.sha512(salt_bytes * (16 + result[0])).digest(), len(salt_bytes))
    for round_ in range(rounds):
        step = hashlib.sha512(key_run if round_ & 1 else result)
        if round_ % 3:
            step.update(salt_run)
        if round_ % 7:
            step.update(key_run)
        step.update(result if round_ & 1 else key_run)
        result = step.digest()

    order = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48), (28, 49, 7),
             (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
             (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41)]
    encoded = []

    def emit(high, middle, low, count):
        word = (high << 16) | (middle << 8) | low
        for _ in range(count):
            encoded.append(CRYPT_ALPHABET[word & 0x3F])
            word >>= 6

    for a, b, c in order:
        emit(result[a], result[b], result[c], 4)
    emit(0, 0, result[63], 2)
    prefix = f"$6$rounds={rounds}$" if rounds != 5000 else "$6$"
    return f"{prefix}{salt_bytes.decode()}${''.join(encoded)}"


def hostname(name):
    """A host name from a VM's name: lower case letters, digits, and hyphens."""
    text = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", name.lower())).strip("-")[:63].rstrip("-")
    return text or "vm"


def check(user, keys, password):
    """The checked user name, key list, and password (or None). Raises SeedError."""
    if not isinstance(user, str) or not USER.fullmatch(user) or user in RESERVED_USERS:
        raise SeedError("Choose a user name of lower-case letters, digits, hyphens, or underscores, such as admin "
                        "(not root or another system account).")
    if not isinstance(keys, list) or len(keys) > MAX_KEYS or not all(isinstance(key, str) for key in keys):
        raise SeedError(f"Give up to {MAX_KEYS} SSH public keys.")
    keys = [key.strip() for key in keys if key.strip()]
    for key in keys:
        if any(character in key for character in "\r\n") or not KEY.fullmatch(" ".join(key.split())):
            raise SeedError(f"This isn't an SSH public key: {key[:40]}… Paste the contents of a .pub file, "
                            "such as ~/.ssh/id_ed25519.pub.")
    if password is not None:
        if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD \
                or any(ord(character) < 32 for character in password):
            raise SeedError(f"Choose a password of {MIN_PASSWORD} to {MAX_PASSWORD} characters, or leave it empty.")
    if not keys and password is None:
        raise SeedError("Give an SSH key or a password, or you won't be able to sign in to the VM.")
    return user, [" ".join(key.split()) for key in keys], password


def user_data(host, user, keys, password, guest_agent=True):
    account = {"name": user, "groups": ["sudo"], "shell": "/bin/bash", "sudo": "ALL=(ALL) NOPASSWD:ALL",
               "lock_passwd": password is None}
    if keys:
        account["ssh_authorized_keys"] = keys
    if password is not None:
        account["passwd"] = sha512_crypt(password)
    config = {
        "hostname": host,
        "users": [account],
        # Passwords are for the console; over the network, keys only.
        "ssh_pwauth": False,
        "disable_root": True,
    }
    if guest_agent:
        # Lets KVM Edge and libvirt shut the VM down cleanly and see its addresses.
        config["packages"] = ["qemu-guest-agent"]
        config["runcmd"] = [["systemctl", "enable", "--now", "qemu-guest-agent"]]
    return "#cloud-config\n" + json.dumps(config, indent=2) + "\n"


def seed(name, user, keys, password):
    """The bytes of a NoCloud seed ISO for a new VM called `name`."""
    user, keys, password = check(user, keys, password)
    host = hostname(name)
    meta = json.dumps({"instance-id": f"kvm-edge-{uuid.uuid4()}", "local-hostname": host}) + "\n"
    return seediso.build({"meta-data": meta.encode(), "user-data": user_data(host, user, keys, password).encode()})
