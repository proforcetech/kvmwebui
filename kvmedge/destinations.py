"""Where backups go, for the root agent: a directory, SFTP, FTP(S), or S3-compatible storage.

Each destination keeps backups as flat files under one directory or prefix, and
offers the same few operations: put a stream, put small bytes, get a stream,
list, delete, and test. Everything streams, so a backup never has to fit in
memory or be written out twice. Only the standard library is used:

- SFTP speaks the protocol (version 3) itself over `ssh -s sftp`, because
  OpenSSH's sftp program won't upload from a pipe. ssh checks the server's key
  against the one the user confirmed, and logs in with a key KVM Edge made.
- FTP uses ftplib, with TLS unless the user turns it off.
- S3 signs requests with Signature Version 4 and uploads in parts, so any size
  works and a failed part is retried on its own.
"""

from datetime import datetime, timezone
import ftplib
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import shutil
import ssl
import struct
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree as ET

from .safehttp import credentialed_opener


class DestinationError(RuntimeError):
    """A destination couldn't be reached or refused something, in words for the UI."""


NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,200}")
HOST = re.compile(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,63}")
REMOTE_DIR = re.compile(r"[A-Za-z0-9_.@+/~-]{0,255}")
BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
PREFIX = re.compile(r"[A-Za-z0-9_.+/-]{0,200}")
REGION = re.compile(r"[a-z0-9-]{1,40}")
ACCESS_KEY = re.compile(r"[A-Za-z0-9+/=._-]{3,128}")
CHUNK = 1024 * 1024
TIMEOUT = 60


def check_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name) or ".." in name:
        raise DestinationError("That isn't a backup's file name.")
    return name


def check_host(host):
    if not isinstance(host, str) or not host.strip():
        raise DestinationError("Enter the server's name or address.")
    host = host.strip().strip("[]")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        if not HOST.fullmatch(host):
            raise DestinationError("Enter the server as a hostname or an IP address, such as backup.example.com.")
        return host.lower()


def check_port(port, default):
    if port in (None, ""):
        return default
    if type(port) is not int or not 1 <= port <= 65535:
        raise DestinationError("Enter a port from 1 to 65535.")
    return port


def check_remote_dir(path):
    path = (path or "").strip() if isinstance(path, (str, type(None))) else None
    if not isinstance(path, str) or not REMOTE_DIR.fullmatch(path) or ".." in path.split("/"):
        raise DestinationError("Enter the directory on the server, such as backups/kvm, or leave it empty.")
    return path.rstrip("/")


class Reader:
    """Wraps a stream: counts bytes, and stops when cancelled."""

    def __init__(self, stream, cancelled=None, progress=None):
        self.stream, self.cancelled, self.progress = stream, cancelled, progress
        self.count = 0

    def read(self, size=CHUNK):
        if self.cancelled is not None and self.cancelled.is_set():
            raise DestinationError("Cancelled.")
        data = self.stream.read(size)
        self.count += len(data)
        if self.progress:
            self.progress(self.count)
        return data


# ---------------------------------------------------------------- a directory


class Directory:
    """A directory on this host: another disk, or a network share mounted here."""

    kind = "local"

    def __init__(self, path):
        self.path = Path(path)

    def where(self):
        return str(self.path)

    def ready(self):
        if not self.path.is_dir():
            raise DestinationError(f"{self.path} doesn't exist or isn't a directory. If it's a share or a disk, "
                                   "check it's mounted.")

    def put(self, name, stream):
        self.ready()
        final = self.path / check_name(name)
        part = self.path / f".{name}.part"
        try:
            with open(part, "wb") as destination:
                shutil.copyfileobj(stream, destination, CHUNK)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(part, final)
        except OSError as error:
            raise DestinationError(f"Couldn't write {final}: {error.strerror or error}.") from error
        finally:
            part.unlink(missing_ok=True)

    def put_bytes(self, name, data):
        self.put(name, _Bytes(data))

    def get(self, name):
        self.ready()
        try:
            return open(self.path / check_name(name), "rb")
        except OSError as error:
            raise DestinationError(f"Couldn't read {name}: {error.strerror or error}.") from error

    def list(self):
        self.ready()
        return sorted(entry.name for entry in os.scandir(self.path) if entry.is_file() and NAME.fullmatch(entry.name))

    def delete(self, name):
        try:
            (self.path / check_name(name)).unlink(missing_ok=True)
        except OSError as error:
            raise DestinationError(f"Couldn't delete {name}: {error.strerror or error}.") from error

    def close(self):
        pass


class _Bytes:
    def __init__(self, data):
        self.data, self.offset = data, 0

    def read(self, size=CHUNK):
        chunk = self.data[self.offset:self.offset + size]
        self.offset += len(chunk)
        return chunk


# ---------------------------------------------------------------- SFTP

SSH_FXP = {"INIT": 1, "VERSION": 2, "OPEN": 3, "CLOSE": 4, "READ": 5, "WRITE": 6, "OPENDIR": 11, "READDIR": 12,
           "REMOVE": 13, "RENAME": 18, "STATUS": 101, "HANDLE": 102, "DATA": 103, "NAME": 104, "ATTRS": 105}
FXF_READ, FXF_WRITE, FXF_CREAT, FXF_TRUNC = 0x01, 0x02, 0x08, 0x10
FX_OK, FX_EOF, FX_NO_SUCH_FILE, FX_PERMISSION_DENIED = 0, 1, 2, 3
WRITE_SIZE = 32 * 1024
IN_FLIGHT = 64


def ssh_options(key, known_hosts, port):
    return ["-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
            "-o", f"UserKnownHostsFile={known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=4", "-p", str(port)]


def scan_host_keys(host, port, run=subprocess.run):
    """The server's public keys with their fingerprints, for the user to confirm."""
    host, port = check_host(host), check_port(port, 22)
    try:
        result = run(["ssh-keyscan", "-T", "10", "-p", str(port), "--", host], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DestinationError(f"Couldn't ask {host} for its keys: {error}.") from error
    keys = []
    for line in result.stdout.splitlines():
        words = line.split()
        if line.startswith("#") or len(words) != 3 or not words[1].startswith(("ssh-", "ecdsa-")):
            continue
        printed = run(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], input=line + "\n", capture_output=True,
                      text=True, timeout=10)
        fingerprint = printed.stdout.split()[1] if printed.returncode == 0 and printed.stdout.split()[1:] else None
        if fingerprint:
            keys.append({"type": words[1], "fingerprint": fingerprint, "line": f"{words[1]} {words[2]}"})
    if not keys:
        raise DestinationError(f"{host} didn't answer on port {port} with an SSH key. Check the address and port.")
    return keys


class Sftp:
    """SFTP version 3 over `ssh -s sftp`, enough to write, read, list, rename and remove files."""

    kind = "sftp"

    def __init__(self, host, port, user, path, key, known_hosts, popen=subprocess.Popen):
        self.host, self.port, self.user, self.path = check_host(host), check_port(port, 22), user, check_remote_dir(path)
        if not isinstance(user, str) or not USER.fullmatch(user):
            raise DestinationError("Enter the user name on the server.")
        self.key, self.known_hosts, self.popen = key, known_hosts, popen
        self.process = None
        self.next_id = 0
        self.lock = threading.Lock()

    def where(self):
        return f"sftp://{self.user}@{self.host}{'' if self.port == 22 else f':{self.port}'}/{self.path}"

    # ---------- the wire

    def connect(self):
        if self.process:
            return
        command = ["ssh", *ssh_options(self.key, self.known_hosts, self.port), "-s", "--",
                   f"{self.user}@{self.host}", "sftp"]
        self.process = self.popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.send(SSH_FXP["INIT"], struct.pack(">I", 3), with_id=False)
            kind, _ = self.receive()
        except DestinationError:
            raise DestinationError(self.ssh_failure()) from None
        if kind != SSH_FXP["VERSION"]:
            raise DestinationError(f"{self.host} didn't answer as an SFTP server.")

    def ssh_failure(self):
        """Why ssh stopped, in words."""
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=30)
            text = self.process.stderr.read().decode(errors="replace")
        except subprocess.TimeoutExpired:
            self.process.kill()
            text = ""
        self.process = None
        if "Host key verification failed" in text or "REMOTE HOST IDENTIFICATION HAS CHANGED" in text:
            return (f"{self.host}'s SSH key isn't the one you confirmed. If the server was reinstalled, edit the "
                    "destination and confirm its new key; otherwise, something may be intercepting the connection.")
        if "Permission denied" in text:
            return (f"{self.host} refused KVM Edge's key for {self.user}. Add the destination's public key to "
                    f"~/.ssh/authorized_keys for {self.user} on the server.")
        last = [line for line in text.strip().splitlines() if line.strip()]
        return f"Couldn't connect to {self.host}: {last[-1] if last else 'the connection closed'}."

    def send(self, kind, payload, with_id=True):
        request = None
        if with_id:
            self.next_id = (self.next_id + 1) & 0xFFFFFFFF
            request = self.next_id
            payload = struct.pack(">I", request) + payload
        try:
            self.process.stdin.write(struct.pack(">IB", len(payload) + 1, kind) + payload)
            self.process.stdin.flush()
        except (OSError, ValueError) as error:
            raise DestinationError("The SFTP connection closed.") from error
        return request

    def exactly(self, count):
        data = b""
        while len(data) < count:
            chunk = self.process.stdout.read(count - len(data))
            if not chunk:
                raise DestinationError("The SFTP connection closed.")
            data += chunk
        return data

    def receive(self):
        length, kind = struct.unpack(">IB", self.exactly(5))
        if length > 1024 * 1024 + 64:
            raise DestinationError("The SFTP server sent more than KVM Edge expects.")
        return kind, self.exactly(length - 1)

    @staticmethod
    def string(value):
        value = value.encode() if isinstance(value, str) else value
        return struct.pack(">I", len(value)) + value

    @staticmethod
    def take_string(data, offset):
        (length,) = struct.unpack_from(">I", data, offset)
        return data[offset + 4:offset + 4 + length], offset + 4 + length

    def reply(self, request):
        kind, data = self.receive()
        (got,) = struct.unpack_from(">I", data)
        if got != request:
            raise DestinationError("The SFTP server answered out of order.")
        return kind, data[4:]

    def status(self, data, what):
        (code,) = struct.unpack_from(">I", data)
        if code == FX_OK:
            return code
        message = self.take_string(data, 4)[0].decode(errors="replace") if len(data) > 8 else ""
        if code == FX_NO_SUCH_FILE:
            raise DestinationError(f"{what}: no such file or directory on {self.host}.")
        if code == FX_PERMISSION_DENIED:
            raise DestinationError(f"{what}: {self.user} isn't allowed to on {self.host}.")
        if code == FX_EOF:
            return code
        raise DestinationError(f"{what}: {message or f'SFTP error {code}'}.")

    def call(self, kind, payload, what):
        kind_back, data = self.reply(self.send(kind, payload))
        if kind_back == SSH_FXP["STATUS"]:
            self.status(data, what)
            return kind_back, b""
        return kind_back, data

    def remote(self, name):
        return f"{self.path}/{name}" if self.path else name

    def open(self, path, flags, what):
        kind, data = self.call(SSH_FXP["OPEN"], self.string(path) + struct.pack(">II", flags, 0), what)
        if kind != SSH_FXP["HANDLE"]:
            raise DestinationError(f"{what}: the server didn't open it.")
        return self.take_string(data, 0)[0]

    def close_handle(self, handle):
        self.call(SSH_FXP["CLOSE"], self.string(handle), "Closing a file")

    # ---------- operations

    def put(self, name, stream):
        with self.lock:
            self.connect()
            part, final = self.remote(f".{check_name(name)}.part"), self.remote(name)
            handle = self.open(part, FXF_WRITE | FXF_CREAT | FXF_TRUNC, f"Couldn't create {part}")
            offset, waiting = 0, []
            try:
                while True:
                    data = stream.read(WRITE_SIZE)
                    if not data:
                        break
                    waiting.append(self.send(SSH_FXP["WRITE"], self.string(handle) + struct.pack(">Q", offset)
                                             + self.string(data)))
                    offset += len(data)
                    while len(waiting) >= IN_FLIGHT:
                        self.written(waiting.pop(0))
                while waiting:
                    self.written(waiting.pop(0))
                self.close_handle(handle)
            except BaseException:
                self.abandon(part)
                raise
            if self.exists(final):
                self.call(SSH_FXP["REMOVE"], self.string(final), "Replacing an older copy")
            self.call(SSH_FXP["RENAME"], self.string(part) + self.string(final), f"Couldn't rename {part}")

    def written(self, request):
        kind, data = self.reply(request)
        if kind != SSH_FXP["STATUS"]:
            raise DestinationError("The SFTP server answered a write strangely.")
        self.status(data, "Couldn't write the backup")

    def abandon(self, part):
        """After a failure part-way through: drop the connection, and try to remove the partial file."""
        if self.process:
            self.process.kill()
            self.process = None
        try:
            self.connect()
            self.call(SSH_FXP["REMOVE"], self.string(part), "Removing a partial upload")
        except (DestinationError, OSError):
            pass

    def exists(self, path):
        try:
            handle = self.open(path, FXF_READ, "Checking")
        except DestinationError:
            return False
        self.close_handle(handle)
        return True

    def put_bytes(self, name, data):
        self.put(name, _Bytes(data))

    def get(self, name):
        """A readable stream of the file. It holds the connection until closed."""
        self.lock.acquire()
        try:
            self.connect()
            handle = self.open(self.remote(check_name(name)), FXF_READ, f"Couldn't open {name}")
        except BaseException:
            self.lock.release()
            raise
        return _SftpFile(self, handle)

    def list(self):
        with self.lock:
            self.connect()
            kind, data = self.call(SSH_FXP["OPENDIR"], self.string(self.path or "."), f"Couldn't list {self.path or 'the home directory'}")
            handle = self.take_string(data, 0)[0]
            names = []
            while True:
                kind, data = self.reply(self.send(SSH_FXP["READDIR"], self.string(handle)))
                if kind == SSH_FXP["STATUS"]:
                    if self.status(data, "Couldn't list files") == FX_EOF:
                        break
                    continue
                (count,) = struct.unpack_from(">I", data)
                offset = 4
                for _ in range(count):
                    filename, offset = self.take_string(data, offset)
                    _, offset = self.take_string(data, offset)  # The long name.
                    offset = self.skip_attributes(data, offset)
                    name = filename.decode(errors="replace")
                    if NAME.fullmatch(name):
                        names.append(name)
            self.close_handle(handle)
            return sorted(names)

    @staticmethod
    def skip_attributes(data, offset):
        (flags,) = struct.unpack_from(">I", data, offset)
        offset += 4
        if flags & 0x1:
            offset += 8  # size
        if flags & 0x2:
            offset += 8  # uid, gid
        if flags & 0x4:
            offset += 4  # permissions
        if flags & 0x8:
            offset += 8  # atime, mtime
        if flags & 0x80000000:
            (count,) = struct.unpack_from(">I", data, offset)
            offset += 4
            for _ in range(count * 2):
                offset = Sftp.take_string(data, offset)[1]
        return offset

    def delete(self, name):
        with self.lock:
            self.connect()
            self.call(SSH_FXP["REMOVE"], self.string(self.remote(check_name(name))), f"Couldn't delete {name}")

    def close(self):
        if self.process:
            try:
                self.process.stdin.close()
                self.process.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                self.process.kill()
            self.process = None


class _SftpFile:
    def __init__(self, sftp, handle):
        self.sftp, self.handle, self.offset, self.done = sftp, handle, 0, False
        self.ahead = []  # (request, offset) sent and not yet read

    def read(self, size=CHUNK):
        if self.done:
            return b""
        while len(self.ahead) < 16:
            request = self.sftp.send(SSH_FXP["READ"], self.sftp.string(self.handle) + struct.pack(">QI", self.offset, WRITE_SIZE))
            self.ahead.append(request)
            self.offset += WRITE_SIZE
        kind, data = self.sftp.reply(self.ahead.pop(0))
        if kind == SSH_FXP["STATUS"]:
            if self.sftp.status(data, "Couldn't read the backup") == FX_EOF:
                self.finish()
                return b""
            return self.read(size)
        chunk = self.sftp.take_string(data, 0)[0]
        if len(chunk) < WRITE_SIZE:
            # A short read means the end; the requests sent after it just say EOF.
            self.finish()
        return chunk

    def finish(self):
        if self.done:
            return
        for request in self.ahead:
            self.sftp.reply(request)
        self.ahead = []
        self.done = True

    def close(self):
        try:
            if self.sftp.process:
                self.finish()
                self.sftp.close_handle(self.handle)
        except DestinationError:
            self.sftp.close()
        finally:
            self.sftp.lock.release()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# ---------------------------------------------------------------- FTP


class Ftp:
    kind = "ftp"

    def __init__(self, host, port, user, password, path, tls=True, verify=True, factory=None):
        self.host, self.port, self.path = check_host(host), check_port(port, 21), check_remote_dir(path)
        if not isinstance(user, str) or not user or len(user) > 128 or any(ch in user for ch in "\r\n"):
            raise DestinationError("Enter the user name on the server.")
        if not isinstance(password, str) or len(password) > 256 or any(ch in password for ch in "\r\n"):
            raise DestinationError("Enter the password.")
        self.user, self.password, self.tls, self.verify = user, password, bool(tls), bool(verify)
        self.factory = factory

    def where(self):
        return f"{'ftps' if self.tls else 'ftp'}://{self.user}@{self.host}{'' if self.port == 21 else f':{self.port}'}/{self.path}"

    def connect(self):
        try:
            if self.factory:
                ftp = self.factory()
            elif self.tls:
                context = ssl.create_default_context()
                if not self.verify:
                    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
                ftp = ftplib.FTP_TLS(context=context, timeout=TIMEOUT)
            else:
                ftp = ftplib.FTP(timeout=TIMEOUT)
            ftp.connect(self.host, self.port)
            ftp.login(self.user, self.password)
            if self.tls and isinstance(ftp, ftplib.FTP_TLS):
                ftp.prot_p()
            if self.path:
                ftp.cwd(self.path)
            return ftp
        except ssl.SSLCertVerificationError as error:
            raise DestinationError(f"{self.host}'s certificate couldn't be verified ({error.verify_message}). If it's "
                                   "your own server with a self-signed certificate, turn off certificate checks.") from error
        except ftplib.error_perm as error:
            raise DestinationError(f"{self.host} refused: {str(error)[4:] or error}.") from error
        except (OSError, ftplib.Error, EOFError) as error:
            raise DestinationError(f"Couldn't connect to {self.host}: {error}.") from error

    def put(self, name, stream):
        ftp = self.connect()
        part = f".{check_name(name)}.part"
        try:
            ftp.storbinary(f"STOR {part}", stream, blocksize=CHUNK)
            try:
                ftp.delete(name)
            except ftplib.error_perm:
                pass
            ftp.rename(part, name)
        except BaseException as error:
            try:
                ftp.delete(part)
            except (OSError, ftplib.Error, EOFError):
                pass
            if isinstance(error, (OSError, ftplib.Error, EOFError)):
                raise DestinationError(f"Couldn't upload to {self.host}: {error}.") from error
            raise
        finally:
            self.quit(ftp)

    def put_bytes(self, name, data):
        self.put(name, _Bytes(data))

    def get(self, name):
        check_name(name)
        ftp = self.connect()
        read_end, write_end = os.pipe()
        failure = []

        def download():
            with os.fdopen(write_end, "wb") as pipe:
                try:
                    ftp.retrbinary(f"RETR {name}", pipe.write, blocksize=CHUNK)
                except (OSError, ftplib.Error, EOFError) as error:
                    failure.append(error)
                finally:
                    self.quit(ftp)

        thread = threading.Thread(target=download, daemon=True)
        thread.start()
        return _ThreadedFile(os.fdopen(read_end, "rb"), thread, failure, f"Couldn't download {name} from {self.host}")

    def list(self):
        ftp = self.connect()
        try:
            return sorted(name.rsplit("/", 1)[-1] for name in ftp.nlst() if NAME.fullmatch(name.rsplit("/", 1)[-1]))
        except ftplib.error_perm as error:
            if str(error).startswith("550"):
                return []  # Some servers answer an empty directory with "no files".
            raise DestinationError(f"Couldn't list files on {self.host}: {error}.") from error
        except (OSError, ftplib.Error, EOFError) as error:
            raise DestinationError(f"Couldn't list files on {self.host}: {error}.") from error
        finally:
            self.quit(ftp)

    def delete(self, name):
        ftp = self.connect()
        try:
            ftp.delete(check_name(name))
        except (OSError, ftplib.Error, EOFError) as error:
            raise DestinationError(f"Couldn't delete {name} on {self.host}: {error}.") from error
        finally:
            self.quit(ftp)

    @staticmethod
    def quit(ftp):
        try:
            ftp.quit()
        except (OSError, ftplib.Error, EOFError):
            ftp.close()

    def close(self):
        pass


class _ThreadedFile:
    """The read end of a pipe a thread fills; reports the thread's failure at the end."""

    def __init__(self, pipe, thread, failure, what):
        self.pipe, self.thread, self.failure, self.what = pipe, thread, failure, what

    def read(self, size=CHUNK):
        data = self.pipe.read(size)
        if not data:
            self.thread.join()
            if self.failure:
                raise DestinationError(f"{self.what}: {self.failure[0]}.")
        return data

    def close(self):
        self.pipe.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# ---------------------------------------------------------------- S3

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MIN_PART = 16 * 1024 * 1024
MAX_PARTS = 10000
S3_NAMESPACE = "{http://s3.amazonaws.com/doc/2006-03-01/}"


def quote(text, safe="~"):
    return urllib.parse.quote(text, safe=safe)


def signature_v4(method, url, headers, payload_hash, access_key, secret_key, region, when):
    """Headers with the Authorization of AWS Signature Version 4 added."""
    parts = urllib.parse.urlsplit(url)
    amz_date = when.strftime("%Y%m%dT%H%M%SZ")
    headers = {**headers, "host": parts.netloc, "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash}
    lowered = {key.lower(): " ".join(str(value).strip().split()) for key, value in headers.items()}
    query = sorted((quote(key), quote(value)) for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    signed = ";".join(sorted(lowered))
    canonical = "\n".join([method, parts.path or "/", "&".join(f"{key}={value}" for key, value in query),
                           "".join(f"{key}:{lowered[key]}\n" for key in sorted(lowered)), signed, payload_hash])
    scope = f"{amz_date[:8]}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = f"AWS4{secret_key}".encode()
    for part in (amz_date[:8], region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, "
                                f"Signature={signature}")
    return headers


def check_endpoint(endpoint):
    """An https:// endpoint, or http:// to a private address, such as MinIO on the LAN."""
    if not isinstance(endpoint, str) or len(endpoint) > 255:
        raise DestinationError("Enter the endpoint, such as https://s3.wasabisys.com.")
    endpoint = endpoint.strip().rstrip("/")
    if "://" not in endpoint:
        endpoint = f"https://{endpoint}"
    parts = urllib.parse.urlsplit(endpoint)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.path or parts.query or parts.username:
        raise DestinationError("Enter the endpoint as an address, such as https://s3.wasabisys.com, without a path.")
    check_host(parts.hostname)
    if parts.scheme == "http":
        try:
            private = not ipaddress.ip_address(parts.hostname).is_global
        except ValueError:
            private = parts.hostname.endswith((".lan", ".local", ".home.arpa", ".internal"))
        if not private:
            raise DestinationError("Use https:// for storage on the internet. http:// is only for storage on your own "
                                   "network, such as MinIO at a private address.")
    return endpoint


class S3:
    kind = "s3"

    def __init__(self, endpoint, region, bucket, prefix, access_key, secret_key, addressing="auto", opener=None,
                 clock=None):
        self.endpoint = check_endpoint(endpoint)
        self.region = (region or "us-east-1").strip() if isinstance(region, (str, type(None))) else None
        if self.region is None or not REGION.fullmatch(self.region):
            raise DestinationError("Enter the region, such as us-east-1.")
        if not isinstance(bucket, str) or not BUCKET.fullmatch(bucket.strip()):
            raise DestinationError("Enter the bucket's name: lowercase letters, numbers, dots and hyphens.")
        self.bucket = bucket.strip()
        self.prefix = (prefix or "").strip().strip("/") if isinstance(prefix, (str, type(None))) else None
        if self.prefix is None or not PREFIX.fullmatch(self.prefix) or ".." in self.prefix.split("/"):
            raise DestinationError("Enter a folder inside the bucket, such as kvm-edge, or leave it empty.")
        if not isinstance(access_key, str) or not ACCESS_KEY.fullmatch(access_key.strip()):
            raise DestinationError("Enter the access key ID.")
        if not isinstance(secret_key, str) or not 8 <= len(secret_key.strip()) <= 256:
            raise DestinationError("Enter the secret access key.")
        self.access_key, self.secret_key = access_key.strip(), secret_key.strip()
        host = urllib.parse.urlsplit(self.endpoint).hostname
        if addressing not in ("auto", "path", "virtual"):
            raise DestinationError("Choose path-style or virtual-hosted addressing.")
        self.virtual = addressing == "virtual" or (addressing == "auto" and host.endswith(".amazonaws.com")
                                                    and "." not in self.bucket)
        self.opener = opener or credentialed_opener()  # Never send the signed request elsewhere.
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def where(self):
        return f"s3://{self.bucket}/{self.prefix}"

    def key(self, name):
        return f"{self.prefix}/{name}" if self.prefix else name

    def url(self, key="", query=""):
        parts = urllib.parse.urlsplit(self.endpoint)
        path = "/" + quote(key, safe="/~") if key else "/"
        if self.virtual:
            base = f"{parts.scheme}://{self.bucket}.{parts.netloc}"
        else:
            base, path = f"{parts.scheme}://{parts.netloc}", f"/{self.bucket}{path if key else '/'}"
        return f"{base}{path}{'?' + query if query else ''}"

    def request(self, method, url, data=b"", headers=None, stream=False, what="S3"):
        body_hash = hashlib.sha256(data).hexdigest() if data else EMPTY_SHA256
        signed = signature_v4(method, url, dict(headers or {}), body_hash, self.access_key, self.secret_key,
                              self.region, self.clock())
        signed.pop("host")
        request = urllib.request.Request(url, data=data if method in ("PUT", "POST") else None, method=method,
                                         headers=signed)
        try:
            response = self.opener.open(request, timeout=TIMEOUT)
        except urllib.error.HTTPError as error:
            with error:
                message = self.explain(error)
            raise DestinationError(f"{what}: {message}") from error
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise DestinationError(f"{what}: couldn't reach {urllib.parse.urlsplit(url).hostname} ({reason}).") from error
        if stream:
            return response
        with response:
            return response.read(16 * 1024 * 1024)

    def explain(self, error):
        try:
            root = ET.fromstring(error.read(65536))
            code, message = root.findtext("Code") or "", root.findtext("Message") or ""
        except (ET.ParseError, OSError):
            code, message = "", ""
        known = {
            "InvalidAccessKeyId": "the access key ID isn't known to this storage.",
            "SignatureDoesNotMatch": "the secret key is wrong, or the region doesn't match the endpoint.",
            "NoSuchBucket": f"there's no bucket called {self.bucket} here.",
            "AccessDenied": "these keys aren't allowed to do that. They need to list, read, write and delete objects.",
            "AuthorizationHeaderMalformed": "the region doesn't match the endpoint.",
            "PermanentRedirect": "the bucket is in another region. Use that region's endpoint.",
        }
        return known.get(code) or (f"{message} ({code})" if message else f"the storage answered {error.code} {error.reason}.")

    def put_bytes(self, name, data):
        self.request("PUT", self.url(self.key(check_name(name))), data, {"content-type": "application/octet-stream"},
                     what=f"Couldn't upload {name}")

    def put(self, name, stream, expected_size=None):
        """A multipart upload, in parts sized so the backup fits in S3's 10,000 parts."""
        key = self.key(check_name(name))
        part_size = max(MIN_PART, -(-int((expected_size or 0) * 1.5) // (MAX_PARTS - 100)))
        first = read_full(stream, part_size)
        if len(first) < part_size:
            self.request("PUT", self.url(key), first, {"content-type": "application/octet-stream"},
                         what=f"Couldn't upload {name}")
            return
        answer = self.request("POST", self.url(key, "uploads="), b"", what=f"Couldn't start uploading {name}")
        upload = ET.fromstring(answer).findtext(f"{S3_NAMESPACE}UploadId") or ET.fromstring(answer).findtext("UploadId")
        if not upload:
            raise DestinationError(f"Couldn't start uploading {name}: the storage didn't give an upload ID.")
        etags, number, data = [], 1, first
        try:
            while data:
                if number > MAX_PARTS:
                    raise DestinationError(f"{name} is too large for S3's limit of {MAX_PARTS} parts.")
                etags.append(self.part(key, upload, number, data, name))
                number += 1
                data = read_full(stream, part_size)
            listing = "".join(f"<Part><PartNumber>{index}</PartNumber><ETag>{etag}</ETag></Part>"
                              for index, etag in enumerate(etags, 1))
            body = f"<CompleteMultipartUpload>{listing}</CompleteMultipartUpload>".encode()
            answer = self.request("POST", self.url(key, f"uploadId={quote(upload)}"), body,
                                  {"content-type": "application/xml"}, what=f"Couldn't finish uploading {name}")
            if b"<Error>" in answer:  # S3 can report a failure inside a 200 answer.
                raise DestinationError(f"Couldn't finish uploading {name}: {answer[:300].decode(errors='replace')}")
        except BaseException:
            try:
                self.request("DELETE", self.url(key, f"uploadId={quote(upload)}"), what="Abandoning the upload")
            except DestinationError:
                pass
            raise

    def part(self, key, upload, number, data, name):
        for attempt in range(3):
            try:
                response = self.request("PUT", self.url(key, f"partNumber={number}&uploadId={quote(upload)}"), data,
                                        what=f"Couldn't upload part {number} of {name}", stream=True)
                with response:
                    etag = response.headers.get("ETag")
                    response.read()
                if not etag:
                    raise DestinationError(f"Couldn't upload part {number} of {name}: no ETag in the answer.")
                return etag
            except DestinationError:
                if attempt == 2:
                    raise
        raise AssertionError("unreachable")

    def get(self, name):
        return self.request("GET", self.url(self.key(check_name(name))), stream=True, what=f"Couldn't download {name}")

    def list(self):
        names, token = [], None
        prefix = f"{self.prefix}/" if self.prefix else ""
        while True:
            query = f"list-type=2&prefix={quote(prefix)}" + (f"&continuation-token={quote(token)}" if token else "")
            root = ET.fromstring(self.request("GET", self.url(query=query), what="Couldn't list backups"))
            find = lambda element, tag: element.findtext(f"{S3_NAMESPACE}{tag}") or element.findtext(tag)  # noqa: E731
            for item in list(root.iter(f"{S3_NAMESPACE}Contents")) + list(root.iter("Contents")):
                name = (find(item, "Key") or "")[len(prefix):]
                if NAME.fullmatch(name):
                    names.append(name)
            if find(root, "IsTruncated") != "true":
                return sorted(names)
            token = find(root, "NextContinuationToken")

    def delete(self, name):
        self.request("DELETE", self.url(self.key(check_name(name))), what=f"Couldn't delete {name}")

    def close(self):
        pass


def read_full(stream, size):
    """Up to size bytes, reading until the stream ends rather than stopping at a short read."""
    chunks, total = [], 0
    while total < size:
        chunk = stream.read(min(CHUNK, size - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)
