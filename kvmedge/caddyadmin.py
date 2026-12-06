"""Move Caddy's admin API off TCP, onto a socket only Caddy and root can open.

By default Caddy's admin API listens on localhost:2019 with no password, so any
program on the host can replace everything Caddy serves. install.sh runs this to
add "admin unix//run/caddy/admin.sock" to the global options at the top of the
Caddyfile; a systemd drop-in makes /run/caddy private to the caddy user.

    python3 caddyadmin.py check /etc/caddy/Caddyfile
    python3 caddyadmin.py write /etc/caddy/Caddyfile

Each prints one word: "added" (or "needed" for check), "present", "custom" when
the Caddyfile already sets the admin API some other way (left alone), or
"unsure" when the file's layout isn't one this can edit safely (left alone).

Standalone, with no imports from the rest of KVM Edge, so install.sh can run it
with python3 -I.
"""

import os
from pathlib import Path
import re
import sys
import tempfile


SOCKET = "/run/caddy/admin.sock"
ADDRESS = f"unix/{SOCKET}"
COMMENT = "# Caddy's admin API can change everything Caddy serves; only Caddy and root can open this socket."
QUOTED = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`')


def code(line):
    """A line without quoted text or a trailing comment, for counting braces."""
    line = QUOTED.sub('""', line)
    match = re.search(r"(^|\s)#", line)
    return line[:match.start()] if match else line


def secure(text):
    """(status, new text): status is "added", "present", "custom" or "unsure"."""
    lines = text.splitlines(keepends=True)
    first = next((index for index, line in enumerate(lines) if code(line).strip()), None)
    block = f"{{\n\t{COMMENT}\n\tadmin {ADDRESS}\n}}\n\n"
    if first is None or not code(lines[first]).lstrip().startswith("{"):
        return "added", block + text  # No global options yet: add a block at the top.
    if code(lines[first]).strip() != "{" or "<<" in text:
        return "unsure", text
    depth = 1
    for index in range(first + 1, len(lines)):
        line = code(lines[index])
        tokens = line.split()
        if depth == 1 and tokens and tokens[0] == "admin":
            return ("present" if tokens[1:] == [ADDRESS] else "custom"), text
        depth += line.count("{") - line.count("}")
        if depth == 0:
            if code(lines[index]).strip() != "}":
                return "unsure", text
            lines.insert(first + 1, f"\t{COMMENT}\n\tadmin {ADDRESS}\n")
            return "added", "".join(lines)
        if depth < 0:
            break
    return "unsure", text


def write(path, text):
    """Replace a file atomically, keeping its owner and mode."""
    path = Path(path)
    info = path.stat()
    fd, pending = tempfile.mkstemp(dir=path.parent, prefix=".kvm-edge-")
    try:
        with os.fdopen(fd, "w") as destination:
            destination.write(text)
        os.chmod(pending, info.st_mode & 0o7777)
        os.chown(pending, info.st_uid, info.st_gid)
        os.replace(pending, path)
    finally:
        Path(pending).unlink(missing_ok=True)


def main(argv):
    if len(argv) != 3 or argv[1] not in ("check", "write"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    path = Path(argv[2])
    status, text = secure(path.read_text())
    if argv[1] == "write" and status == "added":
        write(path, text)
    print("needed" if argv[1] == "check" and status == "added" else status)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
