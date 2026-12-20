"""A minimal ISO 9660 image writer with Joliet names, for cloud-init seed discs.

cloud-init's NoCloud data source looks for a disc labelled "cidata" holding
`user-data` and `meta-data`. ISO 9660 alone only allows short upper-case names,
so the files are also listed under Joliet, which Linux reads by default and
which keeps names such as `user-data` exactly. Only what a seed needs is
supported: a handful of small files in the root directory.

Layout, in 2048-byte sectors: 0-15 system area (empty), 16 primary volume
descriptor, 17 Joliet supplementary descriptor, 18 terminator, 19-22 the
little- and big-endian path tables for each, 23 and 24 the two root
directories, then the files' data.
"""

import re
import struct
import time

SECTOR = 2048
MAX_FILES = 16
FIRST_FILE = 25


def both16(number):
    return struct.pack("<H", number) + struct.pack(">H", number)


def both32(number):
    return struct.pack("<I", number) + struct.pack(">I", number)


def sectors(size):
    return (size + SECTOR - 1) // SECTOR


def record_time(moment):
    return bytes([moment.tm_year - 1900, moment.tm_mon, moment.tm_mday, moment.tm_hour, moment.tm_min, moment.tm_sec, 0])


def volume_time(moment):
    return time.strftime("%Y%m%d%H%M%S00", moment).encode() + b"\x00"


def record(identifier, extent, size, directory, moment):
    """A directory record. Its length is kept even with a padding byte."""
    pad = b"\x00" if len(identifier) % 2 == 0 else b""
    body = (both32(extent) + both32(size) + record_time(moment) + bytes([2 if directory else 0, 0, 0]) + both16(1)
            + bytes([len(identifier)]) + identifier + pad)
    return bytes([2 + len(body), 0]) + body


def short_name(name, taken):
    """An ISO 9660 level 1 name (8.3, upper case) for a file, unique among `taken`."""
    stem, _, extension = name.upper().partition(".")
    stem = re.sub(r"[^A-Z0-9_]", "_", stem)[:8] or "FILE"
    extension = re.sub(r"[^A-Z0-9_]", "_", extension)[:3]
    candidate, number = stem, 1
    while f"{candidate}.{extension}" in taken:
        number += 1
        candidate = f"{stem[:8 - len(str(number))]}{number}"
    taken.add(f"{candidate}.{extension}")
    return f"{candidate}.{extension};1".encode("ascii")


def path_table(root, little):
    order = "<" if little else ">"
    return bytes([1, 0]) + struct.pack(f"{order}I", root) + struct.pack(f"{order}H", 1) + b"\x00\x00"


def text(value, length, joliet):
    if joliet:
        encoded = value.encode("utf-16-be")[:length - length % 2]
        return (encoded + " ".encode("utf-16-be") * length)[:length - length % 2].ljust(length, b"\x00")
    return value.encode("ascii")[:length].ljust(length, b" ")


def descriptor(kind, label, total, root_record, tables, moment):
    joliet = kind == 2
    block = bytearray(SECTOR)
    block[0] = kind
    block[1:7] = b"CD001\x01"
    block[8:40] = text("", 32, joliet)
    block[40:72] = text(label, 32, joliet)
    block[80:88] = both32(total)
    if joliet:
        block[88:91] = b"%/E"  # UCS-2 level 3
    block[120:124] = both16(1)
    block[124:128] = both16(1)
    block[128:132] = both16(SECTOR)
    block[132:140] = both32(10)
    block[140:144] = struct.pack("<I", tables)
    block[148:152] = struct.pack(">I", tables + 1)
    block[156:190] = root_record
    for start, length in ((190, 128), (318, 128), (446, 128), (702, 37), (739, 37), (776, 37)):
        block[start:start + length] = text("", length, joliet)
    block[574:702] = text("KVM EDGE", 128, joliet)
    block[813:830] = volume_time(moment)
    block[830:847] = volume_time(moment)
    block[847:864] = b"0" * 16 + b"\x00"
    block[864:881] = b"0" * 16 + b"\x00"
    block[881] = 1
    return bytes(block)


def directory(entries, extent, moment):
    """The root directory's single sector: ".", "..", then the entries in identifier order."""
    data = record(b"\x00", extent, SECTOR, True, moment) + record(b"\x01", extent, SECTOR, True, moment)
    for identifier, location, size in sorted(entries):
        data += record(identifier, location, size, False, moment)
    if len(data) > SECTOR:
        raise ValueError("Too many files for one directory sector.")
    return data.ljust(SECTOR, b"\x00")


def build(files, label="cidata", moment=None):
    """The bytes of an ISO image holding `files` ({name: bytes}) in its root directory."""
    if not files or len(files) > MAX_FILES:
        raise ValueError(f"A seed holds between 1 and {MAX_FILES} files.")
    moment = moment or time.gmtime()
    names = sorted(files)
    locations, position = {}, FIRST_FILE
    for name in names:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            raise ValueError(f"{name!r} isn't a simple file name.")
        locations[name] = position
        position += sectors(len(files[name]))
    total = position
    taken = set()
    primary = [(short_name(name, taken), locations[name], len(files[name])) for name in names]
    joliet = [(name.encode("utf-16-be"), locations[name], len(files[name])) for name in names]

    image = bytearray(SECTOR * 16)
    image += descriptor(1, label, total, record(b"\x00", 23, SECTOR, True, moment), 19, moment)
    image += descriptor(2, label, total, record(b"\x00", 24, SECTOR, True, moment), 21, moment)
    image += (bytes([255]) + b"CD001\x01").ljust(SECTOR, b"\x00")
    for root in (23, 24):
        image += path_table(root, True).ljust(SECTOR, b"\x00")
        image += path_table(root, False).ljust(SECTOR, b"\x00")
    image += directory(primary, 23, moment)
    image += directory(joliet, 24, moment)
    for name in names:
        data = files[name]
        image += data + b"\x00" * (sectors(len(data)) * SECTOR - len(data))
    assert len(image) == total * SECTOR
    return bytes(image)
