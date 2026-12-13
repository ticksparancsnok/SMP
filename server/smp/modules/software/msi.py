# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The ProductCode of an uploaded .msi, read once on the server.

The computers then know it from their config: one asked to remove a package doesn't
download the whole installer just to learn which product to remove (or to find it
isn't there at all).

An .msi is an OLE compound file ([MS-CFB]: a small FAT file system inside one file).
The installer database's tables are streams in its root storage, under compressed
names (two name characters per UTF-16 unit, `_stream_name`). Strings live once in a
string pool (`_StringPool`: per string its length, `_StringData`: the bytes one after
another); table cells refer to them by number. The Property table has two string
columns, Property and Value, stored column after column.

Only what's needed is read (a few sectors, never the whole file), every number in the
file is checked against the file's size, and anything unexpected gives None: the
computers then read the code from the file themselves, as they always did.
"""

from __future__ import annotations

import logging
import re
import struct
from array import array
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

log = logging.getLogger(__name__)

SIGNATURE = bytes.fromhex("d0cf11e0a1b11ae1")
MAXREGSECT = 0xFFFFFFFA
ENDOFCHAIN = 0xFFFFFFFE
NOSTREAM = 0xFFFFFFFF
STREAM, ROOT = 2, 5
MINI_SECTOR = 64
MINI_CUTOFF = 4096
# The tables read here are small; a larger one means something isn't right.
MAX_STREAM = 64 * 1024 * 1024
MAX_DIRECTORY = 16 * 1024 * 1024
GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}")
# The 64 characters a stream name packs, 6 bits each.
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_TABLE = "\u4840"  # marks the stream of a table


class BadFile(Exception):
    """Not a compound file / installer database this reader understands."""


def _stream_name(name: str, table: bool = True) -> str:
    """The name Windows Installer gives a stream in the file: pairs of characters from
    _ALPHABET packed into one unit (0x3800 + first + second * 64), a single one as
    0x4800 + it, anything else as it is; a table's name starts with 0x4840."""
    out = [_TABLE] if table else []
    i = 0
    while i < len(name):
        first = _ALPHABET.find(name[i])
        if first < 0:
            out.append(name[i])
            i += 1
            continue
        second = _ALPHABET.find(name[i + 1]) if i + 1 < len(name) else -1
        if second < 0:
            out.append(chr(0x4800 + first))
            i += 1
        else:
            out.append(chr(0x3800 + first + (second << 6)))
            i += 2
    return "".join(out)


def _uint32s(data: bytes) -> array:
    a = array("I", data)
    if a.itemsize != 4:  # pragma: no cover - every platform we run on has a 4-byte unsigned int
        raise BadFile("no 4-byte integers")
    if array("H", b"\x01\x00")[0] != 1:  # pragma: no cover - big-endian machine
        a.byteswap()
    return a


class CompoundFile:
    """Reads streams of the root storage of an OLE compound file (versions 3 and 4)."""

    def __init__(self, f: BinaryIO, size: int) -> None:
        self.f, self.size = f, size
        header = self._at(0, 512)
        if len(header) < 512 or header[:8] != SIGNATURE:
            raise BadFile("not a compound file")
        major, byte_order, shift, mini_shift = struct.unpack_from("<HHHH", header, 0x1A)
        if byte_order != 0xFFFE or (major, shift) not in ((3, 9), (4, 12)) or mini_shift != 6:
            raise BadFile("unsupported header")
        (num_fat, self.first_dir, _, cutoff, self.first_minifat, num_minifat, first_difat,
         num_difat) = struct.unpack_from("<IIIIIIII", header, 0x2C)
        if cutoff != MINI_CUTOFF:
            raise BadFile("unsupported mini stream cutoff")
        self.v3 = major == 3
        self.ss = 1 << shift
        self.per_sector = self.ss // 4
        # Sectors that start inside the file (the last one may be cut short).
        self.sectors = max(0, (size - 1) // self.ss)  # sector 0 starts after the header's sector
        if num_fat > self.sectors or num_minifat > self.sectors or num_difat > self.sectors:
            raise BadFile("more sectors than the file has")

        # Where the FAT is: 109 sectors named in the header, the rest in a chain of DIFAT sectors.
        difat = list(_uint32s(header[0x4C:0x200]))
        s = first_difat
        for _ in range(num_difat):
            entries = _uint32s(self._sector(s))
            difat.extend(entries[:-1])
            s = entries[-1]
        self.fat_sectors = difat[:num_fat]
        if len(self.fat_sectors) < num_fat or any(not self._valid(x) for x in self.fat_sectors):
            raise BadFile("bad FAT location")
        self._fat_cache: dict[int, array] = {}

        self.minifat = _uint32s(b"".join(self._sector(x) for x in self._chain(self.first_minifat, num_minifat)))
        self.entries = self._directory()
        root = self.entries[0]
        if root[0] != ROOT:
            raise BadFile("no root storage")
        self.root = root
        self._ministream: list[int] | None = None

    # ------------------------------------------------------------------ sectors and chains

    def _at(self, offset: int, length: int) -> bytes:
        self.f.seek(offset)
        return self.f.read(length)

    def _valid(self, s: int) -> bool:
        return s <= MAXREGSECT and s < self.sectors

    def _sector(self, s: int) -> bytes:
        if not self._valid(s):
            raise BadFile(f"sector {s} out of the file")
        return self._at((s + 1) * self.ss, self.ss).ljust(self.ss, b"\0")

    def _next(self, s: int) -> int:
        index, slot = divmod(s, self.per_sector)
        if index >= len(self.fat_sectors):
            raise BadFile("sector not in the FAT")
        if index not in self._fat_cache:
            self._fat_cache[index] = _uint32s(self._sector(self.fat_sectors[index]))
        return self._fat_cache[index][slot]

    def _chain(self, start: int, count: int | None, nxt: Callable[[int], int] | None = None,
               valid: Callable[[int], bool] | None = None) -> list[int]:
        """The first `count` sectors of the chain from `start` (None: up to its end)."""
        nxt, valid = nxt or self._next, valid or self._valid
        out: list[int] = []
        seen: set[int] = set()
        s = start
        while (count is None or len(out) < count) and s != ENDOFCHAIN:
            if not valid(s) or s in seen:
                raise BadFile("broken sector chain")
            seen.add(s)
            out.append(s)
            s = nxt(s)
        if count is not None and len(out) < count:
            raise BadFile("sector chain too short")
        return out

    def _directory(self) -> list[tuple[int, str, int, int, int, int, int]]:
        """(type, name, left, right, child, start, size) per entry."""
        sectors = self._chain(self.first_dir, None)
        if len(sectors) * self.ss > MAX_DIRECTORY:
            raise BadFile("directory too large")
        data = b"".join(self._sector(s) for s in sectors)
        entries = []
        for off in range(0, len(data), 128):
            e = data[off:off + 128]
            name_len, kind = struct.unpack_from("<HB", e, 64)
            left, right, child = struct.unpack_from("<III", e, 68)
            start, size = struct.unpack_from("<IQ", e, 116)
            if self.v3:
                size &= 0xFFFFFFFF  # version 3 files may leave garbage in the high half
            name = e[:max(0, min(name_len, 64) - 2)].decode("utf-16-le", errors="replace")
            entries.append((kind, name, left, right, child, start, size))
        return entries

    # ------------------------------------------------------------------ streams

    def root_streams(self) -> dict[str, tuple[int, int]]:
        """name -> (first sector, size) of each stream directly in the root storage (not in
        a storage inside it, such as an embedded transform)."""
        out: dict[str, tuple[int, int]] = {}
        todo, seen = [self.root[4]], set()
        while todo:
            i = todo.pop()
            if i == NOSTREAM:
                continue
            if i >= len(self.entries) or i in seen:
                raise BadFile("broken directory tree")
            seen.add(i)
            kind, name, left, right, _, start, size = self.entries[i]
            if kind == STREAM:
                out[name] = (start, size)
            todo += (left, right)
        return out

    def read(self, start: int, size: int) -> bytes:
        if size > MAX_STREAM:
            raise BadFile("stream too large")
        if size >= MINI_CUTOFF:
            count = -(-size // self.ss)
            return b"".join(self._sector(s) for s in self._chain(start, count))[:size]
        # A small stream lives in the mini stream (the root entry's data), in 64-byte sectors.
        if self._ministream is None:
            root_size = self.root[6]
            if root_size > self.sectors * self.ss:
                raise BadFile("mini stream larger than the file")
            self._ministream = self._chain(self.root[5], -(-root_size // self.ss))
        ministream = self._ministream
        mini_count = len(ministream) * self.ss // MINI_SECTOR

        def mini_next(m: int) -> int:
            if m >= len(self.minifat):
                raise BadFile("mini sector not in the mini FAT")
            return self.minifat[m]

        out = []
        for m in self._chain(start, -(-size // MINI_SECTOR), mini_next, lambda m: m < mini_count):
            sector, off = divmod(m * MINI_SECTOR, self.ss)
            out.append(self._sector(ministream[sector])[off:off + MINI_SECTOR])
        return b"".join(out)[:size]


def _strings(pool: bytes, data: bytes) -> tuple[list[bytes], int, str]:
    """The string pool: string number -> bytes (0: none), the size of a reference to one
    in a table (2 bytes, or 3 in a database with very many strings) and its encoding."""
    if len(pool) < 4 or len(pool) % 4:
        raise BadFile("bad string pool")
    words = struct.unpack(f"<{len(pool) // 2}H", pool)
    codepage = words[0] | ((words[1] & 0x7FFF) << 16)
    ref_size = 3 if words[1] & 0x8000 else 2
    strings: list[bytes] = [b""]
    offset, i, count = 0, 1, len(words) // 2
    while i < count:
        length, refs = words[i * 2], words[i * 2 + 1]
        if length == 0 and refs == 0:  # an unused number
            strings.append(b"")
            i += 1
            continue
        if length == 0:
            # A string of 64 KB or more takes two entries, and descriptions of where the high half of its
            # length goes differ: rather no code than one read from shifted strings.
            raise BadFile("a string of 64 KB or more")
        i += 1
        if offset + length > len(data):
            raise BadFile("string pool longer than its data")
        strings.append(data[offset:offset + length])
        offset += length
    encoding = "utf-8" if codepage == 65001 else f"cp{codepage}" if codepage else "latin-1"
    return strings, ref_size, encoding


def read_property(f: BinaryIO, size: int, name: str) -> str | None:
    """A property's value from the .msi's Property table (None: not there)."""
    cf = CompoundFile(f, size)
    streams = cf.root_streams()
    found = [streams.get(_stream_name(n)) for n in ("_StringPool", "_StringData", "Property")]
    if None in found:
        raise BadFile("not an installer database")
    pool, data, table = (cf.read(*where) for where in found if where)
    strings, ref_size, encoding = _strings(pool, data)
    row = 2 * ref_size  # two string columns: Property, Value
    if len(table) % row:
        raise BadFile("bad Property table")
    rows = len(table) // row

    def ref(n: int) -> int:
        cell = table[n * ref_size:(n + 1) * ref_size]
        return int.from_bytes(cell, "little")

    def text(n: int) -> str:
        if n >= len(strings):
            raise BadFile("string number out of the pool")
        try:
            return strings[n].decode(encoding, errors="replace")
        except LookupError:  # a code page Python doesn't know: the names we look for are ASCII
            return strings[n].decode("latin-1")

    values = [text(ref(rows + r)) for r in range(rows) if text(ref(r)) == name]
    if len(values) > 1:
        raise BadFile(f"{name} twice")
    return values[0] if values else None


def product_code(path: Path) -> str | None:
    """The .msi's ProductCode ({GUID}), or None if it can't be read for certain."""
    try:
        with path.open("rb") as f:
            code = read_property(f, path.stat().st_size, "ProductCode")
    except Exception as e:  # noqa: BLE001 - whatever the file holds, the upload itself still works
        log.info("software: couldn't read the product code of %s (%s); the computers read it themselves", path.name, e)
        return None
    if code is None or not GUID_RE.fullmatch(code):
        return None
    return code
