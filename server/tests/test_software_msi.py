# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Reading an .msi's ProductCode on the server (smp/modules/software/msi.py).

The .msi files here are built by `msi_file`: a minimal OLE compound file (version 3,
512-byte sectors) holding an installer database's string pool and Property table,
small streams in the mini stream and large ones in sectors of their own, as Windows
Installer writes them."""

import io
import struct
from pathlib import Path

import pytest

from smp.modules.software import msi

CODE = "{23170F69-40C1-2702-2408-000001000000}"
SS = 512
FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def _pool(properties: dict[str, str], extra: list[str], long_refs: bool) -> tuple[bytes, bytes, bytes]:
    """_StringPool, _StringData and the Property table for these properties."""
    strings: list[str] = []
    ids: dict[str, int] = {}

    def ref(s: str) -> int:
        if s not in ids:
            strings.append(s)
            ids[s] = len(strings)
        return ids[s]

    for s in extra:  # strings other tables use, before ours (their numbers shift)
        ref(s)
    rows = [(ref(k), ref(v)) for k, v in properties.items()]
    pool = struct.pack("<HH", 1252, 0x8000 if long_refs else 0)
    pool += b"".join(struct.pack("<HH", len(s.encode("cp1252")), 1) for s in strings)
    data = b"".join(s.encode("cp1252") for s in strings)
    size = 3 if long_refs else 2
    table = b"".join(k.to_bytes(size, "little") for k, _ in rows) + b"".join(v.to_bytes(size, "little") for _, v in rows)
    return pool, data, table


def compound_file(streams: dict[str, bytes], storages: dict[str, dict[str, bytes]] | None = None) -> bytes:
    """An OLE compound file with these streams in its root storage (and in storages inside it)."""
    sectors: list[bytes] = []
    fat: list[int] = []

    def alloc(data: bytes) -> int:
        if not data:
            return END
        start = len(sectors)
        for off in range(0, len(data), SS):
            sectors.append(data[off:off + SS].ljust(SS, b"\0"))
            fat.append(len(sectors))
        fat[-1] = END
        return start

    mini = bytearray()
    minifat: list[int] = []

    def place(data: bytes) -> tuple[int, int]:
        if len(data) >= msi.MINI_CUTOFF:
            return alloc(data), len(data)
        if not data:
            return END, 0
        start = len(mini) // 64
        for off in range(0, len(data), 64):
            mini.extend(data[off:off + 64].ljust(64, b"\0"))
            minifat.append(len(mini) // 64)
        minifat[-1] = END
        return start, len(data)

    # entries: [type, name, left, right, child, start, size]
    entries: list[list] = [[msi.ROOT, "Root Entry", FREE, FREE, FREE, END, 0]]

    def siblings(items: list[tuple[str, int, int, int, int]]) -> int:
        """Entries for (name, type, start, size, child), as a tree: the middle one, the others to its left / right."""
        if not items:
            return FREE
        mid = len(items) // 2
        name, kind, start, size, child = items[mid]
        index = len(entries)
        entries.append([kind, name, FREE, FREE, child, start, size])
        entries[index][2] = siblings(items[:mid])
        entries[index][3] = siblings(items[mid + 1:])
        return index

    items = [(name, msi.STREAM, *place(data), FREE) for name, data in streams.items()]
    for name, inner in (storages or {}).items():
        child = siblings([(n, msi.STREAM, *place(d), FREE) for n, d in inner.items()])
        items.append((name, 1, 0, 0, child))
    entries[0][4] = siblings(items)

    entries[0][5] = alloc(bytes(mini))
    entries[0][6] = len(mini)
    first_minifat = alloc(b"".join(struct.pack("<I", x) for x in minifat))
    directory = b""
    for kind, name, left, right, child, start, size in entries:
        raw = name.encode("utf-16-le")
        directory += (raw.ljust(64, b"\0") + struct.pack("<HBB", len(raw) + 2, kind, 1)
                      + struct.pack("<III", left, right, child) + b"\0" * 36 + struct.pack("<IQ", start, size))
    while len(directory) % SS:
        directory += b"\0" * 64 + struct.pack("<HBB", 0, 0, 0) + struct.pack("<III", FREE, FREE, FREE) + b"\0" * 52
    first_dir = alloc(directory)

    count = 1
    while (len(sectors) + count) > count * (SS // 4):
        count += 1
    fat_at = list(range(len(sectors), len(sectors) + count))
    fat += [FATSECT] * count
    fat += [FREE] * (count * (SS // 4) - len(fat))
    for i in range(count):
        sectors.append(b"".join(struct.pack("<I", x) for x in fat[i * (SS // 4):(i + 1) * (SS // 4)]))

    header = msi.SIGNATURE + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 10
    header += struct.pack("<IIIIIIII", count, first_dir, 0, msi.MINI_CUTOFF, first_minifat,
                          -(-len(minifat) * 4 // SS) if minifat else 0, END, 0)
    header += b"".join(struct.pack("<I", x) for x in (fat_at + [FREE] * (109 - count)))
    assert len(header) == 512
    return header + b"".join(sectors)


def msi_file(properties: dict[str, str] | None = None, *, extra: list[str] | None = None, long_refs: bool = False,
             storages: dict[str, dict[str, bytes]] | None = None, padding: int = 0) -> bytes:
    """An .msi whose Property table holds these properties (default: a ProductCode)."""
    props = {"Manufacturer": "Igor Pavlov", "ProductCode": CODE, "ProductName": "7-Zip", "ProductVersion": "24.08"}
    pool, data, table = _pool(props if properties is None else properties, extra or [], long_refs)
    streams = {
        msi._stream_name("_StringPool"): pool,
        msi._stream_name("_StringData"): data,
        msi._stream_name("Property"): table,
        "\x05SummaryInformation": b"\0" * 300,
    }
    if padding:  # something large, like the cabinet of the files (in sectors of its own)
        streams[msi._stream_name("product.cab", table=False)] = b"MSCF" + b"\0" * padding
    return compound_file(streams, storages)


def read(content: bytes, name: str = "ProductCode") -> str | None:
    return msi.read_property(io.BytesIO(content), len(content), name)


def test_stream_names_are_packed_as_windows_installer_does():
    # as they appear in every .msi (e.g. listed by any compound-file viewer)
    assert msi._stream_name("_StringPool") == "\u4840\u3f3f\u4577\u446c\u3e6a\u44b2\u482f"
    assert msi._stream_name("_StringData") == "\u4840\u3f3f\u4577\u446c\u3b6a\u45e4\u4824"
    # a pair: 0x3800 + first + 64 * second; one left over: 0x4800 + it; other characters as they are
    assert msi._stream_name("a.b", table=False) == "\u47a4\u4825"
    assert msi._stream_name("x y", table=False) == "\u483b \u483c"


def test_reads_the_product_code(tmp_path: Path):
    content = msi_file()
    assert read(content) == CODE
    assert read(content, "ProductVersion") == "24.08"
    assert read(content, "UpgradeCode") is None
    path = tmp_path / "7z.msi"
    path.write_bytes(content)
    assert msi.product_code(path) == CODE


def test_large_streams_long_string_references_and_shifted_numbers():
    # many strings before ours (the table refers to them by number), 3-byte references, a 64 KB cabinet
    content = msi_file(extra=[f"Feature{i}" for i in range(1500)], long_refs=True, padding=64 * 1024)
    assert read(content) == CODE
    # a string pool large enough to leave the mini stream
    assert len(msi_file(extra=[f"x{i:05}" for i in range(2000)])) > 20_000
    assert read(msi_file(extra=[f"x{i:05}" for i in range(2000)])) == CODE


def test_only_the_root_storages_tables_count():
    # an embedded storage (e.g. a transform) with a Property table of its own
    _, _, other_table = _pool({"ProductCode": "{00000000-0000-0000-0000-000000000000}"}, [], False)
    inner = {msi._stream_name("Property"): other_table}
    assert read(msi_file(storages={"#nested": inner})) == CODE
    assert read(msi_file({"ProductName": "x"}, storages={"#nested": inner})) is None


@pytest.mark.parametrize("content", [
    b"",
    msi.SIGNATURE + b"\0" * 600,  # the upload check only looks at the first bytes
    msi_file()[:1024],  # cut short
    msi_file()[:512] + b"\xff" * 4096,
    compound_file({"something": b"else"}),  # a compound file that isn't an installer database (e.g. a .doc)
])
def test_anything_else_gives_no_code(tmp_path: Path, content: bytes):
    path = tmp_path / "x.msi"
    path.write_bytes(content)
    assert msi.product_code(path) is None


def test_a_value_that_isnt_a_product_code_is_not_taken(tmp_path: Path):
    path = tmp_path / "x.msi"
    for value in ("not a guid", "{23170F69-40C1-2702-2408-000001000000} /qn", ""):
        path.write_bytes(msi_file({"ProductCode": value}))
        assert msi.product_code(path) is None, value
    path.write_bytes(msi_file({"ProductName": "no code"}))
    assert msi.product_code(path) is None


def test_broken_chains_give_no_code(tmp_path: Path):
    content = bytearray(msi_file())
    # the directory's first sector points to itself in the FAT: a loop
    first_dir = struct.unpack_from("<I", content, 0x30)[0]
    fat_sector = struct.unpack_from("<I", content, 0x4C)[0]
    struct.pack_into("<I", content, (fat_sector + 1) * SS + first_dir * 4, first_dir)
    path = tmp_path / "x.msi"
    path.write_bytes(bytes(content))
    assert msi.product_code(path) is None
    # a sector far past the end of the file
    content = bytearray(msi_file())
    struct.pack_into("<I", content, 0x30, 10**6)
    path.write_bytes(bytes(content))
    assert msi.product_code(path) is None
