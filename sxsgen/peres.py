"""
sxsgen.peres — Pure-Python Windows PE .rsrc Reader (RT_MANIFEST & TYPELIB)
==========================================================================
Reads PE32 / PE32+ Resource Directories to extract embedded ``RT_MANIFEST``
and ``TYPELIB`` blobs from ``.dll`` / ``.ocx`` / ``.exe`` binaries.

Nothing is loaded with ``LoadLibrary``, and every directory entry, name string
and data record is bounds-checked against the real file size, so a truncated or
hostile PE raises a clear error instead of ``struct.error`` / ``IndexError``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

RT_ICON = 3
RT_STRING = 6
RT_GROUP_ICON = 14
RT_VERSION = 16
RT_MANIFEST = 24

RT_NUMERIC_NAMES = {
    RT_ICON: "RT_ICON",
    RT_STRING: "RT_STRING",
    RT_GROUP_ICON: "RT_GROUP_ICON",
    RT_VERSION: "RT_VERSION",
    RT_MANIFEST: "RT_MANIFEST",
}

MAX_DIR_ENTRIES = 4096          # per resource directory
MAX_RESOURCE_BYTES = 64 << 20   # refuse to "extract" a bogus 4 GiB size
MAX_DEPTH = 3                   # type -> name -> language


class PeResourceError(ValueError):
    """Raised when a PE resource directory cannot be parsed."""


@dataclass
class ResourceEntry:
    type_name: str
    name_name: str
    language: int
    size: int
    data_rva: int
    codepage: int
    data: bytes

    @property
    def label(self) -> str:
        return f"{self.type_name}/{self.name_name}/{self.language}"


def _need(data: bytes, off: int, size: int, what: str, path: str) -> None:
    if off < 0 or size < 0 or off + size > len(data):
        raise PeResourceError(
            f"{path}: {what} at 0x{off:X} needs {size} byte(s), file has {len(data)} (truncated PE)"
        )


def _rva_to_off(sections: Sequence[Tuple[int, int, int, int]], rva: int) -> Optional[int]:
    """Map an RVA to a file offset; ``None`` when the range is only zero-filled."""
    for va, vsz, rsz, raw_off in sections:
        if va <= rva < va + max(vsz, rsz):
            delta = rva - va
            if delta >= rsz or raw_off == 0:
                return None
            return raw_off + delta
    return None


def _parse_pe(data: bytes, path: str) -> Tuple[List[Tuple[int, int, int, int]], int, int]:
    if len(data) < 64 or data[:2] != b"MZ":
        raise PeResourceError(f"{path}: not a PE file (missing MZ header)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    _need(data, pe_off, 24, "PE signature", path)
    if data[pe_off: pe_off + 4] != b"PE\x00\x00":
        raise PeResourceError(f"{path}: no PE signature at 0x{pe_off:X}")
    nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    _need(data, opt_off, opt_sz, "optional header", path)
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic not in (0x10B, 0x20B):
        raise PeResourceError(f"{path}: unsupported optional header magic 0x{magic:04X}")
    dd_off = opt_off + (112 if magic == 0x20B else 96)
    if dd_off + 3 * 8 > opt_off + opt_sz:
        raise PeResourceError(f"{path}: optional header has no data directories")
    rsrc_rva, rsrc_sz = struct.unpack_from("<II", data, dd_off + 2 * 8)

    sec_off = opt_off + opt_sz
    sections: List[Tuple[int, int, int, int]] = []
    for i in range(nsec):
        off = sec_off + i * 40
        _need(data, off, 40, f"section header #{i}", path)
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, vsz, rsz, rptr))
    return sections, rsrc_rva, rsrc_sz


def _read_dir(data: bytes, off: int, path: str) -> List[Tuple[int, int]]:
    _need(data, off, 16, "resource directory", path)
    _ch, _ts, _mj, _mn, n_named, n_id = struct.unpack_from("<IIHHHH", data, off)
    total = n_named + n_id
    if total > MAX_DIR_ENTRIES:
        raise PeResourceError(f"{path}: resource directory at 0x{off:X} claims {total} entries")
    out: List[Tuple[int, int]] = []
    for i in range(total):
        ent = off + 16 + i * 8
        _need(data, ent, 8, "resource directory entry", path)
        out.append(struct.unpack_from("<II", data, ent))
    return out


def parse_pe_resource_tree(pe_bytes: bytes, path: str = "<memory>") -> List[ResourceEntry]:
    """Walk the whole ``.rsrc`` tree and return every leaf resource."""
    sections, rsrc_rva, rsrc_sz = _parse_pe(pe_bytes, path)
    if not rsrc_rva or not rsrc_sz:
        return []
    rsrc_base = _rva_to_off(sections, rsrc_rva)
    if rsrc_base is None:
        raise PeResourceError(f"{path}: resource directory RVA 0x{rsrc_rva:X} is not backed by file data")

    def name_of(raw_id: int) -> str:
        if not raw_id & 0x80000000:
            return RT_NUMERIC_NAMES.get(raw_id, f"#{raw_id}")
        pos = rsrc_base + (raw_id & 0x7FFFFFFF)
        _need(pe_bytes, pos, 2, "resource name", path)
        clen = struct.unpack_from("<H", pe_bytes, pos)[0]
        _need(pe_bytes, pos + 2, clen * 2, "resource name string", path)
        return pe_bytes[pos + 2: pos + 2 + clen * 2].decode("utf-16le", "replace")

    entries: List[ResourceEntry] = []

    def walk(dir_off: int, depth: int, type_name: str, name_name: str) -> None:
        if depth > MAX_DEPTH:
            return
        for raw_id, val in _read_dir(pe_bytes, rsrc_base + dir_off, path):
            if val & 0x80000000:
                child = val & 0x7FFFFFFF
                if depth == 0:
                    walk(child, depth + 1, name_of(raw_id), "")
                elif depth == 1:
                    walk(child, depth + 1, type_name, name_of(raw_id))
                else:
                    walk(child, depth + 1, type_name, name_name)
                continue
            leaf = rsrc_base + val
            _need(pe_bytes, leaf, 16, "resource data entry", path)
            data_rva, dsize, codepage, _res = struct.unpack_from("<IIII", pe_bytes, leaf)
            if dsize > MAX_RESOURCE_BYTES:
                raise PeResourceError(f"{path}: resource {type_name}/{name_name} claims {dsize} bytes")
            file_off = _rva_to_off(sections, data_rva)
            if file_off is None:
                continue
            _need(pe_bytes, file_off, dsize, f"resource {type_name}", path)
            entries.append(
                ResourceEntry(
                    type_name=type_name,
                    name_name=name_name,
                    language=raw_id & 0x7FFFFFFF,
                    size=dsize,
                    data_rva=data_rva,
                    codepage=codepage,
                    data=pe_bytes[file_off: file_off + dsize],
                )
            )

    for raw_id, val in _read_dir(pe_bytes, rsrc_base, path):
        if not val & 0x80000000:
            continue
        walk(val & 0x7FFFFFFF, 1, name_of(raw_id), "")
    return entries


def extract_pe_resources(pe_bytes: bytes, path: str = "<memory>") -> Dict[str, List[bytes]]:
    """Return extracted ``RT_MANIFEST`` and ``TYPELIB`` resource payloads."""
    out: Dict[str, List[bytes]] = {"RT_MANIFEST": [], "TYPELIB": []}
    for entry in parse_pe_resource_tree(pe_bytes, path):
        if entry.type_name == "RT_MANIFEST":
            out["RT_MANIFEST"].append(entry.data)
        elif entry.type_name.upper() == "TYPELIB":
            out["TYPELIB"].append(entry.data)
    return out
