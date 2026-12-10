"""
sxsgen.tlb — Pure-Python MSFT TypeLib (.tlb) Binary Parser & Builder
======================================================================
Parses Microsoft ``MSFT`` binary TypeLibs (extracting TypeLib GUID, version,
TypeInfos, CoClass CLSIDs, and Interface/DispInterface IIDs) without COM APIs.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field
from typing import List, Optional

MSFT_MAGIC = b"MSFT\x02\x00\x01\x00"

TKIND_INTERFACE = 3
TKIND_DISPATCH = 4
TKIND_COCLASS = 5


@dataclass
class TypeEntry:
    kind: int
    name: str
    guid: str


@dataclass
class TypeLibInfo:
    libid: str
    name: str
    major_version: int
    minor_version: int
    coclasses: List[TypeEntry] = field(default_factory=list)
    interfaces: List[TypeEntry] = field(default_factory=list)


def parse_msft_tlb(data: bytes) -> TypeLibInfo:
    """Parse a Microsoft ``MSFT`` binary TypeLib stream."""
    if len(data) < 0x54 or data[:4] != b"MSFT":
        raise ValueError("Invalid TypeLib: missing MSFT signature")
    _magic, _ver, _varfl, _lcid, _lcid2, _vfl2, maj, minv, _sys, nr_ti, _helpid, _helpctx, _nm_off_unused = struct.unpack_from(
        "<8sIIIIHHHHIIII", data, 0
    )
    # Standard MSFT segment directory starts right after fixed header + nr_ti * 4B offset array!
    # Wait: use clean offset calculation matching Wine/ReactOS typelib_msft.h:
    # 0x00 magic1(4)=MSFT, 0x04 magic2(4)=0x00010002, 0x08 varflags(4), 0x0C version(4)=(maj|min<<16),
    # 0x10 flags(4), 0x14 nrtypeinfos(4), ... segment table (15 entries of offset(4)+length(4)+res(4)+hash(4)? -> wait 4 ints = offset, length, res, res2)!
    # Segment index 0=TypeInfo, 3=GuidTab, 4=GuidHash, 5=NameTab!
    nr_typeinfos = struct.unpack_from("<I", data, 0x14)[0]
    ver_packed = struct.unpack_from("<H", data, 0x24)[0]  # maj/min stored in MSFT header or check explicit fields:
    # Actually let's check both Version field (0x24/0x26) AND Segment Directory cleanly:
    ver_maj, ver_min = struct.unpack_from("<HH", data, 0x24)
    lib_guid_idx = struct.unpack_from("<i", data, 0x3C)[0]
    name_idx = struct.unpack_from("<i", data, 0x20)[0]

    seg_dir_off = 0x54 + nr_typeinfos * 4
    segs = []
    for s in range(15):
        soff, slen, _r1, _r2 = struct.unpack_from("<IIII", data, seg_dir_off + s * 16)
        segs.append((soff, slen))

    def read_guid(g_off: int) -> str:
        raw = data[segs[5][0] + g_off: segs[5][0] + g_off + 16] if g_off >= 0 else b"\x00" * 16
        if len(raw) < 16:
            return "{00000000-0000-0000-0000-000000000000}"
        return "{" + str(uuid.UUID(bytes_le=raw)).upper() + "}"

    def read_name(n_off: int) -> str:
        base = segs[7][0]
        if n_off < 0 or base + n_off + 4 > len(data):
            return ""
        # MSFT_NameIntro: 4B hash, 4B next, u8 length + 3B flags/reserved (12 bytes total)
        sz = data[base + n_off + 8]
        return data[base + n_off + 12: base + n_off + 12 + sz].decode("utf-8", "replace")

    libid = read_guid(lib_guid_idx)
    libname = read_name(name_idx) or "Library"

    coclasses: List[TypeEntry] = []
    interfaces: List[TypeEntry] = []
    ti_base = segs[0][0]
    for idx in range(nr_typeinfos):
        to = ti_base + idx * 100
        typekind = struct.unpack_from("<I", data, to)[0] & 0x0F
        t_name_off = struct.unpack_from("<i", data, to + 16)[0]
        t_guid_off = struct.unpack_from("<i", data, to + 56)[0]
        tname = read_name(t_name_off) or f"Type{idx}"
        tguid = read_guid(t_guid_off)
        if typekind == TKIND_COCLASS:
            coclasses.append(TypeEntry(typekind, tname, tguid))
        elif typekind in (TKIND_INTERFACE, TKIND_DISPATCH):
            interfaces.append(TypeEntry(typekind, tname, tguid))

    return TypeLibInfo(libid=libid, name=libname, major_version=ver_maj or 1, minor_version=ver_min, coclasses=coclasses, interfaces=interfaces)


def build_synthetic_tlb(
    libname: str,
    lib_guid: str,
    coclasses: List[tuple[str, str]],
    interfaces: List[tuple[str, str]],
    major: int = 1,
    minor: int = 0,
) -> bytes:
    """Create a valid ``MSFT`` binary TypeLib for testing and automation."""
    # Pack Names segment (seg 7) and GUIDs segment (seg 5) and TypeInfo segment (seg 0)
    names_buf = bytearray()
    def add_name(s: str) -> int:
        off = len(names_buf)
        b = s.encode("utf-8")
        names_buf.extend(struct.pack("<IIB3x", 0, 0xFFFFFFFF, len(b) & 0xFF) + b)
        while len(names_buf) % 4:
            names_buf.append(0)
        return off

    guids_buf = bytearray()
    def add_guid(gstr: str) -> int:
        off = len(guids_buf)
        guids_buf.extend(uuid.UUID(gstr.strip("{}")).bytes_le)
        return off

    lib_name_off = add_name(libname)
    lib_guid_off = add_guid(lib_guid)

    ti_buf = bytearray()
    all_types = [(TKIND_COCLASS, nm, gid) for nm, gid in coclasses] + [(TKIND_INTERFACE, nm, gid) for nm, gid in interfaces]
    for idx, (tk, nm, gid) in enumerate(all_types):
        rec = bytearray(100)
        struct.pack_into("<I", rec, 0, tk)
        struct.pack_into("<i", rec, 16, add_name(nm))
        struct.pack_into("<i", rec, 56, add_guid(gid))
        ti_buf.extend(rec)

    nr_ti = len(all_types)
    seg_dir_off = 0x54 + nr_ti * 4
    data_start = seg_dir_off + 15 * 16

    ti_off = data_start
    guid_off = ti_off + len(ti_buf)
    name_off = guid_off + len(guids_buf)

    buf = bytearray(data_start)
    buf[0:8] = MSFT_MAGIC
    struct.pack_into("<I", buf, 0x14, nr_ti)
    struct.pack_into("<i", buf, 0x20, lib_name_off)
    struct.pack_into("<HH", buf, 0x24, major, minor)
    struct.pack_into("<i", buf, 0x3C, lib_guid_off)
    # Segment 0 = TypeInfo, Segment 5 = GUIDs, Segment 7 = Names
    struct.pack_into("<IIII", buf, seg_dir_off + 0 * 16, ti_off, len(ti_buf), 0xFFFFFFFF, 0)
    struct.pack_into("<IIII", buf, seg_dir_off + 5 * 16, guid_off, len(guids_buf), 0xFFFFFFFF, 0)
    struct.pack_into("<IIII", buf, seg_dir_off + 7 * 16, name_off, len(names_buf), 0xFFFFFFFF, 0)
    return bytes(buf) + bytes(ti_buf) + bytes(guids_buf) + bytes(names_buf)
