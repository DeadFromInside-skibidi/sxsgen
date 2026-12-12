"""
sxsgen.tlb — Pure-Python MSFT TypeLib (.tlb) Binary Parser & Builder
======================================================================
Parses Microsoft ``MSFT`` binary TypeLibs (extracting TypeLib GUID, version,
TypeInfos, CoClass CLSIDs, and Interface/DispInterface IIDs) without COM APIs.

Field offsets come from ``MSFT_Header`` / ``MSFT_TypeInfoBase`` / ``MSFT_SegDir``
in Wine's ``dlls/oleaut32/typelib.h`` (which mirrors the layout Microsoft's
``ICreateTypeLib2`` writes). They are *not* guesses: the header is 0x54 bytes,
followed by one ``i32`` offset per TypeInfo, then the 15-entry segment
directory. ``varflags & 0x0100`` (``HELPDLLFLAG``) inserts a 4-byte field
before the offset table, which is easy to miss and shifts everything.

Both container shapes are supported:

* a raw ``MSFT`` stream (``data[:4] == b"MSFT"``);
* a PE file whose ``TYPELIB`` resource holds the stream (e.g. the
  ``stdole2.tlb`` that ships in ``System32`` is a PE, not a raw stream).

``SLTG`` typelibs (written by the older ``ICreateTypeLib``) are detected and
reported clearly instead of failing with a confusing "missing signature".
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

MSFT_MAGIC = b"MSFT"
SLTG_MAGIC = b"SLTG"
MSFT_HEADER_SIZE = 0x54
SEG_DIR_ENTRIES = 15
SEG_GUID = 5
SEG_NAME = 7
SEG_TYPEINFO = 0
TYPEINFO_SIZE = 0x64

# MSFT_Header field offsets (Wine dlls/oleaut32/typelib.h, tagMSFT_Header)
HDR_MAGIC2 = 0x04
HDR_POSGUID = 0x08
HDR_LCID = 0x0C
HDR_VARFLAGS = 0x14
HDR_VERSION = 0x18
HDR_FLAGS = 0x1C
HDR_NRTYPEINFOS = 0x20
HDR_NAMETABLECOUNT = 0x30
HDR_NAMETABLECHARS = 0x34
HDR_NAMEOFFSET = 0x38
HDR_HELPFILE = 0x3C
HDR_CUSTOMDATA = 0x40
HDR_DISPATCHPOS = 0x4C
HDR_NIMPINFOS = 0x50

# MSFT_TypeInfoBase field offsets (same header)
TI_TYPEKIND = 0x00
TI_MEMOFFSET = 0x04
TI_CELEMENT = 0x18
TI_POSGUID = 0x2C
TI_FLAGS = 0x30
TI_NAMEOFFSET = 0x34
TI_VERSION = 0x38
TI_DOCSTRING = 0x3C
TI_SIZE = 0x50
TI_DATATYPE1 = 0x54

HELPDLLFLAG = 0x0100

TKIND_ENUM = 0
TKIND_RECORD = 1
TKIND_MODULE = 2
TKIND_INTERFACE = 3
TKIND_DISPATCH = 4
TKIND_COCLASS = 5
TKIND_ALIAS = 6
TKIND_UNION = 7

TKIND_NAMES = {
    TKIND_ENUM: "enum",
    TKIND_RECORD: "record",
    TKIND_MODULE: "module",
    TKIND_INTERFACE: "interface",
    TKIND_DISPATCH: "dispinterface",
    TKIND_COCLASS: "coclass",
    TKIND_ALIAS: "alias",
    TKIND_UNION: "union",
}

NULL_GUID = "{00000000-0000-0000-0000-000000000000}"
MAX_TYPEINFOS = 65536


class TypeLibError(ValueError):
    """Raised when a TypeLib stream/PE cannot be parsed."""


@dataclass
class TypeEntry:
    kind: int
    name: str
    guid: str

    @property
    def kind_name(self) -> str:
        return TKIND_NAMES.get(self.kind, f"kind{self.kind}")


@dataclass
class TypeLibInfo:
    libid: str
    name: str
    major_version: int
    minor_version: int
    coclasses: List[TypeEntry] = field(default_factory=list)
    interfaces: List[TypeEntry] = field(default_factory=list)
    other_types: List[TypeEntry] = field(default_factory=list)
    lcid: int = 0
    source: str = "msft"
    path: str = ""
    warnings: List[str] = field(default_factory=list)

    @property
    def version_string(self) -> str:
        return f"{self.major_version}.{self.minor_version}"

    def to_dict(self) -> dict:
        def dump(entries: Sequence[TypeEntry]) -> List[dict]:
            return [{"kind": e.kind_name, "name": e.name, "guid": e.guid} for e in entries]

        return {
            "path": self.path,
            "source": self.source,
            "libid": self.libid,
            "name": self.name,
            "version": self.version_string,
            "lcid": f"0x{self.lcid:04X}",
            "source_kind": self.source,
            "coclasses": dump(self.coclasses),
            "interfaces": dump(self.interfaces),
            "other_types": dump(self.other_types),
            "warnings": list(self.warnings),
        }


def _need(data: bytes, off: int, size: int, what: str) -> None:
    if off < 0 or size < 0 or off + size > len(data):
        raise TypeLibError(
            f"truncated TypeLib: {what} at 0x{off:X} needs {size} byte(s), file has {len(data)}"
        )


def _u32(data: bytes, off: int) -> int:
    _need(data, off, 4, f"field 0x{off:X}")
    return struct.unpack_from("<I", data, off)[0]


def _i32(data: bytes, off: int) -> int:
    _need(data, off, 4, f"field 0x{off:X}")
    return struct.unpack_from("<i", data, off)[0]


def parse_msft_tlb(data: bytes, path: str = "<memory>") -> TypeLibInfo:
    """Parse a raw ``MSFT`` TypeLib stream."""
    if len(data) < MSFT_HEADER_SIZE:
        raise TypeLibError(f"{path}: too short for an MSFT TypeLib header ({len(data)} bytes)")
    if data[:4] == SLTG_MAGIC:
        raise TypeLibError(
            f"{path}: this is an SLTG TypeLib (written by the old ICreateTypeLib). "
            "SLTG is a different binary layout and is not supported — regenerate the "
            "library with 'midl /tlb' or Visual Studio 6+ ICreateTypeLib2, or pass the "
            "DLL that embeds the typelib so sxsgen can read its TYPELIB resource."
        )
    if data[:4] != MSFT_MAGIC:
        raise TypeLibError(f"{path}: not an MSFT TypeLib (first bytes {data[:4]!r})")

    warnings: List[str] = []
    nr_typeinfos = _u32(data, HDR_NRTYPEINFOS)
    varflags = _u32(data, HDR_VARFLAGS)
    if nr_typeinfos > MAX_TYPEINFOS:
        raise TypeLibError(f"{path}: implausible TypeInfo count {nr_typeinfos}")
    helpdll = 4 if varflags & HELPDLLFLAG else 0

    typeinfo_offs_off = MSFT_HEADER_SIZE + helpdll
    seg_dir_off = typeinfo_offs_off + nr_typeinfos * 4
    _need(data, seg_dir_off, SEG_DIR_ENTRIES * 16, "segment directory")

    segs: List[Tuple[int, int]] = []
    for s in range(SEG_DIR_ENTRIES):
        off, length, _res08, _res0c = struct.unpack_from("<iiii", data, seg_dir_off + s * 16)
        segs.append((off, length))
        if length > 0 and (off < 0 or off + length > len(data)):
            warnings.append(f"segment {s} points outside the file (offset {off}, length {length})")
    for name, idx in (("typeinfo", SEG_TYPEINFO), ("guid", SEG_GUID), ("name", SEG_NAME)):
        off, length = segs[idx]
        if length <= 0 or off <= 0:
            raise TypeLibError(f"{path}: the {name} segment is missing (offset {off}, length {length})")

    guid_base, guid_len = segs[SEG_GUID]
    name_base, name_len = segs[SEG_NAME]

    def read_guid(rel: int) -> Optional[str]:
        if rel < 0:
            return None
        if rel + 16 > guid_len:
            warnings.append(f"GUID offset {rel} is outside the GUID segment")
            return None
        raw = data[guid_base + rel: guid_base + rel + 16]
        return "{" + str(uuid.UUID(bytes_le=raw)).upper() + "}"

    def read_name(rel: int) -> str:
        if rel < 0 or rel + 12 > name_len:
            return ""
        intro = data[name_base + rel: name_base + rel + 12]
        # MSFT_NameIntro: hreftype (i32), next_hash (i32), namelen (i32, low 8 bits)
        namelen = struct.unpack_from("<I", intro, 8)[0] & 0xFF
        start = name_base + rel + 12
        if start + namelen > name_base + name_len:
            return ""
        return data[start: start + namelen].decode("utf-8", "replace")

    libid = read_guid(_i32(data, HDR_POSGUID)) or NULL_GUID
    libname = read_name(_i32(data, HDR_NAMEOFFSET)) or "Library"
    packed_version = _u32(data, HDR_VERSION)
    major = packed_version & 0xFFFF
    minor = (packed_version >> 16) & 0xFFFF

    info = TypeLibInfo(
        libid=libid,
        name=libname,
        major_version=major,
        minor_version=minor,
        lcid=_u32(data, HDR_LCID) & 0xFFFF,
        source="msft",
        path=path,
        warnings=warnings,
    )

    ti_base, ti_len = segs[SEG_TYPEINFO]
    for idx in range(nr_typeinfos):
        # Authoritative offset from the TypeInfo offset table; fall back to the
        # documented fixed stride only if the table entry is unusable.
        rel = _i32(data, typeinfo_offs_off + idx * 4)
        if rel < 0 or rel + TYPEINFO_SIZE > ti_len:
            rel = idx * TYPEINFO_SIZE
        start = ti_base + rel
        if start + TYPEINFO_SIZE > len(data):
            warnings.append(f"TypeInfo {idx} is outside the file")
            break
        raw_kind = struct.unpack_from("<I", data, start + TI_TYPEKIND)[0]
        kind = raw_kind & 0x0F  # low nibble is TKIND_*, bits 11-15 carry alignment
        t_name = read_name(struct.unpack_from("<i", data, start + TI_NAMEOFFSET)[0]) or f"Type{idx}"
        t_guid = read_guid(struct.unpack_from("<i", data, start + TI_POSGUID)[0])
        entry = TypeEntry(kind=kind, name=t_name, guid=t_guid or NULL_GUID)
        if kind == TKIND_COCLASS:
            info.coclasses.append(entry)
        elif kind in (TKIND_INTERFACE, TKIND_DISPATCH):
            info.interfaces.append(entry)
        else:
            info.other_types.append(entry)
    return info


def build_synthetic_tlb(
    libname: str,
    lib_guid: str,
    coclasses: List[Tuple[str, str]],
    interfaces: List[Tuple[str, str]],
    major: int = 1,
    minor: int = 0,
    extra_types: Sequence[Tuple[int, str, str]] = (),
) -> bytes:
    """Create a *layout-accurate* ``MSFT`` TypeLib for tests and automation.

    Writes the header fields, TypeInfo offset table, 15-entry segment directory
    and TypeInfo records at the offsets Wine's ``typelib.h`` documents, so the
    parser is tested against the real layout instead of its own guesses.
    """
    names_buf = bytearray()
    name_lens: dict[int, int] = {}

    def add_name(s: str) -> int:
        off = len(names_buf)
        raw = s.encode("utf-8")[:0xFE]
        names_buf.extend(struct.pack("<III", 0xFFFFFFFF, 0xFFFFFFFF, len(raw) | 0x3800))
        names_buf.extend(raw)
        while len(names_buf) % 4:
            names_buf.append(0)
        name_lens[off] = len(raw)
        return off

    guids_buf = bytearray()

    def add_guid(gstr: str) -> int:
        off = len(guids_buf)
        guids_buf.extend(uuid.UUID(gstr.strip("{}")).bytes_le)
        guids_buf.extend(struct.pack("<ii", -2, -1))  # hreftype, next_hash
        return off

    lib_name_rel = add_name(libname)
    lib_guid_rel = add_guid(lib_guid)

    all_types: List[Tuple[int, str, str]] = (
        [(TKIND_COCLASS, nm, gid) for nm, gid in coclasses]
        + [(TKIND_INTERFACE, nm, gid) for nm, gid in interfaces]
        + [(kind, nm, gid) for kind, nm, gid in extra_types]
    )

    ti_buf = bytearray()
    ti_offsets: List[int] = []
    for idx, (kind, nm, gid) in enumerate(all_types):
        ti_offsets.append(len(ti_buf))
        rec = bytearray(TYPEINFO_SIZE)
        struct.pack_into("<I", rec, TI_TYPEKIND, kind | (2 << 4) | (idx << 16))
        struct.pack_into("<i", rec, TI_MEMOFFSET, -1)
        struct.pack_into("<i", rec, TI_POSGUID, add_guid(gid) if gid else -1)
        struct.pack_into("<i", rec, TI_FLAGS, 0x10)
        struct.pack_into("<i", rec, TI_NAMEOFFSET, add_name(nm))
        struct.pack_into("<i", rec, TI_VERSION, 0)
        struct.pack_into("<i", rec, TI_DOCSTRING, -1)
        struct.pack_into("<i", rec, TI_DATATYPE1, -1)
        struct.pack_into("<i", rec, TI_DATATYPE1 + 4, -1)
        struct.pack_into("<i", rec, TI_SIZE + 12, -1)  # res19
        ti_buf.extend(rec)

    nr_ti = len(all_types)
    offset_table = bytearray()
    for off in ti_offsets:
        offset_table.extend(struct.pack("<i", off))

    seg_dir_off = MSFT_HEADER_SIZE + nr_ti * 4
    data_start = seg_dir_off + SEG_DIR_ENTRIES * 16

    ti_off = data_start
    guid_off = ti_off + len(ti_buf)
    name_off = guid_off + len(guids_buf)

    buf = bytearray(data_start)
    buf[0:8] = MSFT_MAGIC + b"\x02\x00\x01\x00"
    struct.pack_into("<i", buf, HDR_POSGUID, lib_guid_rel)
    struct.pack_into("<I", buf, HDR_LCID, 0x0409)
    struct.pack_into("<I", buf, HDR_VARFLAGS, 0x41)
    struct.pack_into("<I", buf, HDR_VERSION, (major & 0xFFFF) | ((minor & 0xFFFF) << 16))
    struct.pack_into("<I", buf, HDR_NRTYPEINFOS, nr_ti)
    struct.pack_into("<I", buf, HDR_NAMETABLECOUNT, len(name_lens))
    struct.pack_into("<I", buf, HDR_NAMETABLECHARS, sum(name_lens.values()))
    struct.pack_into("<i", buf, HDR_NAMEOFFSET, lib_name_rel)
    struct.pack_into("<i", buf, HDR_CUSTOMDATA, -1)
    struct.pack_into("<i", buf, HDR_DISPATCHPOS, -1)
    buf[MSFT_HEADER_SIZE: MSFT_HEADER_SIZE + len(offset_table)] = offset_table

    def pack_seg(index: int, offset: int, length: int) -> None:
        struct.pack_into("<iiii", buf, seg_dir_off + index * 16, offset, length, -1, 0x0F)

    for i in range(SEG_DIR_ENTRIES):
        pack_seg(i, -1, 0)  # unused segments carry offset -1
    pack_seg(SEG_TYPEINFO, ti_off, len(ti_buf))
    pack_seg(SEG_GUID, guid_off, len(guids_buf))
    pack_seg(SEG_NAME, name_off, len(names_buf))
    return bytes(buf) + bytes(ti_buf) + bytes(guids_buf) + bytes(names_buf)


# Guids in a real MSFT GUID table are 24 bytes apart (GUID + hreftype + hash).
GUID_ENTRY_SIZE = 24


def load_typelib(path: str) -> TypeLibInfo:
    """Load a ``.tlb`` file: a raw MSFT stream, or a PE with a ``TYPELIB`` resource."""
    from .peres import extract_pe_resources  # local import keeps tlb.py dependency-free

    with open(path, "rb") as fh:
        data = fh.read()
    if data[:2] == b"MZ":
        res = extract_pe_resources(data, path)
        blobs = res["TYPELIB"]
        if not blobs:
            raise TypeLibError(
                f"{path}: this is a PE file, but it has no TYPELIB resource. "
                "Embed the typelib (rc: '1 TYPELIB \"MyCom.tlb\"') or pass the .tlb file itself."
            )
        info = parse_msft_tlb(blobs[0], path)
        info.source = "pe-resource"
        return info
    return parse_msft_tlb(data, path)


def format_tlb_summary(info: TypeLibInfo) -> List[str]:
    """Readable multi-line summary used by the CLI and GUI."""
    lines = [
        f"TypeLib:  {info.name} {info.version_string}  {info.libid}",
        f"Source:   {info.source}   LCID 0x{info.lcid:04X}",
        f"CoClasses ({len(info.coclasses)}):",
    ]
    for cc in info.coclasses:
        lines.append(f"  {cc.name:<24} {cc.guid}")
    lines.append(f"Interfaces ({len(info.interfaces)}):")
    for it in info.interfaces:
        lines.append(f"  {it.name:<24} {it.guid}  [{it.kind_name}]")
    if info.other_types:
        lines.append(f"Other types ({len(info.other_types)}):")
        for ot in info.other_types:
            lines.append(f"  {ot.name:<24} [{ot.kind_name}]")
    for warning in info.warnings:
        lines.append(f"  ! {warning}")
    return lines
