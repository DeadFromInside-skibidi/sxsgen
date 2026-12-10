"""
sxsgen.peres — Pure-Python Windows PE .rsrc Reader (RT_MANIFEST & TYPELIB)
==========================================================================
Reads PE32 / PE32+ Resource Directories to extract embedded ``RT_MANIFEST``
and ``TYPELIB`` blobs from ``.dll`` / ``.ocx`` / ``.exe`` binaries.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple


def _rva_to_off(sections: List[Tuple[int, int, int, int]], rva: int) -> Optional[int]:
    for va, vsz, rsz, raw_off in sections:
        if va <= rva < va + max(vsz, rsz):
            return raw_off + (rva - va)
    return None


def extract_pe_resources(pe_bytes: bytes) -> Dict[str, List[bytes]]:
    """Return extracted ``RT_MANIFEST`` and ``TYPELIB`` resource payloads."""
    if len(pe_bytes) < 64 or pe_bytes[:2] != b"MZ":
        raise ValueError("Not a valid PE binary")
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_bytes[pe_off: pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE header")
    nsec, = struct.unpack_from("<H", pe_bytes, pe_off + 6)
    opt_sz, = struct.unpack_from("<H", pe_bytes, pe_off + 20)
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    dd_off = opt_off + (112 if magic == 0x20B else 96)
    rsrc_rva, rsrc_sz = struct.unpack_from("<II", pe_bytes, dd_off + 2 * 8)

    sec_off = opt_off + opt_sz
    sections: List[Tuple[int, int, int, int]] = []
    for i in range(nsec):
        so = sec_off + i * 40
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", pe_bytes, so + 8)
        sections.append((va, vsz, rsz, rptr))

    out: Dict[str, List[bytes]] = {"RT_MANIFEST": [], "TYPELIB": []}
    if not rsrc_rva or not rsrc_sz:
        return out
    rsrc_base = _rva_to_off(sections, rsrc_rva)
    if rsrc_base is None:
        return out

    def read_dir_entries(off: int) -> List[Tuple[int, int]]:
        _ch, _ts, _mj, _mn, n_named, n_id = struct.unpack_from("<IIHHHH", pe_bytes, off)
        total = n_named + n_id
        res = []
        for i in range(total):
            nid, val = struct.unpack_from("<II", pe_bytes, off + 16 + i * 8)
            res.append((nid, val))
        return res

    def read_name_utf16(rel_off: int) -> str:
        pos = rsrc_base + (rel_off & 0x7FFFFFFF)
        clen = struct.unpack_from("<H", pe_bytes, pos)[0]
        return pe_bytes[pos + 2: pos + 2 + clen * 2].decode("utf-16le", "replace")

    def collect_leaf(sub_rel: int, bucket: str) -> None:
        sub_off = rsrc_base + (sub_rel & 0x7FFFFFFF)
        for _id1, val1 in read_dir_entries(sub_off):
            if val1 & 0x80000000:
                lang_off = rsrc_base + (val1 & 0x7FFFFFFF)
                for _id2, val2 in read_dir_entries(lang_off):
                    if not (val2 & 0x80000000):
                        data_rva, dsz, _cp, _res = struct.unpack_from("<IIII", pe_bytes, rsrc_base + val2)
                        fo = _rva_to_off(sections, data_rva)
                        if fo is not None:
                            out[bucket].append(pe_bytes[fo: fo + dsz])

    for tid, tval in read_dir_entries(rsrc_base):
        if not (tval & 0x80000000):
            continue
        if tid == 24:
            collect_leaf(tval, "RT_MANIFEST")
        elif tid & 0x80000000:
            tname = read_name_utf16(tid).upper()
            if tname == "TYPELIB":
                collect_leaf(tval, "TYPELIB")

    return out
