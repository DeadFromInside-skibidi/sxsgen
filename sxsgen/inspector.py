"""
sxsgen.inspector — Unified Inspect & Verify Helpers
===================================================
One entry point for the CLI, the GUI and CI scripts:

* :func:`detect_kind` — ``'typelib'``, ``'pe'``, ``'manifest'`` or ``'unknown'``.
* :func:`inspect_target` — describe any of those inputs.
* :func:`verify_target` — return ``{"ok": bool, "problems": [...]}``.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

from .manifest import manifest_summary, verify_manifest_file
from .peres import PeResourceError, parse_pe_resource_tree
from .tlb import TypeLibError, load_typelib


def detect_kind(path: str) -> str:
    if not os.path.isfile(path):
        return "unknown"
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return "unknown"
    if head[:2] == b"MZ":
        return "pe"
    if head in (b"MSFT", b"SLTG"):
        return "typelib"
    low = path.lower()
    if low.endswith((".manifest", ".xml")):
        return "manifest"
    with open(path, "rb") as fh:
        raw = fh.read(64)
    if raw.lstrip().startswith(b"<?xml") or raw.lstrip().startswith(b"<assembly"):
        return "manifest"
    return "unknown"


def inspect_target(path: str) -> Dict[str, Any]:
    """Describe a typelib, a PE with resources, or a manifest."""
    kind = detect_kind(path)
    if kind == "typelib":
        info = load_typelib(path)
        return {"path": os.path.abspath(path), "kind": "typelib", "typelib": info.to_dict()}
    if kind == "pe":
        with open(path, "rb") as fh:
            entries = parse_pe_resource_tree(fh.read(), path)
        resources = [
            {
                "type": e.type_name,
                "name": e.name_name,
                "language": e.language,
                "size": e.size,
                "codepage": e.codepage,
            }
            for e in entries
        ]
        out: Dict[str, Any] = {
            "path": os.path.abspath(path),
            "kind": "pe",
            "resource_count": len(resources),
            "resources": resources,
            "has_typelib": any(e.type_name.upper() == "TYPELIB" for e in entries),
            "has_manifest": any(e.type_name == "RT_MANIFEST" for e in entries),
        }
        if out["has_typelib"]:
            try:
                out["typelib"] = load_typelib(path).to_dict()
            except TypeLibError as exc:
                out["typelib_error"] = str(exc)
        return out
    if kind == "manifest":
        with open(path, "rb") as fh:
            raw = fh.read()
        text = _decode(raw)
        payload: Dict[str, Any] = {"path": os.path.abspath(path), "kind": "manifest"}
        try:
            payload["summary"] = manifest_summary(text)
        except Exception as exc:  # noqa: BLE001 - malformed XML is reported, not raised
            payload["summary_error"] = f"Malformed XML: {exc}"
        payload["problems"] = verify_manifest_file(path)
        return payload
    raise ValueError(
        f"{path}: unrecognised input. Expected an MSFT/SLTG .tlb, a PE (.dll/.ocx/.exe) "
        "or an SxS .manifest/.xml file."
    )


def _decode(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le", "replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16be", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    return raw.decode("utf-8", "replace")


def verify_target(path: str) -> Dict[str, Any]:
    """Verify a manifest, or the typelib inside a .tlb/PE. Never raises for bad input."""
    try:
        kind = detect_kind(path)
    except OSError as exc:
        return {"path": os.path.abspath(path), "kind": "unknown", "ok": False, "problems": [str(exc)]}
    problems: List[str] = []
    if kind == "manifest":
        problems = verify_manifest_file(path)
    elif kind in ("typelib", "pe"):
        try:
            info = load_typelib(path)
        except (TypeLibError, PeResourceError, OSError) as exc:
            return {"path": os.path.abspath(path), "kind": kind, "ok": False, "problems": [str(exc)]}
        if not info.coclasses:
            problems.append(
                "typelib declares no CoClasses: a Reg-Free COM component manifest would be empty"
            )
        for name in [c.name for c in info.coclasses]:
            if not name:
                problems.append("a CoClass has an empty name")
        for cc in info.coclasses:
            if cc.guid.startswith("{00000000-"):
                problems.append(f"CoClass {cc.name} has no CLSID")
        problems.extend(info.warnings)
    else:
        return {
            "path": os.path.abspath(path),
            "kind": "unknown",
            "ok": False,
            "problems": ["unrecognised input (expected .tlb, PE or .manifest)"],
        }
    return {"path": os.path.abspath(path), "kind": kind, "ok": not problems, "problems": problems}
