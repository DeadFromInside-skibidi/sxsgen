"""
sxsgen.manifest — Registry-Free COM & Side-by-Side (SxS) XML Generator
========================================================================
Generates Windows Side-by-Side assembly manifests (``<comClass>``,
``<typelib>``, ``<comInterfaceExternalProxyStub>``, and client
``<dependentAssembly>`` files) and validates schema correctness.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import List, Optional

from .tlb import TypeLibInfo

ASM_NS = "urn:schemas-microsoft-com:asm.v1"
GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
OLEAUT_PROXY_STUB = "{00020424-0000-0000-C000-000000000046}"


def generate_component_manifest(
    dll_filename: str,
    tlb: TypeLibInfo,
    *,
    assembly_name: Optional[str] = None,
    version: str = "1.0.0.0",
    processor_arch: str = "*",
    threading_model: str = "Both",
) -> str:
    """Create a Reg-Free COM assembly manifest (``.X.manifest``) for *dll_filename*."""
    aname = assembly_name or dll_filename
    ver_str = f"{tlb.major_version}.{tlb.minor_version}"
    lines = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        f'<assembly xmlns="{ASM_NS}" manifestVersion="1.0">',
        f'  <assemblyIdentity type="win32" name="{aname}" version="{version}" processorArchitecture="{processor_arch}" />',
        f'  <file name="{dll_filename}">',
    ]
    for cc in tlb.coclasses:
        lines.append(
            f'    <comClass clsid="{cc.guid}" threadingModel="{threading_model}" '
            f'tlbid="{tlb.libid}" progid="{tlb.name}.{cc.name}" />'
        )
    lines.append(f'    <typelib tlbid="{tlb.libid}" version="{ver_str}" helpdir="" />')
    lines.append("  </file>")
    for iface in tlb.interfaces:
        lines.append(
            f'  <comInterfaceExternalProxyStub name="{iface.name}" iid="{iface.guid}" '
            f'proxyStubClsid32="{OLEAUT_PROXY_STUB}" tlbid="{tlb.libid}" />'
        )
    lines.append("</assembly>")
    return "\n".join(lines) + "\n"


def generate_client_manifest(
    app_name: str,
    dependencies: List[tuple[str, str, str]],  # (name, version, arch)
    *,
    app_version: str = "1.0.0.0",
    app_arch: str = "*",
) -> str:
    lines = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        f'<assembly xmlns="{ASM_NS}" manifestVersion="1.0">',
        f'  <assemblyIdentity type="win32" name="{app_name}" version="{app_version}" processorArchitecture="{app_arch}" />',
    ]
    for nm, ver, arch in dependencies:
        lines.extend([
            "  <dependency>",
            "    <dependentAssembly>",
            f'      <assemblyIdentity type="win32" name="{nm}" version="{ver}" processorArchitecture="{arch}" />',
            "    </dependentAssembly>",
            "  </dependency>",
        ])
    lines.append("</assembly>")
    return "\n".join(lines) + "\n"


def verify_sxs_manifest(xml_text: str) -> List[str]:
    """Validate SxS manifest namespaces, GUID formats, and required COM attributes."""
    problems: List[str] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return [f"Malformed XML: {exc}"]
    if root.tag != f"{{{ASM_NS}}}assembly":
        problems.append(f"Root tag must be '{{{ASM_NS}}}assembly', got {root.tag!r}")
    ident = root.find(f"{{{ASM_NS}}}assemblyIdentity")
    if ident is None or "name" not in ident.attrib or "version" not in ident.attrib:
        problems.append("Missing <assemblyIdentity> name/version attributes")
    seen_clsids = set()
    for cc in root.findall(f".//{{{ASM_NS}}}comClass"):
        cid = cc.attrib.get("clsid", "")
        if not GUID_RE.match(cid):
            problems.append(f"Invalid <comClass> clsid GUID: {cid!r}")
        elif cid.upper() in seen_clsids:
            problems.append(f"Duplicate <comClass> clsid: {cid}")
        seen_clsids.add(cid.upper())
        tm = cc.attrib.get("threadingModel", "")
        if tm not in ("Apartment", "Free", "Both", "Neutral"):
            problems.append(f"Invalid threadingModel {tm!r} on {cid}")
    for tl in root.findall(f".//{{{ASM_NS}}}typelib"):
        tid = tl.attrib.get("tlbid", "")
        if not GUID_RE.match(tid):
            problems.append(f"Invalid <typelib> tlbid GUID: {tid!r}")
    for ps in root.findall(f".//{{{ASM_NS}}}comInterfaceExternalProxyStub"):
        iid = ps.attrib.get("iid", "")
        if not GUID_RE.match(iid):
            problems.append(f"Invalid <comInterfaceExternalProxyStub> iid GUID: {iid!r}")
    return problems
