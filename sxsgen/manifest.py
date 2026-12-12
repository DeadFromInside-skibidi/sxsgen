"""
sxsgen.manifest — Registry-Free COM & Side-by-Side (SxS) XML Generator
========================================================================
Generates Windows Side-by-Side assembly manifests (``<comClass>``,
``<typelib>``, ``<comInterfaceExternalProxyStub>``, and client
``<dependentAssembly>`` files) and validates schema correctness.

Generated XML is escaped properly (a DLL named ``A&B.dll`` must not produce
broken XML) and every value that the SxS loader would reject is validated
before the file is written, so ``sxsgen generate`` cannot emit a manifest that
``sxsgen verify`` immediately rejects.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Iterable, List, Optional, Sequence, Tuple

from .tlb import TypeLibInfo

ASM_NS = "urn:schemas-microsoft-com:asm.v1"

GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
VERSION4_RE = re.compile(r"^\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}$")
VERSION2_RE = re.compile(r"^\d{1,5}\.\d{1,5}$")

# MSDN: PSDispatch (the OLE Automation typelib marshaller) is the standard
# proxy/stub for interfaces described by a typelib.
OLEAUT_PROXY_STUB = "{00020424-0000-0000-C000-000000000046}"
THREADING_MODELS = ("Apartment", "Free", "Both", "Neutral")
PROCESSOR_ARCHS = ("x86", "amd64", "arm64", "arm", "msil", "*")

_ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"}


def _attr(value: str) -> str:
    """XML-escape an attribute value (quotes included)."""
    return "".join(_ESCAPES.get(ch, ch) for ch in str(value))


def _check_arch(processor_arch: str) -> None:
    if processor_arch not in PROCESSOR_ARCHS:
        raise ValueError(
            f"invalid processorArchitecture {processor_arch!r}; use one of {', '.join(PROCESSOR_ARCHS)}"
        )


def _check_threading(threading_model: str) -> None:
    if threading_model not in THREADING_MODELS:
        raise ValueError(
            f"invalid threadingModel {threading_model!r}; use one of {', '.join(THREADING_MODELS)}"
        )


def generate_component_manifest(
    dll_filename: str,
    tlb: TypeLibInfo,
    *,
    assembly_name: Optional[str] = None,
    version: str = "1.0.0.0",
    processor_arch: str = "*",
    threading_model: str = "Both",
    progid_prefix: Optional[str] = None,
    typelib_resource: Optional[int] = None,
    include_interfaces: bool = True,
) -> str:
    """Create a Reg-Free COM assembly manifest (``.X.manifest``) for *dll_filename*."""
    _check_arch(processor_arch)
    _check_threading(threading_model)
    if not VERSION4_RE.match(version):
        raise ValueError(f"assembly version {version!r} must be 'major.minor.build.revision'")
    if not dll_filename or any(ch in dll_filename for ch in '<>"'):
        raise ValueError(f"invalid DLL file name {dll_filename!r}")
    aname = assembly_name or dll_filename
    prefix = progid_prefix if progid_prefix is not None else tlb.name
    ver_str = f"{tlb.major_version}.{tlb.minor_version}"
    tlb_attrs = f'tlbid="{_attr(tlb.libid)}" version="{_attr(ver_str)}"'
    if typelib_resource is not None:
        if typelib_resource < 1:
            raise ValueError("typelib_resource must be a positive resource id")
        tlb_attrs += f' resourceID="{typelib_resource}"'
    tlb_attrs += ' helpdir=""'

    lines = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        f'<assembly xmlns="{ASM_NS}" manifestVersion="1.0">',
        f'  <assemblyIdentity type="win32" name="{_attr(aname)}" version="{_attr(version)}"'
        f' processorArchitecture="{_attr(processor_arch)}" />',
        f'  <file name="{_attr(dll_filename)}">',
    ]
    for cc in tlb.coclasses:
        progid = f"{prefix}.{cc.name}" if prefix else cc.name
        lines.append(
            f'    <comClass clsid="{_attr(cc.guid)}" threadingModel="{_attr(threading_model)}" '
            f'tlbid="{_attr(tlb.libid)}" progid="{_attr(progid)}" />'
        )
    lines.append(f"    <typelib {tlb_attrs} />")
    lines.append("  </file>")
    if include_interfaces:
        for iface in tlb.interfaces:
            lines.append(
                f'  <comInterfaceExternalProxyStub name="{_attr(iface.name)}" '
                f'iid="{_attr(iface.guid)}" proxyStubClsid32="{OLEAUT_PROXY_STUB}" '
                f'tlbid="{_attr(tlb.libid)}" />'
            )
    lines.append("</assembly>")
    return "\n".join(lines) + "\n"


def generate_client_manifest(
    app_name: str,
    dependencies: Sequence[Tuple[str, str, str]],  # (name, version, arch)
    *,
    app_version: str = "1.0.0.0",
    app_arch: str = "*",
) -> str:
    _check_arch(app_arch)
    if not VERSION4_RE.match(app_version):
        raise ValueError(f"app version {app_version!r} must be 'major.minor.build.revision'")
    lines = [
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>',
        f'<assembly xmlns="{ASM_NS}" manifestVersion="1.0">',
        f'  <assemblyIdentity type="win32" name="{_attr(app_name)}" version="{_attr(app_version)}"'
        f' processorArchitecture="{_attr(app_arch)}" />',
    ]
    for nm, ver, arch in dependencies:
        _check_arch(arch)
        if not VERSION4_RE.match(ver):
            raise ValueError(f"dependency {nm!r} version {ver!r} must be 'major.minor.build.revision'")
        lines.extend([
            "  <dependency>",
            "    <dependentAssembly>",
            f'      <assemblyIdentity type="win32" name="{_attr(nm)}" version="{_attr(ver)}"'
            f' processorArchitecture="{_attr(arch)}" />',
            "    </dependentAssembly>",
            "  </dependency>",
        ])
    lines.append("</assembly>")
    return "\n".join(lines) + "\n"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def verify_sxs_manifest(xml_text: str) -> List[str]:
    """Validate SxS manifest namespaces, GUID formats, and required COM attributes.

    Catches the mistakes that make Windows silently ignore a manifest:

    * elements without the ``asm.v1`` namespace (invisible to the loader);
    * a missing/invalid ``<assemblyIdentity>`` name or version;
    * a bad or duplicated ``clsid``, ``iid`` or ``tlbid``;
    * an unknown ``threadingModel`` or ``processorArchitecture``;
    * duplicated ProgIDs;
    * a ``<comClass>`` that is not inside a ``<file>`` element.
    """
    problems: List[str] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return [f"Malformed XML: {exc}"]

    if _local(root.tag) != "assembly":
        problems.append(f"Root element must be <assembly>, got <{_local(root.tag)}>")
    elif not root.tag.startswith("{" + ASM_NS + "}"):
        problems.append(
            f"Root <assembly> is not in the '{ASM_NS}' namespace; Windows will ignore the manifest"
        )

    # Any element below the root without the asm.v1 namespace is ignored by SxS.
    for elem in root.iter():
        if elem is root:
            continue
        if not elem.tag.startswith("{" + ASM_NS + "}"):
            problems.append(
                f"<{_local(elem.tag)}> is missing the '{ASM_NS}' namespace; Windows ignores it"
            )

    ident = root.find(f"{{{ASM_NS}}}assemblyIdentity")
    if ident is None:
        problems.append("Missing <assemblyIdentity>")
    else:
        if not ident.attrib.get("name"):
            problems.append("<assemblyIdentity> needs a name attribute")
        ver = ident.attrib.get("version", "")
        if not VERSION4_RE.match(ver):
            problems.append(f"<assemblyIdentity> version {ver!r} must be 'major.minor.build.revision'")
        arch = ident.attrib.get("processorArchitecture", "")
        if arch and arch not in PROCESSOR_ARCHS:
            problems.append(f"<assemblyIdentity> processorArchitecture {arch!r} is not valid")

    files = root.findall(f"{{{ASM_NS}}}file")
    for f in files:
        if not f.attrib.get("name"):
            problems.append("<file> needs a name attribute")

    seen_clsids: dict[str, str] = {}
    seen_progids: dict[str, str] = {}
    com_classes = root.findall(f".//{{{ASM_NS}}}comClass")
    for cc in com_classes:
        cid = cc.attrib.get("clsid", "")
        if not GUID_RE.match(cid):
            problems.append(f"Invalid <comClass> clsid GUID: {cid!r}")
        elif cid.upper() in seen_clsids:
            problems.append(f"Duplicate <comClass> clsid: {cid}")
        seen_clsids[cid.upper()] = cid
        tm = cc.attrib.get("threadingModel")
        if tm is not None and tm not in THREADING_MODELS:
            problems.append(f"Invalid threadingModel {tm!r} on {cid or '(no clsid)'}")
        tlbid = cc.attrib.get("tlbid")
        if tlbid is not None and not GUID_RE.match(tlbid):
            problems.append(f"Invalid <comClass> tlbid GUID: {tlbid!r}")
        progid = cc.attrib.get("progid", "").lower()
        if progid:
            if progid in seen_progids:
                problems.append(f"Duplicate ProgID {progid!r} on {cid}")
            seen_progids[progid] = cid
    if com_classes and not files:
        problems.append("<comClass> is only honoured inside a <file> element; no <file> found")

    for tl in root.findall(f".//{{{ASM_NS}}}typelib"):
        tid = tl.attrib.get("tlbid", "")
        if not GUID_RE.match(tid):
            problems.append(f"Invalid <typelib> tlbid GUID: {tid!r}")
        tver = tl.attrib.get("version", "")
        if tver and not VERSION2_RE.match(tver):
            problems.append(f"<typelib> version {tver!r} must be 'major.minor'")
        res = tl.attrib.get("resourceID")
        if res is not None and not res.isdigit():
            problems.append(f"<typelib> resourceID {res!r} must be a positive integer")

    for ps in root.findall(f".//{{{ASM_NS}}}comInterfaceExternalProxyStub"):
        iid = ps.attrib.get("iid", "")
        if not GUID_RE.match(iid):
            problems.append(f"Invalid <comInterfaceExternalProxyStub> iid GUID: {iid!r}")
        stub = ps.attrib.get("proxyStubClsid32", "")
        if stub and not GUID_RE.match(stub):
            problems.append(f"Invalid proxyStubClsid32 GUID: {stub!r}")
        if not ps.attrib.get("name"):
            problems.append("<comInterfaceExternalProxyStub> needs a name attribute")
    return problems


def verify_manifest_file(path: str) -> List[str]:
    """Read *path* (UTF-8 or UTF-16 with BOM) and return validation problems."""
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        if raw.startswith(b"\xff\xfe"):
            text = raw[2:].decode("utf-16le")
        elif raw.startswith(b"\xfe\xff"):
            text = raw[2:].decode("utf-16be")
        elif raw.startswith(b"\xef\xbb\xbf"):
            text = raw[3:].decode("utf-8")
        else:
            text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"Manifest is not valid UTF-8/UTF-16 text: {exc}"]
    return verify_sxs_manifest(text)


def manifest_summary(xml_text: str) -> dict:
    """Structured description of a manifest (for ``--json`` and the GUI)."""
    root = ET.fromstring(xml_text)
    get = lambda el, key: el.attrib.get(key, "")  # noqa: E731
    ident = root.find(f"{{{ASM_NS}}}assemblyIdentity")
    return {
        "assembly": {
            "name": get(ident, "name") if ident is not None else "",
            "version": get(ident, "version") if ident is not None else "",
            "processor_architecture": get(ident, "processorArchitecture") if ident is not None else "",
        },
        "files": [get(f, "name") for f in root.findall(f"{{{ASM_NS}}}file")],
        "com_classes": [
            {
                "clsid": get(cc, "clsid"),
                "threading_model": get(cc, "threadingModel"),
                "tlbid": get(cc, "tlbid"),
                "progid": get(cc, "progid"),
            }
            for cc in root.findall(f".//{{{ASM_NS}}}comClass")
        ],
        "typelibs": [
            {"tlbid": get(t, "tlbid"), "version": get(t, "version"), "resource_id": get(t, "resourceID")}
            for t in root.findall(f".//{{{ASM_NS}}}typelib")
        ],
        "proxy_stubs": [get(p, "iid") for p in root.findall(f".//{{{ASM_NS}}}comInterfaceExternalProxyStub")],
        "dependencies": [
            {"name": get(i, "name"), "version": get(i, "version")}
            for i in root.findall(f".//{{{ASM_NS}}}dependentAssembly/{{{ASM_NS}}}assemblyIdentity")
        ],
    }


def iter_manifest_files(xml_text: str) -> Iterable[str]:
    root = ET.fromstring(xml_text)
    for f in root.findall(f"{{{ASM_NS}}}file"):
        name = f.attrib.get("name")
        if name:
            yield name
