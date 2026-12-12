"""
sxsgen.__main__ — Command-Line Interface
========================================
    sxsgen scan-tlb mycom.tlb [--json]         list TypeLib GUID, CoClasses & interfaces
    sxsgen generate mycom.tlb -o My.manifest   generate a Reg-Free COM component manifest
    sxsgen verify My.manifest [--json]         lint one or more SxS manifests
    sxsgen extract-pe MyCom.dll [-o DIR]       list/extract RT_MANIFEST & TYPELIB resources
    sxsgen inspect <file> [--json]             describe a .tlb, PE or .manifest
    sxsgen gui                                 open the desktop GUI
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .inspector import detect_kind, inspect_target, verify_target
from .manifest import (
    THREADING_MODELS,
    PROCESSOR_ARCHS,
    generate_component_manifest,
    verify_manifest_file,
    verify_sxs_manifest,
)
from .peres import PeResourceError, parse_pe_resource_tree
from .tlb import TypeLibError, format_tlb_summary, load_typelib

ERROR_PREFIX = "ERROR: "


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _cmd_scan_tlb(args: argparse.Namespace) -> int:
    info = load_typelib(args.tlb)
    if args.json:
        _print_json(info.to_dict())
        return 0
    for line in format_tlb_summary(info):
        print(line)
    if not info.coclasses:
        print("  ! no CoClasses found: a component manifest would be empty", file=sys.stderr)
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    info = load_typelib(args.tlb)
    dll = args.dll
    if not dll:
        base = os.path.basename(args.tlb)
        if detect_kind(args.tlb) == "pe":
            dll = base  # the typelib lives inside this DLL
        else:
            raise ValueError(
                "--dll is required for a standalone .tlb (name of the DLL that implements it, "
                "e.g. --dll MyCom.dll)"
            )
    if not info.coclasses:
        raise ValueError(
            f"{args.tlb}: no CoClasses in this typelib, so a Reg-Free COM manifest would be empty"
        )
    xml = generate_component_manifest(
        dll,
        info,
        assembly_name=args.assembly_name,
        version=args.assembly_version,
        processor_arch=args.arch,
        threading_model=args.threading,
        progid_prefix=args.progid_prefix,
        typelib_resource=args.typelib_resource,
        include_interfaces=not args.no_interfaces,
    )
    problems = verify_sxs_manifest(xml)
    if problems:
        raise ValueError("generated manifest failed its own validation: " + "; ".join(problems))
    if args.output:
        out_dir = os.path.dirname(os.path.abspath(args.output))
        os.makedirs(out_dir, exist_ok=True)
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(xml)
        # Read back what we wrote: a manifest that cannot be re-parsed is a bug.
        readback = verify_manifest_file(args.output)
        if readback:
            raise ValueError(f"{args.output}: written manifest does not read back cleanly: {readback}")
        if args.json:
            _print_json({"output": os.path.abspath(args.output), "ok": True, "dll": dll})
        else:
            print(f"Generated SxS manifest -> {args.output}")
            print(f"  {len(info.coclasses)} <comClass> element(s) for {dll}, verified OK")
    else:
        print(xml, end="")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    results: List[Dict[str, Any]] = []
    for target in args.manifests:
        if detect_kind(target) in ("typelib", "pe"):
            results.append(verify_target(target))
        else:
            problems = verify_manifest_file(target)
            results.append(
                {
                    "path": os.path.abspath(target),
                    "kind": "manifest",
                    "ok": not problems,
                    "problems": problems,
                }
            )
    if args.json:
        _print_json(results if len(results) > 1 else results[0])
        return 0 if all(r["ok"] for r in results) else 1
    for res in results:
        if res["problems"]:
            print(f"{res['path']}: {len(res['problems'])} problem(s)")
            for problem in res["problems"]:
                print(f"  x {problem}", file=sys.stderr)
        else:
            print(f"{res['path']}: SxS OK")
    return 0 if all(r["ok"] for r in results) else 1


def _cmd_extract_pe(args: argparse.Namespace) -> int:
    with open(args.pe_file, "rb") as fh:
        entries = parse_pe_resource_tree(fh.read(), args.pe_file)
    wanted = [e for e in entries if e.type_name == "RT_MANIFEST" or e.type_name.upper() == "TYPELIB"]
    written: List[str] = []
    if args.output:
        os.makedirs(args.output, exist_ok=True)
        used: Dict[str, int] = {}
        for entry in wanted:
            stem = entry.type_name.lower()
            n = used.get(stem, 0)
            used[stem] = n + 1
            ext = ".xml" if entry.type_name == "RT_MANIFEST" else ".tlb"
            name = f"{stem}-{entry.name_name}-{entry.language}{ext}" if n or len(wanted) > 1 else f"{stem}{ext}"
            path = os.path.join(args.output, name)
            with open(path, "wb") as fh:
                fh.write(entry.data)
            written.append(path)
    if args.json:
        _print_json({
            "path": os.path.abspath(args.pe_file),
            "resource_count": len(entries),
            "resources": [
                {"type": e.type_name, "name": e.name_name, "language": e.language, "size": e.size}
                for e in entries
            ],
            "extracted": written,
        })
        return 0
    manifests = sum(1 for e in wanted if e.type_name == "RT_MANIFEST")
    typelibs = sum(1 for e in wanted if e.type_name.upper() == "TYPELIB")
    print(f"Resources: {len(entries)} total, RT_MANIFEST={manifests}, TYPELIB={typelibs}")
    for entry in entries:
        print(f"  {entry.type_name:<12} {entry.name_name:<12} lang {entry.language:<5} {entry.size:>8} bytes")
    for path in written:
        print(f"  written -> {path}")
    if not args.output and wanted:
        print("  (pass -o DIR to extract the payloads)")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_target(args.file)
    if args.json:
        _print_json(info)
        return 0
    kind = info["kind"]
    print(f"File: {info['path']}")
    print(f"Kind: {kind}")
    if kind == "manifest":
        summary = info.get("summary") or {}
        if info.get("summary_error"):
            print(f"  {info['summary_error']}")
        else:
            asm = summary.get("assembly", {})
            print(f"  Assembly: {asm.get('name')} {asm.get('version')} ({asm.get('processor_architecture')})")
            print(f"  Files: {', '.join(summary.get('files', [])) or '-'}")
            print(f"  comClass: {len(summary.get('com_classes', []))}, "
                  f"typelib: {len(summary.get('typelibs', []))}, "
                  f"proxy stubs: {len(summary.get('proxy_stubs', []))}")
        if info.get("problems"):
            print(f"  Problems: {len(info['problems'])}")
            for problem in info["problems"]:
                print(f"    x {problem}")
        else:
            print("  SxS OK")
    elif kind == "pe":
        print(f"  Resources: {info['resource_count']}")
        for res in info["resources"]:
            print(f"    {res['type']:<12} {res['name']:<12} lang {res['language']:<5} {res['size']:>8} bytes")
        if "typelib" in info:
            tlb = info["typelib"]
            print(f"  Embedded TypeLib: {tlb['name']} {tlb['version']} {tlb['libid']}")
        if info.get("typelib_error"):
            print(f"  ! {info['typelib_error']}")
    elif kind == "typelib":
        for line in format_tlb_summary(load_typelib(info["path"])):
            print(f"  {line}")
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    launch_gui()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sxsgen",
        description="Windows Reg-Free COM & SxS .manifest generator, MSFT TypeLib (.tlb) parser",
        epilog="Exit codes: 0 = success, 1 = validation or input error.",
    )
    p.add_argument("--version", action="version", version=f"sxsgen {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("scan-tlb", help="inspect CLSIDs & IIDs in a .tlb (or a DLL's TYPELIB resource)")
    ps.add_argument("tlb")
    ps.add_argument("--json", action="store_true", help="emit JSON")
    ps.set_defaults(func=_cmd_scan_tlb)

    pg = sub.add_parser("generate", help="generate a Reg-Free COM .manifest")
    pg.add_argument("tlb", help=".tlb file or a PE that embeds a TYPELIB resource")
    pg.add_argument("--dll", help="DLL that implements the typelib (defaults to the PE's file name)")
    pg.add_argument("-o", "--output", help="output .manifest path (default: stdout)")
    pg.add_argument("--arch", default="*", choices=PROCESSOR_ARCHS, help="processorArchitecture")
    pg.add_argument("--threading", default="Both", choices=THREADING_MODELS, help="threadingModel")
    pg.add_argument("--assembly-name", help="assemblyIdentity name (default: the DLL file name)")
    pg.add_argument("--assembly-version", default="1.0.0.0", help="assemblyIdentity version")
    pg.add_argument("--progid-prefix", help="ProgID prefix (default: the TypeLib name)")
    pg.add_argument("--typelib-resource", type=int, help="resourceID of the embedded TYPELIB")
    pg.add_argument("--no-interfaces", action="store_true",
                    help="omit <comInterfaceExternalProxyStub> elements")
    pg.add_argument("--json", action="store_true", help="emit JSON")
    pg.set_defaults(func=_cmd_generate)

    pv = sub.add_parser("verify", help="validate SxS .manifest XML (or a .tlb / PE)")
    pv.add_argument("manifests", nargs="+", metavar="manifest")
    pv.add_argument("--json", action="store_true", help="emit JSON")
    pv.set_defaults(func=_cmd_verify)

    px = sub.add_parser("extract-pe", help="list/extract RT_MANIFEST & TYPELIB resources")
    px.add_argument("pe_file")
    px.add_argument("-o", "--output", help="directory to write the payloads into")
    px.add_argument("--json", action="store_true", help="emit JSON")
    px.set_defaults(func=_cmd_extract_pe)

    pi = sub.add_parser("inspect", help="describe a .tlb, PE or .manifest")
    pi.add_argument("file")
    pi.add_argument("--json", action="store_true", help="emit JSON")
    pi.set_defaults(func=_cmd_inspect)

    pgu = sub.add_parser("gui", help="open the desktop GUI")
    pgu.set_defaults(func=_cmd_gui)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    _utf8_console()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"{ERROR_PREFIX}file not found: {exc.filename or exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, PeResourceError, TypeLibError) as exc:
        print(f"{ERROR_PREFIX}{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
