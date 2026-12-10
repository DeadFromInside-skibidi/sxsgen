"""
sxsgen.__main__ — Command-Line Interface
========================================
    sxsgen scan-tlb mycom.tlb
    sxsgen generate mycom.tlb --dll MyCom.dll -o MyCom.manifest
    sxsgen verify MyCom.manifest
    sxsgen extract-pe MyCom.dll
"""

from __future__ import annotations

import argparse
import sys
from typing import List

from . import __version__
from .manifest import generate_component_manifest, verify_sxs_manifest
from .peres import extract_pe_resources
from .tlb import parse_msft_tlb


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="sxsgen", description="Windows Reg-Free COM & SxS .manifest generator & MSFT TypeLib parser")
    p.add_argument("--version", action="version", version=f"sxsgen {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("scan-tlb", help="inspect CLSIDs & IIDs in a .tlb TypeLib")
    ps.add_argument("tlb")

    pg = sub.add_parser("generate", help="generate a Reg-Free COM .manifest from a .tlb")
    pg.add_argument("tlb")
    pg.add_argument("--dll", required=True)
    pg.add_argument("-o", "--output")
    pg.add_argument("--arch", default="*")
    pg.add_argument("--threading", default="Both")

    pv = sub.add_parser("verify", help="validate a Windows SxS .manifest XML file")
    pv.add_argument("manifest")

    px = sub.add_parser("extract-pe", help="extract RT_MANIFEST & TYPELIB resources from a PE binary")
    px.add_argument("pe_file")

    args = p.parse_args(argv)
    try:
        if args.cmd == "scan-tlb":
            with open(args.tlb, "rb") as fh:
                info = parse_msft_tlb(fh.read())
            print(f"TypeLib {info.name} {info.major_version}.{info.minor_version} {info.libid}")
            print(f"  CoClasses: {[(c.name, c.guid) for c in info.coclasses]}")
            print(f"  Interfaces: {[(i.name, i.guid) for i in info.interfaces]}")
        elif args.cmd == "generate":
            with open(args.tlb, "rb") as fh:
                info = parse_msft_tlb(fh.read())
            xml = generate_component_manifest(args.dll, info, processor_arch=args.arch, threading_model=args.threading)
            if args.output:
                with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(xml)
                print(f"Generated SxS manifest -> {args.output}")
            else:
                print(xml)
        elif args.cmd == "verify":
            with open(args.manifest, "r", encoding="utf-8") as fh:
                probs = verify_sxs_manifest(fh.read())
            if probs:
                for pr in probs:
                    print(f"ERROR: {pr}", file=sys.stderr)
                sys.exit(1)
            print("Manifest SxS OK")
        elif args.cmd == "extract-pe":
            with open(args.pe_file, "rb") as fh:
                res = extract_pe_resources(fh.read())
            print(f"RT_MANIFEST={len(res['RT_MANIFEST'])}, TYPELIB={len(res['TYPELIB'])}")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
