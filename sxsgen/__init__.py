"""
sxsgen — Windows Registry-Free COM & SxS .manifest generator
============================================================
Parse Microsoft ``MSFT`` TypeLibs, pull ``RT_MANIFEST``/``TYPELIB`` resources
out of PE binaries, and generate or lint Side-by-Side manifests — with no
registry writes and no Windows-only APIs.
"""

__version__ = "0.2.0"

from .inspector import detect_kind, inspect_target, verify_target
from .manifest import (
    generate_client_manifest,
    generate_component_manifest,
    manifest_summary,
    verify_manifest_file,
    verify_sxs_manifest,
)
from .peres import PeResourceError, ResourceEntry, extract_pe_resources, parse_pe_resource_tree
from .tlb import TypeEntry, TypeLibError, TypeLibInfo, build_synthetic_tlb, load_typelib, parse_msft_tlb

__all__ = [
    "__version__",
    "TypeEntry",
    "TypeLibError",
    "TypeLibInfo",
    "parse_msft_tlb",
    "load_typelib",
    "build_synthetic_tlb",
    "PeResourceError",
    "ResourceEntry",
    "extract_pe_resources",
    "parse_pe_resource_tree",
    "generate_component_manifest",
    "generate_client_manifest",
    "verify_sxs_manifest",
    "verify_manifest_file",
    "manifest_summary",
    "detect_kind",
    "inspect_target",
    "verify_target",
]
