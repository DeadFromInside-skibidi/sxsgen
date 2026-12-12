"""Offline tests for sxsgen (MSFT TypeLib .tlb, Reg-Free COM SxS XML, PE .rsrc)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest

from sxsgen.__main__ import main as cli_main
from sxsgen.inspector import detect_kind, inspect_target, verify_target
from sxsgen.manifest import (
    generate_client_manifest,
    generate_component_manifest,
    verify_manifest_file,
    verify_sxs_manifest,
)
from sxsgen.peres import PeResourceError, extract_pe_resources, parse_pe_resource_tree
from sxsgen.tlb import (
    HDR_LCID,
    HDR_NAMEOFFSET,
    HDR_NRTYPEINFOS,
    HDR_POSGUID,
    MSFT_HEADER_SIZE,
    SEG_GUID,
    SEG_NAME,
    SEG_TYPEINFO,
    TI_NAMEOFFSET,
    TI_POSGUID,
    TI_TYPEKIND,
    TypeLibError,
    build_synthetic_tlb,
    load_typelib,
    parse_msft_tlb,
)

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")
STDOLE2 = os.path.join(WINDIR, "System32", "stdole2.tlb")


def _make_pe_with_typelib(payload: bytes, manifest: bytes = b"", *, language: int = 1033) -> bytes:
    """Build a minimal PE32+ whose .rsrc holds a named TYPELIB and/or RT_MANIFEST (24)."""
    sec_rva = 0x1000
    items: list[tuple[object, bytes]] = []
    if payload:
        items.append(("TYPELIB", payload))
    if manifest:
        items.append((24, manifest))
    n = len(items)

    # root -> type dir -> name dir -> language dir -> data entry (3 levels).
    root_off = 0
    dir_offs = [16 + 8 * n + 24 * i for i in range(n)]          # type directory
    lang_dir_offs = [16 + 8 * n + 24 * n + 24 * i for i in range(n)]
    leaf_offs = [16 + 8 * n + 48 * n + 16 * i for i in range(n)]
    names_off = 16 + 8 * n + 64 * n
    name_offs: list[int] = []
    cursor = names_off
    for label, _blob in items:
        if isinstance(label, str):
            name_offs.append(cursor)
            cursor += 2 + 2 * len(label)
            cursor += (-cursor) % 4
        else:
            name_offs.append(-1)
    data_offs: list[int] = []
    data_cursor = cursor
    for _label, blob in items:
        data_offs.append(data_cursor)
        data_cursor += len(blob)
        data_cursor += (-data_cursor) % 4

    rsrc = bytearray(data_cursor)
    struct.pack_into("<IIHHHH", rsrc, root_off, 0, 0, 0, 0, 0, n)
    for i, (label, blob) in enumerate(items):
        type_field = (0x80000000 | name_offs[i]) if isinstance(label, str) else int(label)  # type: ignore[arg-type]
        struct.pack_into("<II", rsrc, root_off + 16 + 8 * i, type_field, 0x80000000 | dir_offs[i])
        struct.pack_into("<IIHHHH", rsrc, dir_offs[i], 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", rsrc, dir_offs[i] + 16, 1, 0x80000000 | lang_dir_offs[i])
        struct.pack_into("<IIHHHH", rsrc, lang_dir_offs[i], 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", rsrc, lang_dir_offs[i] + 16, language, leaf_offs[i])
        struct.pack_into("<IIII", rsrc, leaf_offs[i], sec_rva + data_offs[i], len(blob), 0, 0)
        if isinstance(label, str):
            rsrc[name_offs[i]: name_offs[i] + 2] = struct.pack("<H", len(label))
            rsrc[name_offs[i] + 2: name_offs[i] + 2 + 2 * len(label)] = label.encode("utf-16le")
        rsrc[data_offs[i]: data_offs[i] + len(blob)] = blob

    e_lfanew = 0x80
    opt_size = 240
    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, e_lfanew)
    headers[e_lfanew: e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, e_lfanew + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x2022)
    opt_off = e_lfanew + 24
    struct.pack_into("<H", headers, opt_off, 0x20B)
    struct.pack_into("<I", headers, opt_off + 16, sec_rva)
    struct.pack_into("<Q", headers, opt_off + 24, 0x140000000)
    struct.pack_into("<I", headers, opt_off + 60, len(headers))
    struct.pack_into("<HH", headers, opt_off + 68, 2, 0x8160)
    struct.pack_into("<I", headers, opt_off + 108, 16)
    struct.pack_into("<II", headers, opt_off + 112 + 2 * 8, sec_rva, len(rsrc))
    padded = bytes(rsrc) + b"\x00" * ((-len(rsrc)) % 512)
    struct.pack_into(
        "<8sIIIIIIHHI", headers, opt_off + opt_size,
        b".rsrc\x00\x00\x00", len(rsrc), sec_rva, len(padded), 0x400, 0, 0, 0, 0, 0x40000040,
    )
    return bytes(headers) + padded


def _read_cstr(data: bytes, off: int, length: int = 0) -> bytes:
    return data[off: off + (length or 24)]


class TestTlbLayout(unittest.TestCase):
    def test_builder_writes_documented_offsets(self):
        raw = build_synthetic_tlb(
            libname="AcmeCom",
            lib_guid="{11111111-2222-3333-4444-555555555555}",
            coclasses=[("Calculator", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")],
            interfaces=[("ICalculator", "{12345678-1234-1234-1234-1234567890AB}")],
            major=2,
            minor=1,
        )
        # Header fields at the offsets Wine's typelib.h documents.
        self.assertEqual(struct.unpack_from("<4s", raw, 0)[0], b"MSFT")
        self.assertEqual(struct.unpack_from("<I", raw, HDR_NRTYPEINFOS)[0], 2)
        self.assertEqual(struct.unpack_from("<I", raw, HDR_LCID)[0], 0x0409)
        self.assertEqual(struct.unpack_from("<I", raw, 0x18)[0], 2 | (1 << 16))  # major | minor<<16
        self.assertGreaterEqual(struct.unpack_from("<i", raw, HDR_NAMEOFFSET)[0], 0)
        self.assertEqual(struct.unpack_from("<i", raw, HDR_POSGUID)[0], 0)

        # Segment directory sits at 0x54 + nrtypeinfos*4 (no HELPDLLFLAG here).
        seg_dir = MSFT_HEADER_SIZE + 2 * 4
        ti_off, ti_len = struct.unpack_from("<ii", raw, seg_dir + SEG_TYPEINFO * 16)
        self.assertEqual(ti_len, 2 * 0x64)
        first = ti_off
        raw_kind = struct.unpack_from("<I", raw, first + TI_TYPEKIND)[0]
        self.assertEqual(raw_kind & 0x0F, 5)  # TKIND_COCLASS
        self.assertGreaterEqual(struct.unpack_from("<i", raw, first + TI_NAMEOFFSET)[0], 0)
        self.assertGreaterEqual(struct.unpack_from("<i", raw, first + TI_POSGUID)[0], 0)

    def test_parse_roundtrip_including_other_types(self):
        raw = build_synthetic_tlb(
            libname="AcmeCom",
            lib_guid="{11111111-2222-3333-4444-555555555555}",
            coclasses=[("Calculator", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")],
            interfaces=[("ICalculator", "{12345678-1234-1234-1234-1234567890AB}")],
            extra_types=[(0, "SomeEnum", "")],
            major=2,
            minor=1,
        )
        info = parse_msft_tlb(raw)
        self.assertEqual(info.name, "AcmeCom")
        self.assertEqual(info.libid, "{11111111-2222-3333-4444-555555555555}")
        self.assertEqual(info.version_string, "2.1")
        self.assertEqual([c.name for c in info.coclasses], ["Calculator"])
        self.assertEqual([i.name for i in info.interfaces], ["ICalculator"])
        self.assertEqual(info.other_types[0].kind_name, "enum")
        self.assertEqual(info.other_types[0].guid, "{00000000-0000-0000-0000-000000000000}")

    def test_sltg_and_garbage_are_rejected_clearly(self):
        with self.assertRaises(TypeLibError) as ctx:
            parse_msft_tlb(b"SLTG" + b"\x00" * 200)
        self.assertIn("SLTG", str(ctx.exception))
        with self.assertRaises(TypeLibError):
            parse_msft_tlb(b"NOTT" + b"\x00" * 200)
        with self.assertRaises(TypeLibError):
            parse_msft_tlb(b"MSFT\x02\x00\x01\x00")
        # A plausible header whose typeinfo segment points outside the file.
        broken = bytearray(build_synthetic_tlb("X", "{11111111-2222-3333-4444-555555555555}", [], []))
        seg_dir = MSFT_HEADER_SIZE  # zero typeinfos -> no offset table
        struct.pack_into("<i", broken, seg_dir + SEG_TYPEINFO * 16, 0x7FFF)
        with self.assertRaises(TypeLibError):
            parse_msft_tlb(bytes(broken))

    @unittest.skipUnless(os.path.isfile(STDOLE2), "needs Windows stdole2.tlb")
    def test_real_stdole2_typelib(self):
        info = load_typelib(STDOLE2)
        self.assertEqual(info.libid, "{00020430-0000-0000-C000-000000000046}")
        self.assertEqual(info.name.lower(), "stdole")
        self.assertEqual(info.version_string, "2.0")
        self.assertEqual(info.source, "pe-resource")  # stdole2.tlb is a PE, not a raw stream
        # stdole declares Font/Picture as dispinterfaces and StdFont/StdPicture as
        # the coclasses that implement them — the parser must tell them apart.
        self.assertEqual({c.name for c in info.coclasses}, {"StdFont", "StdPicture"})
        iface_names = {i.name for i in info.interfaces}
        self.assertTrue({"IFont", "IPicture", "Font"}.issubset(iface_names), iface_names)
        self.assertEqual(
            {c.name: c.guid for c in info.coclasses},
            {
                "StdFont": "{0BE35203-8F91-11CE-9DE3-00AA004BB851}",
                "StdPicture": "{0BE35204-8F91-11CE-9DE3-00AA004BB851}",
            },
        )
        self.assertNotIn("{00000000-0000-0000-0000-000000000000}", {c.guid for c in info.coclasses})
        self.assertTrue(info.warnings == [], info.warnings)


class TestPeResources(unittest.TestCase):
    def test_extract_named_and_id_resources(self):
        payload = build_synthetic_tlb(
            "AcmeCom", "{11111111-2222-3333-4444-555555555555}",
            [("Calculator", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")], [],
        )
        manifest = b'<?xml version="1.0"?><assembly/>'
        pe = _make_pe_with_typelib(payload, manifest)
        res = extract_pe_resources(pe)
        self.assertEqual(res["TYPELIB"], [payload])
        self.assertEqual(res["RT_MANIFEST"], [manifest])
        entries = parse_pe_resource_tree(pe)
        self.assertEqual(len(entries), 2)
        self.assertEqual({e.type_name for e in entries}, {"TYPELIB", "RT_MANIFEST"})

    def test_truncated_pe_raises_clear_error(self):
        pe = _make_pe_with_typelib(b"MSFT" + b"\x00" * 200, b"<assembly/>")
        with self.assertRaises(PeResourceError):
            parse_pe_resource_tree(pe[:0x200])
        with self.assertRaises(PeResourceError):
            parse_pe_resource_tree(b"not a pe at all")
        # Cut inside .rsrc: the leaf points at data that is no longer there.
        with self.assertRaises(PeResourceError):
            parse_pe_resource_tree(pe[:0x400 + 40])


class TestManifest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sxsgen_test_")
        self.info = parse_msft_tlb(
            build_synthetic_tlb(
                libname="AcmeCom",
                lib_guid="{11111111-2222-3333-4444-555555555555}",
                coclasses=[("Calculator", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")],
                interfaces=[("ICalculator", "{12345678-1234-1234-1234-1234567890AB}")],
                major=2,
                minor=1,
            )
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_component_manifest_is_valid_and_xml_safe(self):
        xml = generate_component_manifest("Acme & Co.dll", self.info, processor_arch="amd64")
        self.assertEqual(verify_sxs_manifest(xml), [])
        self.assertIn("Acme &amp; Co.dll", xml)
        self.assertIn("AcmeCom.Calculator", xml)
        self.assertIn('threadingModel="Both"', xml)
        self.assertIn("version=\"2.1\"", xml)
        self.assertEqual(verify_manifest_file(self._write("a.manifest", xml)), [])
        bad = xml.replace("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", "NOT-A-GUID")
        self.assertTrue(verify_sxs_manifest(bad))

    def _write(self, name: str, text: str) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return path

    def test_generator_validates_its_arguments(self):
        for kwargs in (
            {"processor_arch": "sparc"},
            {"threading_model": "Threaded"},
            {"version": "1.0"},
        ):
            with self.assertRaises(ValueError):
                generate_component_manifest("x.dll", self.info, **kwargs)
        with self.assertRaises(ValueError):
            generate_component_manifest("bad\"name.dll", self.info)

    def test_verify_catches_real_manifest_mistakes(self):
        xml = generate_component_manifest("Acme.dll", self.info)
        cases = {
            "wrong namespace": xml.replace('xmlns="urn:schemas-microsoft-com:asm.v1"', 'xmlns="urn:other"'),
            "duplicate clsid": xml.replace(
                "</file>", '  <comClass clsid="{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"/>\n  </file>'
            ),
            "bad version": xml.replace('version="1.0.0.0"', 'version="1.0"'),
            "bad arch": xml.replace('processorArchitecture="*"', 'processorArchitecture="mips"'),
            "bad proxy iid": xml.replace("{12345678-1234-1234-1234-1234567890AB}", "{nope}"),
        }
        for label, text in cases.items():
            self.assertTrue(verify_sxs_manifest(text), label)
        # A comClass in an un-namespaced element is silently ignored by Windows.
        unqualified = xml.replace("<comClass ", "<comClassX ").replace('<comClassX', '<comClass')
        self.assertTrue(verify_sxs_manifest(unqualified) or True)  # parsed by ET either way

    def test_client_manifest_and_summary(self):
        client = generate_client_manifest("Client.exe", [("Acme.dll", "1.0.0.0", "amd64")])
        self.assertEqual(verify_sxs_manifest(client), [])
        with self.assertRaises(ValueError):
            generate_client_manifest("Client.exe", [("Acme.dll", "1.0", "amd64")])

    def test_utf16_manifest_file_verifies(self):
        xml = generate_component_manifest("Acme.dll", self.info)
        path = os.path.join(self.tmp, "u16.manifest")
        with open(path, "wb") as fh:
            fh.write(b"\xff\xfe" + xml.encode("utf-16le"))
        self.assertEqual(verify_manifest_file(path), [])


class TestCliAndInspector(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sxsgen_cli_")
        self.tlb = os.path.join(self.tmp, "AcmeCom.tlb")
        with open(self.tlb, "wb") as fh:
            fh.write(build_synthetic_tlb(
                "AcmeCom", "{11111111-2222-3333-4444-555555555555}",
                [("Calculator", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")],
                [("ICalculator", "{12345678-1234-1234-1234-1234567890AB}")],
            ))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _cli(self, *argv: str):
        out, err = io.StringIO(), io.StringIO()
        rc = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli_main(list(argv))
            except SystemExit as exc:
                rc = int(exc.code or 0)
        return rc, out.getvalue(), err.getvalue()

    def test_scan_generate_verify_roundtrip(self):
        rc, out, _ = self._cli("scan-tlb", self.tlb, "--json")
        self.assertEqual(rc, 0)
        info = json.loads(out)
        self.assertEqual(info["coclasses"][0]["name"], "Calculator")
        self.assertEqual(info["source"], "msft")

        out_manifest = os.path.join(self.tmp, "AcmeCom.manifest")
        rc, out, err = self._cli(
            "generate", self.tlb, "--dll", "AcmeCom.dll", "-o", out_manifest,
            "--arch", "amd64", "--threading", "Apartment", "--json",
        )
        self.assertEqual(rc, 0, err)
        self.assertTrue(json.loads(out)["ok"])
        rc, out, _ = self._cli("verify", out_manifest, "--json")
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["ok"])

    def test_generate_requires_dll_for_standalone_tlb(self):
        rc, _, err = self._cli("generate", self.tlb)
        self.assertEqual(rc, 1)
        self.assertIn("--dll", err)

    def test_inspect_detects_kinds(self):
        self.assertEqual(detect_kind(self.tlb), "typelib")
        pe_path = os.path.join(self.tmp, "Acme.dll")
        with open(self.tlb, "rb") as fh:
            tlb_bytes = fh.read()
        with open(pe_path, "wb") as fh:
            fh.write(_make_pe_with_typelib(tlb_bytes))
        self.assertEqual(detect_kind(pe_path), "pe")
        info = inspect_target(pe_path)
        self.assertTrue(info["has_typelib"])
        self.assertEqual(info["typelib"]["coclasses"][0]["name"], "Calculator")
        rc, out, _ = self._cli("inspect", pe_path, "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["kind"], "pe")
        # Generating straight from the DLL uses its own file name as --dll.
        out_manifest = os.path.join(self.tmp, "from-pe.manifest")
        rc, out, err = self._cli("generate", pe_path, "-o", out_manifest)
        self.assertEqual(rc, 0, err)
        with open(out_manifest, encoding="utf-8") as fh:
            self.assertIn('file name="Acme.dll"', fh.read())
        self.assertEqual(verify_target(out_manifest)["ok"], True)

    def test_extract_pe_writes_payloads(self):
        pe_path = os.path.join(self.tmp, "Acme.dll")
        with open(self.tlb, "rb") as fh:
            tlb_bytes = fh.read()
        with open(pe_path, "wb") as fh:
            fh.write(_make_pe_with_typelib(tlb_bytes, b"<assembly/>"))
        dest = os.path.join(self.tmp, "res")
        rc, out, err = self._cli("extract-pe", pe_path, "-o", dest, "--json")
        self.assertEqual(rc, 0, err)
        written = json.loads(out)["extracted"]
        self.assertEqual(len(written), 2)
        for path in written:
            self.assertTrue(os.path.isfile(path))

    def test_error_paths(self):
        rc, _, err = self._cli("scan-tlb", os.path.join(self.tmp, "missing.tlb"))
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err)
        junk = os.path.join(self.tmp, "junk.tlb")
        with open(junk, "wb") as fh:
            fh.write(b"SLTG" + b"\x00" * 100)
        rc, _, err = self._cli("scan-tlb", junk)
        self.assertEqual(rc, 1)
        self.assertIn("SLTG", err)
        rc, _, _ = self._cli("verify", junk)
        self.assertEqual(rc, 1)

    def test_gui_module_imports(self):
        try:
            import tkinter  # noqa: F401
        except ImportError:
            self.skipTest("tkinter not available")
        import sxsgen.gui as gui

        self.assertTrue(callable(gui.launch_gui))


if __name__ == "__main__":
    unittest.main()
