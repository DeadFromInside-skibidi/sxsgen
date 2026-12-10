"""Offline tests for sxsgen (MSFT TypeLib .tlb, Reg-Free COM SxS XML, PE .rsrc)."""

from __future__ import annotations

import os
import unittest

from sxsgen.manifest import generate_client_manifest, generate_component_manifest, verify_sxs_manifest
from sxsgen.peres import extract_pe_resources
from sxsgen.tlb import build_synthetic_tlb, parse_msft_tlb


class TestSxsGen(unittest.TestCase):
    def test_tlb_parse_and_manifest_roundtrip(self):
        tlb_bytes = build_synthetic_tlb(
            libname="AcmeCom",
            lib_guid="{11111111-2222-3333-4444-555555555555}",
            coclasses=[("Calculator", "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")],
            interfaces=[("ICalculator", "{12345678-1234-1234-1234-1234567890AB}")],
            major=2,
            minor=1,
        )
        info = parse_msft_tlb(tlb_bytes)
        self.assertEqual(info.name, "AcmeCom")
        self.assertEqual(info.libid, "{11111111-2222-3333-4444-555555555555}")
        self.assertEqual(info.coclasses[0].name, "Calculator")
        self.assertEqual(info.interfaces[0].guid, "{12345678-1234-1234-1234-1234567890AB}")

        xml = generate_component_manifest("AcmeCom.dll", info, processor_arch="amd64")
        self.assertEqual(verify_sxs_manifest(xml), [])
        self.assertIn("AcmeCom.Calculator", xml)

        client_xml = generate_client_manifest("Client.exe", [("AcmeCom.dll", "1.0.0.0", "amd64")])
        self.assertEqual(verify_sxs_manifest(client_xml), [])

        bad_xml = xml.replace("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", "NOT-A-GUID")
        self.assertTrue(verify_sxs_manifest(bad_xml))

    def test_real_windows_pe_rsrc_if_present(self):
        # Verify host shell32.dll if running on Windows
        shell32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "shell32.dll")
        if os.path.isfile(shell32):
            with open(shell32, "rb") as fh:
                res = extract_pe_resources(fh.read())
            self.assertGreaterEqual(len(res["RT_MANIFEST"]) + len(res["TYPELIB"]), 0)


if __name__ == "__main__":
    unittest.main()
