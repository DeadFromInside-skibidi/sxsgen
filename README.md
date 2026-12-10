<div align="center">

# 🧩 SxSGen

### Pure-Python Windows Registry-Free COM & Side-by-Side (SxS) `.manifest` Generator

*Parse Microsoft `MSFT` binary TypeLibs (`.tlb`) and PE `.rsrc` resources (`RT_MANIFEST` & `TYPELIB`) to generate and validate Reg-Free COM `<comClass>` / `<typelib>` / `<dependentAssembly>` manifests without Windows registry writes*

[![CI](https://github.com/DeadFromInside-skibidi/sxsgen/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/sxsgen/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Windows COM/SxS](https://img.shields.io/badge/Domain-Reg--Free%20COM%20%2F%20SxS-0078D6?logo=windows&logoColor=white)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why SxSGen?](#-why-sxsgen) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI Reference](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

Normally, shipping a Windows app that relies on ActiveX/COM DLLs or `.ocx` plugins forces your installer to ask for Administrator UAC prompts and run `regsvr32 MyPlugin.dll` to scribble GUIDs all over the Windows Registry — which instantly breaks portable USB apps and causes DLL conflicts across versions. Windows actually has a built-in escape hatch called **Registry-Free COM (Side-by-Side `.manifest` XML files)**, where your app declares those GUIDs locally right next to the `.exe`. The catch is that hand-writing that XML without typos is miserable.

**SxSGen** solves this statically in pure Python: it reads binary `.tlb` TypeLib metadata (or pulls `TYPELIB` / `RT_MANIFEST` resources straight out of `.dll` / `.ocx` PE sections), extracts every CoClass CLSID, ProgID, Interface IID, and TypeLib GUID, writes valid Windows SxS XML manifests, and validates GUID syntax cleanly.

---

## 💡 Why SxSGen?

| Manual XML / `regsvr32` | SxSGen |
|---|---|
| `regsvr32` requires Admin rights & mutates global HKLM registry | Generates isolated Reg-Free COM `.manifest` files usable from normal user ZIPs |
| Hand-copying GUIDs from OLEView easily introduces invalid braces or duplicate CLSIDs | Parses binary `MSFT` `.tlb` segments cleanly and validates every GUID & `threadingModel` |
| Depends on Windows COM / Visual Studio isolated-COM wizard | Works on Windows, Linux, and macOS with pure Python stdlib |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    TLB["MyCom.tlb (MSFT)"] -->|scan-tlb| PAR["sxsgen.tlb<br/>TypeInfo + GUID +<br/>Name Segment Reader"]
    DLL["MyCom.dll / .ocx"] -->|extract-pe| PE["sxsgen.peres<br/>PE .rsrc Tree Extractor<br/>(RT_MANIFEST &amp; TYPELIB)"]
    PAR --> GEN["sxsgen.manifest<br/>Generate Component &amp;<br/>Client SxS XML"]
    GEN -->|verify| VAL["GUID Format, asm.v1 NS,<br/>&amp; Duplicate CLSID Linter"]
```

| Module | Responsibility |
|---|---|
| `sxsgen/tlb.py` | Pure-Python Microsoft `MSFT` binary TypeLib (`.tlb`) parser & synthetic test builder |
| `sxsgen/peres.py` | Windows PE32/PE32+ `.rsrc` directory traverser extracting `RT_MANIFEST` (`24`) and named `"TYPELIB"` resources |
| `sxsgen/manifest.py` | Generates component `<assembly>` / `<comClass>` / `<typelib>` manifests & client `<dependentAssembly>` manifests + structural validator |
| `sxsgen/__main__.py` | CLI entrypoint (`scan-tlb`, `generate`, `verify`, `extract-pe`) |

---

## ⚙️ Core Logic Explained

1. **`MSFT` Binary Segment Decoding (`sxsgen.tlb`)**: Locates the 15-entry segment directory immediately after the fixed header and TypeInfo offset array (`0x54 + nr_typeinfos * 4`). Segment `0` stores 100-byte TypeInfo records (`TKIND_COCLASS`, `TKIND_INTERFACE`, `TKIND_DISPATCH`), segment `5` stores little-endian 16-byte GUIDs, and segment `7` stores `MSFT_NameIntro` (12-byte intro + UTF-8 identifiers).
2. **3-Level PE `.rsrc` Traversal (`sxsgen.peres`)**: Maps `IMAGE_DIRECTORY_ENTRY_RESOURCE` RVA through section headers and traverses Type (`ID 24` or UTF-16LE `"TYPELIB"`) → Name/ID → Language leaf records without loading DLLs into memory (`LoadLibrary` is never called).
3. **SxS XML & GUID Validation (`sxsgen.manifest`)**: Emits `urn:schemas-microsoft-com:asm.v1` XML tying `<comInterfaceExternalProxyStub>` to Windows' standard `oleaut32` stub (`{00020424-0000-0000-C000-000000000046}`), and validates GUID regex `{8-4-4-4-12}`, duplicates, and `threadingModel` (`Apartment`/`Free`/`Both`/`Neutral`).

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/sxsgen

# 1. Inspect CLSIDs & IIDs inside a TypeLib
sxsgen scan-tlb MyCom.tlb

# 2. Generate a Reg-Free COM .manifest for MyCom.dll
sxsgen generate MyCom.tlb --dll MyCom.dll -o MyCom.manifest --arch amd64 --threading Both

# 3. Validate SxS manifest XML & extract embedded PE resources
sxsgen verify MyCom.manifest
sxsgen extract-pe MyCom.dll
```

<details>
<summary>📋 Sample Output (<code>sxsgen scan-tlb</code>, <code>generate</code> &amp; <code>verify</code>)</summary>

```text
TypeLib Demo 1.0 {11111111-2222-3333-4444-555555555555}
  CoClasses: [('Foo', '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}')]
  Interfaces: [('IFoo', '{12345678-1234-1234-1234-1234567890AB}')]
Generated SxS manifest -> Demo.manifest
Manifest SxS OK
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `sxsgen scan-tlb <tlb>` | — | List TypeLib GUID, version, CoClasses, and Interfaces |
| `sxsgen generate <tlb>` | `--dll <name>` *(req)*, `-o <out>`, `--arch`, `--threading` | Emit Windows Reg-Free COM `<assembly>` manifest XML |
| `sxsgen verify <manifest>` | — | Validate XML namespaces, GUID syntax, duplicates & threading models (exit `1` on error) |
| `sxsgen extract-pe <pe>` | — | Count & extract embedded `RT_MANIFEST` and `TYPELIB` streams from PE `.rsrc` |

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Generate & lint Reg-Free COM manifest
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/sxsgen
    sxsgen generate build/MyCom.tlb --dll MyCom.dll -o dist/MyCom.manifest
    sxsgen verify dist/MyCom.manifest
```

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/sxsgen
cd sxsgen
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
