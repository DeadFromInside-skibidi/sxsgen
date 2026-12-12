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
| `sxsgen/peres.py` | Windows PE32/PE32+ `.rsrc` directory traverser extracting `RT_MANIFEST` (`24`) and named `"TYPELIB"` resources, with bounds-checked walking |
| `sxsgen/manifest.py` | Generates component `<assembly>` / `<comClass>` / `<typelib>` manifests & client `<dependentAssembly>` manifests + structural validator |
| `sxsgen/inspector.py` | `detect_kind`, `inspect_target`, `verify_target` shared by CLI, GUI and CI |
| `sxsgen/gui.py` | Tkinter desktop app (TypeLib / Resources / Manifest) |
| `sxsgen/__main__.py` | CLI entrypoint (`scan-tlb`, `generate`, `verify`, `extract-pe`, `inspect`, `gui`) |

---

## ⚙️ Core Logic Explained

1. **`MSFT` Binary Segment Decoding (`sxsgen.tlb`)**: Reads the 0x54-byte `MSFT_Header` (TypeInfo count at `0x20`, version at `0x18`, TypeLib GUID offset at `0x08`, library name offset at `0x38`), then the TypeInfo offset table, then the 15-entry segment directory at `0x54 + nr_typeinfos * 4` (plus 4 bytes when `varflags & HELPDLLFLAG`). Segment `0` holds 100-byte `MSFT_TypeInfoBase` records (`typekind` nibble at `0x00`, `posguid` at `0x2C`, `NameOffset` at `0x34`), segment `5` holds GUIDs, and segment `7` holds `MSFT_NameIntro` (12-byte intro + UTF-8 identifiers).
2. **3-Level PE `.rsrc` Traversal (`sxsgen.peres`)**: Maps `IMAGE_DIRECTORY_ENTRY_RESOURCE` RVA through section headers and traverses Type (`ID 24` or UTF-16LE `"TYPELIB"`) → Name/ID → Language leaf records without loading DLLs into memory (`LoadLibrary` is never called).
3. **SxS XML & GUID Validation (`sxsgen.manifest`)**: Emits `urn:schemas-microsoft-com:asm.v1` XML tying `<comInterfaceExternalProxyStub>` to Windows' standard `oleaut32` stub (`{00020424-0000-0000-C000-000000000046}`), and validates GUID regex `{8-4-4-4-12}`, duplicates, and `threadingModel` (`Apartment`/`Free`/`Both`/`Neutral`).

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/sxsgen

# 1. Inspect CLSIDs & IIDs inside a TypeLib (or a DLL that embeds one)
sxsgen scan-tlb MyCom.tlb

# 2. Generate a Reg-Free COM .manifest for MyCom.dll
sxsgen generate MyCom.tlb --dll MyCom.dll -o MyCom.manifest --arch amd64 --threading Both

# 2b. No .tlb file? Read the embedded TYPELIB resource straight out of the DLL\.
sxsgen generate MyCom.dll -o MyCom.manifest --typelib-resource 1

# 3. Validate SxS manifest XML & extract embedded PE resources
sxsgen verify MyCom.manifest
sxsgen extract-pe MyCom.dll -o extracted

# 4. Ask what a file is
sxsgen inspect MyCom.dll --json
```

<details>
<summary>📋 Sample Output (<code>sxsgen scan-tlb</code> on the real Windows <code>stdole2.tlb</code>)</summary>

```text
TypeLib:  stdole 2.0  {00020430-0000-0000-C000-000000000046}
Source:   pe-resource   LCID 0x0409
CoClasses (2):
  StdFont                  {0BE35203-8F91-11CE-9DE3-00AA004BB851}
  StdPicture               {0BE35204-8F91-11CE-9DE3-00AA004BB851}
Interfaces (8):
  IUnknown                 {00000000-0000-0000-C000-000000000046}  [interface]
  IDispatch                {00020400-0000-0000-C000-000000000046}  [interface]
  IFont                    {BEF6E002-A874-101A-8BBA-00AA00300CAB}  [interface]
  ...
Other types (32):
  GUID                     [record]
  DISPOLE_COLOR            [alias]
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `sxsgen scan-tlb <tlb>` | `--json` | List TypeLib GUID, version, CoClasses, and Interfaces. Accepts a raw `.tlb` or a PE that embeds one |
| `sxsgen generate <tlb>` | `--dll <name>`, `-o <out>`, `--arch`, `--threading`, `--assembly-name`, `--assembly-version`, `--progid-prefix`, `--typelib-resource`, `--no-interfaces`, `--json` | Emit Windows Reg-Free COM `<assembly>` manifest XML. Validated before it is written, then read back |
| `sxsgen verify <manifest…>` | `--json` | Validate one or more SxS XML files (namespaces, GUIDs, duplicates, threading models, ProgIDs, versions). Exits `1` on error |
| `sxsgen extract-pe <pe>` | `-o <dir>`, `--json` | List every `.rsrc` entry and extract the `RT_MANIFEST` / `TYPELIB` payloads |
| `sxsgen inspect <file>` | `--json` | Describe a `.tlb`, a PE's resource tree, or a manifest |
| `sxsgen gui` | — | Open the desktop GUI (also `sxsgen-gui`) |

Exit codes: `0` = OK, `1` = validation or input error (`ERROR: …` on stderr).

### What `generate` guarantees

1. Every GUID, version, `threadingModel`, `processorArchitecture` and file name is validated **before** anything is written.
2. Attribute values are XML-escaped, so `Acme & Co.dll` cannot produce broken XML.
3. The written file is parsed back and re-validated; a manifest that would not load is refused.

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

## 🖥️ Desktop GUI

```powershell
sxsgen gui     # or: sxsgen-gui
```

| Tab | What it does |
|---|---|
| **TypeLib** | Open a `.tlb` (or a DLL/OCX), list CoClasses/interfaces, then generate and save a manifest with the arch/threading you pick |
| **Resources** | List a PE's `.rsrc` tree and extract `RT_MANIFEST`/`TYPELIB` payloads to a folder |
| **Manifest** | Open a manifest and lint it with the same rules as `sxsgen verify` |

Long operations run on a worker thread, so the window stays responsive.

---

## ⚠️ Limitations & FAQ

<details>
<summary><strong>What SxSGen does not do</strong></summary>

- **No registry writes and no `regsvr32`.** That is the point: the manifest replaces the registry entries.
- **SLTG typelibs are not supported.** They come from the pre-VS6 `ICreateTypeLib`. The tool says so by name and suggests regenerating with `midl` or passing the DLL instead.
- **TypeKind labels are best-effort.** Only the low nibble of the record's `typekind` field is `TKIND_*`; the upper bits carry alignment. `StdFont`/`StdPicture` come out as coclasses correctly, but a dual interface may be reported as `alias`.
- **A manifest cannot fix a registration the loader never sees.** The assembly must be next to the `.exe` (or in WinSxS) and the element must carry the `asm.v1` namespace; `sxsgen verify` flags the namespace mistake explicitly.
- **Signing is out of scope.** Authenticode-sign the `.exe` after its embedded manifest is final.

</details>

<details>
<summary><strong>Why does Windows still ignore my manifest?</strong></summary>

1. Run `sxsgen verify My.manifest` — it catches a missing `asm.v1` namespace, bad GUIDs, duplicate CLSIDs and invalid `threadingModel` values.
2. The component manifest must be named `<dll>.manifest` next to the DLL, or embedded in the DLL as resource id 2.
3. The *client* manifest must embed a `<dependentAssembly>` that names the assembly exactly as in the component manifest.
4. The bitness must match: an `amd64` app cannot load an `x86` component under Reg-Free COM.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/sxsgen
cd sxsgen
pip install -e .
python -m unittest discover -s tests -v
```

The suite is offline (synthetic `MSFT` typelibs and synthetic PE images). On Windows it also parses the real `C:\Windows\System32\stdole2.tlb` and asserts its known TypeLib GUID and `StdFont`/`StdPicture` CLSIDs, and extracts resources from a real system DLL.

## 📄 License

[MIT](LICENSE)
