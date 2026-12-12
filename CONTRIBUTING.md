# Contributing to SxSGen

Thanks for helping improve **SxSGen**! Keep `MSFT` `.tlb` parsing, PE `.rsrc` traversal, and SxS XML generation pure-Python stdlib without Windows COM calls.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/sxsgen
cd sxsgen
pip install -e .
python -m unittest discover -s tests -v
```

## CLI Smoke Check

```powershell
sxsgen scan-tlb C:\Windows\System32\stdole2.tlb
sxsgen generate C:\Windows\System32\stdole2.tlb --dll stdole2.dll -o stdole.manifest
sxsgen verify stdole.manifest
sxsgen extract-pe C:\Windows\System32\stdole2.tlb -o extracted
sxsgen gui
```

## Codebase Map

| Module | Role |
|---|---|
| `sxsgen/tlb.py` | Microsoft `MSFT` binary TypeLib (`.tlb`) parser & layout-accurate synthetic builder |
| `sxsgen/peres.py` | PE32/PE32+ `.rsrc` reader extracting `RT_MANIFEST` & `TYPELIB` |
| `sxsgen/manifest.py` | Reg-Free COM component/client SxS XML generator & linter |
| `sxsgen/inspector.py` | `detect_kind`, `inspect_target`, `verify_target` shared by CLI, GUI and CI |
| `sxsgen/gui.py` | Tkinter desktop app (TypeLib / Resources / Manifest) |
| `sxsgen/__main__.py` | `sxsgen` CLI entrypoint |

## Guidelines

- **Zero runtime dependencies:** standard library only (Tkinter ships with CPython).
- **Offsets come from the header, not from the test builder.** `MSFT_Header`,
  `MSFT_TypeInfoBase` and `MSFT_SegDir` offsets in `tlb.py` are commented with
  the field they mirror in Wine's `dlls/oleaut32/typelib.h`. If you change one,
  cite the struct in the commit message and add a test that asserts the byte
  offset, not just a round-trip against our own writer.
- **Test against a real file.** The synthetic builder must stay layout-accurate
  so the parser is exercised against the documented format; Windows runs also
  parse `C:\Windows\System32\stdole2.tlb` and check its known GUIDs.
- **Bounds-check every read.** A truncated PE or typelib must raise
  `PeResourceError` / `TypeLibError` naming the offset, never `struct.error`,
  `IndexError`, or a short list.
- **Escape XML** for every interpolated value, and validate a manifest with
  `verify_sxs_manifest()` *before* writing it (then read it back).
- **No registry writes, no `regsvr32`, no `LoadLibrary`.** Everything is static.
- **Say what is not supported.** SLTG typelibs, Authenticode signing and
  runtime `CoCreateInstance` failures are out of scope and documented as such
  in the README and `--help`.
- **Line endings:** keep `.py`, `.toml`, `.yml`, `.md` files with LF (`\n`).
