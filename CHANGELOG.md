# Changelog

## 0.2.0

Correctness pass. The headline: **the MSFT TypeLib parser could not read a real
`.tlb` before this release** — its header and `MSFT_TypeInfoBase` offsets were
guesses that matched the synthetic test builder, so the round-trip tests passed
while every real file failed.

### Fixed

- **Wrong MSFT header offsets (`sxsgen/tlb.py`)**. The parser read the
  TypeInfo count from `0x14` (that field is `varflags`), the TypeLib GUID
  offset from `0x3C` (`helpfile`), the library name offset from `0x20`
  (`nrtypeinfos`) and the version from `0x24`/`0x26` (help-string fields).
  It now uses the layout in Wine's `dlls/oleaut32/typelib.h`: count `0x20`,
  version `0x18` (`major | minor << 16`), `posguid` `0x08`, `NameOffset` `0x38`,
  LCID `0x0C`, and a 0x54-byte fixed header.
- **Wrong `MSFT_TypeInfoBase` offsets**: `NameOffset` is at `0x34` and
  `posguid` at `0x2C` (the old code used `16` and `56`). The `typekind` value
  is masked with `0x0F` because the upper bits carry alignment.
- **`HELPDLLFLAG` shift**: when `varflags & 0x0100` is set (VB6-runtime
  typelibs with a help DLL), an extra 4-byte field precedes the TypeInfo offset
  table. The segment directory is now located at
  `0x54 + nrtypeinfos*4 + (4 if helpdll else 0)`.
- **TypeInfo offsets now come from the offset table**, not from an assumed
  fixed stride, with a bounds-checked fallback.
- **`.tlb` files that are actually PEs** (the `stdole2.tlb` shipped in
  `System32` is one) are detected and their `TYPELIB` resource is used instead
  of failing with "missing MSFT signature". `load_typelib()` handles both.
- **`SLTG` typelibs** produce a clear, actionable error instead of "not a
  TypeLib".
- **PE resource walker (`sxsgen/peres.py`)**: every directory header, entry,
  name string and data record is bounds-checked (capped at 4096 entries per
  directory and 64 MiB per resource), so a truncated or hostile PE raises
  `PeResourceError` instead of `struct.error`/`IndexError`. RVA mapping no
  longer maps a section's zero-filled tail onto the next section.
- **XML injection in generated manifests**: file names, assembly names,
  ProgIDs and interface names are escaped, so `Acme & Co.dll` no longer
  produces broken XML.
- **Generated manifests are validated before they are written** (and read back
  after), so `sxsgen generate` can no longer emit a manifest that
  `sxsgen verify` rejects. Invalid `--arch`, `--threading`, `--assembly-version`
  and empty typelibs fail with an explanation instead of writing a bad file.
- **`sxsgen verify` is a real lint now**: it also catches elements that lost
  the `asm.v1` namespace (invisible to the SxS loader), a non-`assembly` root,
  invalid `processorArchitecture`, malformed assembly versions, duplicated
  ProgIDs, `<comClass>` outside a `<file>`, non-numeric `resourceID` and
  invalid `proxyStubClsid32`. It also accepts UTF-16 (BOM) manifests.

### Added

- `sxsgen generate <dll>` reads the embedded `TYPELIB` resource directly, so a
  separate `.tlb` file is no longer required.
- `--assembly-name`, `--assembly-version`, `--progid-prefix`,
  `--typelib-resource` and `--no-interfaces` options.
- `sxsgen inspect <file> [--json]` for `.tlb`, PE and `.manifest` inputs, plus
  `sxsgen inspect`/`scan-tlb`/`verify`/`extract-pe` `--json` output.
- `sxsgen extract-pe -o DIR` actually writes the payloads out (it only counted
  them before).
- `pedep`-style shared inspector (`sxsgen/inspector.py`) used by the CLI, the
  GUI and CI: `detect_kind()`, `inspect_target()`, `verify_target()`.
- `sxsgen gui` / `sxsgen-gui`: Tkinter app with TypeLib, Resources and
  Manifest tabs; work runs on a worker thread.
- `TypeLibInfo.other_types` reports enums/records/aliases/modules, and
  `format_tlb_summary()` prints a readable report instead of a Python list.
- `verify_manifest_file()`, `manifest_summary()` and `generate_client_manifest()`
  argument validation.
- Tests grew from 2 to 17: documented header/TypeInfo offsets asserted on the
  builder output, layout round-trip, SLTG/garbage/out-of-range rejection, real
  `stdole2.tlb` (TypeLib GUID + `StdFont`/`StdPicture` CLSIDs), PE resource
  extraction and truncation, XML escaping, generator argument validation,
  six real verify failures, UTF-16 manifests, and CLI round-trips including
  `--json` and exit codes.

### Notes

- TypeKind classification uses the documented low nibble only; dual
  interfaces in `stdole2.tlb` are reported as `alias` (they are aliases of the
  `I*Disp` interfaces). CoClasses, which is what a Reg-Free COM manifest
  needs, are correct.
- No MSFT `SLTG` support, no Authenticode signing, and nothing is registered
  in the Windows registry — that is intentional.

## 0.1.0

Initial public release.

### Added
- `MSFT` binary TypeLib (`.tlb`) parser & synthetic test builder (`sxsgen.tlb`).
- Pure-Python PE `.rsrc` extractor for `RT_MANIFEST` and `TYPELIB` blobs (`sxsgen.peres`).
- Registry-Free COM component/client manifest XML generator and GUID/attribute validator (`sxsgen.manifest`).
- CLI (`sxsgen`) and test suite (`tests/test_sxsgen.py`, including host `shell32.dll` smoke check on Windows).
