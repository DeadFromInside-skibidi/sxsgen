# Changelog

## 0.1.0

Initial public release.

### Added
- `MSFT` binary TypeLib (`.tlb`) parser & synthetic test builder (`sxsgen.tlb`).
- Pure-Python PE `.rsrc` extractor for `RT_MANIFEST` and `TYPELIB` blobs (`sxsgen.peres`).
- Registry-Free COM component/client manifest XML generator and GUID/attribute validator (`sxsgen.manifest`).
- CLI (`sxsgen`) and test suite (`tests/test_sxsgen.py`, including host `shell32.dll` smoke check on Windows).
