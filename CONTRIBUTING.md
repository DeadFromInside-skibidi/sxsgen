# Contributing to SxSGen

Thanks for helping improve **SxSGen**! Keep `MSFT` `.tlb` parsing, PE `.rsrc` traversal, and SxS XML generation pure-Python stdlib without Windows COM calls.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/sxsgen
cd sxsgen
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `sxsgen/tlb.py` | Microsoft `MSFT` binary TypeLib (`.tlb`) parser & synthetic test builder |
| `sxsgen/peres.py` | PE32/PE32+ `.rsrc` reader extracting `RT_MANIFEST` & `TYPELIB` |
| `sxsgen/manifest.py` | Reg-Free COM component/client SxS XML generator & GUID linter |
| `sxsgen/__main__.py` | `sxsgen` CLI entrypoint |
