<div align="center">

# 🧩 SxSGen

### Pure-Python Windows Registry-Free COM & Side-by-Side (SxS) `.manifest` Generator

*Parse `MSFT` binary TypeLibs (`.tlb`) and PE `.rsrc` resources to generate and validate Reg-Free COM `<comClass>` / `<typelib>` / `<dependentAssembly>` manifests without Windows registry writes*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Pure Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## ⚡ Quick Start

```powershell
pip install -e .
sxsgen scan-tlb MyCom.tlb
sxsgen generate MyCom.tlb --dll MyCom.dll -o MyCom.manifest --arch amd64
sxsgen verify MyCom.manifest
sxsgen extract-pe MyCom.dll
```

## 🧪 Testing

```powershell
python -m unittest discover -s tests -v
```
