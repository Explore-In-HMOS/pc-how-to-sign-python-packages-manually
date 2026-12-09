> **Note:** To access all shared projects, get information about environment setup, and view other guides, please visit [Explore-In-HMOS Index](https://github.com/Explore-In-HMOS/hmos-index).

# How To Sign Python Packages Manually

**How To Sign Python Packages Manually** demonstrates how to make Python packages with native code load on HarmonyOS PC.
HarmonyOS PC only loads native files (`.so` libraries and programs) that carry a code signature. Wheels from PyPI are not
signed, so `import numpy` can fail with `Error loading shared library ...: Permission denied`.

The project is a small Python tool, **hmpy-sign**, that finds every unsigned ELF file in a virtual environment or folder
and adds a self-signature. It works with any pip version (also after `pip install --upgrade pip`, which removes
Harmonybrew's automatic signing), with uv, and with any Python, not only Harmonybrew's. Install it into the active virtual
environment with `python -m pip install <this folder>` (needs an internet connection to download `setuptools`), or run it
without installing: `PYTHONPATH=<this folder> python -m hmpy_sign`.

# Preview

<div>
  <img src="screenshots/1.jpeg" width="49%" />
  <img src="screenshots/2.jpeg" width="49%" />
</div>

# Use Cases

- Fixing `Permission denied` when importing numpy, pandas, pillow, psutil, pyzmq or any package with native code: run `hmpy-sign`.
- Checking a virtual environment for unsigned files without changing anything: `hmpy-sign --check` (exit code 1 if something is unsigned).
- Installing packages and signing them in one step: `hmpy-pip install numpy pandas`.
- Making native programs from wheels, such as `ruff`, `uv` and `ninja`, runnable. Harmonybrew's pip signs only `.so` files in site-packages, not programs in `bin/`.
- Signing packages installed by uv or by a self-built Python, which never get Harmonybrew's automatic signing: `hmpy-sign ~/my-project/.venv`.
- Signing a single file or any folder, for example native code you built yourself.

# Tech Stack

- **Language:** Python 3.10 or newer (tested with Harmonybrew Python 3.12.16, 3.13.18, 3.14.7, 3.15.0 and a self-built Python 3.14.8)
- **Tools:** HiShell, pip
- **Libraries:**
  - **Python standard library:** Used to find ELF files and read their sections (`sysconfig`, `os`, `struct`, `hashlib`, `argparse`, `subprocess`).
  - **selfsign.py:** Signing algorithm from [hqzing/ohos-selfsign](https://github.com/hqzing/ohos-selfsign) (0BSD), included unchanged.

# Directory Structure

```text
how-to-sign-python-packages-manually/
├── hmpy_sign/
│   ├── __init__.py          
│   ├── __main__.py          
│   ├── pip_wrapper.py       
│   └── selfsign.py          
├── screenshots/           
├── pyproject.toml           
├── LICENSE
└── README.md
```

# Constraints and Restrictions

## Supported Devices

- HarmonyOS PC (tested on HUAWEI MateBook, HarmonyOS 7.0.0)

# License

**How To Sign Python Packages Manually** is distributed under the terms of the MIT License.
See the [LICENSE](./LICENSE) for more information.
