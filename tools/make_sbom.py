#!/usr/bin/env python3
"""Write a CycloneDX 1.5 SBOM of the image's Python environment, including the
native code bundled inside wheels (markitdown spec §9.2 licence ledger,
MID-C5 / REQ-MID-027).

Run INSIDE the built image, so the components are the x86_64 wheels that
actually ship (stdlib only; prints JSON to stdout):

    docker run --rm --platform linux/amd64 markdown-for-agents:<tag> \
        python /app/../tools/make_sbom.py            # if tools/ is mounted, or:
    docker run --rm --platform linux/amd64 -v "$PWD/tools:/tools:ro" \
        markdown-for-agents:<tag> python /tools/make_sbom.py > docs/sbom/<file>.json

Package scanners see Python distributions but not the native libraries
vendored inside them: PDFium inside pypdfium2 and the image codecs inside
Pillow. Those are read from each package's own version reporting and listed
as separate components so a CVE in, say, libjpeg-turbo or PDFium is
traceable to this image. pypdfium2 is imported here only to read its version;
the conversion worker never imports it (MID-C5).
"""

import importlib.metadata as md
import json
import platform
import sys


def _licence(dist) -> str:
    meta = dist.metadata
    expr = meta.get("License-Expression")
    if expr:
        return expr
    classifiers = [c.split(" :: ")[-1] for c in meta.get_all("Classifier") or []
                   if c.startswith("License ::")]
    if classifiers:
        return " OR ".join(sorted(set(classifiers)))
    value = (meta.get("License") or "").strip().splitlines()
    return value[0][:80] if value else "UNKNOWN"


def python_components() -> list[dict]:
    out = []
    for dist in sorted(md.distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        out.append({
            "type": "library",
            "name": name,
            "version": dist.version,
            "purl": f"pkg:pypi/{name.lower().replace('_', '-')}@{dist.version}",
            "licenses": [{"license": {"name": _licence(dist)}}],
        })
    return out


def native_components() -> list[dict]:
    out = []

    import pypdfium2.version as pdfium_version  # noqa: PLC0415 - read only; never in the worker

    out.append({"type": "library", "name": "pdfium",
                "version": str(pdfium_version.PDFIUM_INFO),
                "description": f"bundled in pypdfium2 {pdfium_version.PYPDFIUM_INFO}"})

    from PIL import Image, features  # noqa: PLC0415

    for feature in ("libjpeg_turbo", "zlib", "libtiff", "webp", "freetype2",
                    "littlecms2", "openjpeg", "raqm", "fribidi", "harfbuzz", "avif"):
        try:
            version = features.version(feature)
        except Exception:  # noqa: BLE001 - feature unknown to this Pillow
            version = None
        if version:
            out.append({"type": "library", "name": feature, "version": version,
                        "description": f"bundled in pillow {Image.__version__}"})

    import pyexpat  # noqa: PLC0415

    out.append({"type": "library", "name": "expat",
                "version": pyexpat.EXPAT_VERSION.split("_", 1)[-1],
                "description": f"CPython {platform.python_version()} pyexpat"})

    import ctypes  # noqa: PLC0415
    import ctypes.util  # noqa: PLC0415

    path = ctypes.util.find_library("seccomp")
    if path:
        lib = ctypes.CDLL(path)
        lib.seccomp_version.restype = ctypes.c_void_p

        class _Ver(ctypes.Structure):
            _fields_ = [("major", ctypes.c_uint), ("minor", ctypes.c_uint),
                        ("micro", ctypes.c_uint)]

        ver = ctypes.cast(lib.seccomp_version(), ctypes.POINTER(_Ver)).contents
        out.append({"type": "library", "name": "libseccomp",
                    "version": f"{ver.major}.{ver.minor}.{ver.micro}",
                    "description": f"system library {path} (pyseccomp binding)"})
    return out


def main() -> int:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"type": "container", "name": "markdown-for-agents"},
            "properties": [
                {"name": "python", "value": sys.version.split()[0]},
                {"name": "machine", "value": platform.machine()},
            ],
        },
        "components": python_components() + native_components(),
    }
    json.dump(sbom, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
