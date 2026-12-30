"""Build zero-dependency PEP 427 platform wheels for ``fwdi-cli`` bundling the native Rust binary (`ENG-10323`).

Allows ``pip install fwdi-cli``, ``uv tool install fwdi-cli``, and ``uvx fwdi-cli`` to install the
verified native Rust ``fwdi`` binary (and ``forward`` alias) without pulling any Python runtime
dependencies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import stat
import zipfile
from pathlib import Path

PLATFORM_TAGS: dict[str, str] = {
    "x86_64-unknown-linux-musl": "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64",
    "aarch64-unknown-linux-musl": "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64",
    "aarch64-apple-darwin": "macosx_11_0_arm64",
    "x86_64-apple-darwin": "macosx_10_12_x86_64",
    "x86_64-pc-windows-msvc": "win_amd64",
}

SHIM_INIT = '''"""Native Rust CLI wrapper package for Forward Intelligence (`fwdi` & `forward`)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

__all__ = ["binary_path", "main"]


def binary_path() -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    candidate = Path(__file__).resolve().parent / "bin" / f"fwdi{suffix}"
    if not candidate.is_file():
        raise FileNotFoundError(f"Bundled fwdi native binary not found at {candidate}")
    return candidate


def main() -> int:
    exe = str(binary_path())
    argv = [exe, *sys.argv[1:]]
    if os.name == "nt":
        import subprocess

        return subprocess.call(argv)
    os.execv(exe, argv)
    return 0
'''


def _record_entry(rel_path: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{rel_path},sha256={digest},{len(data)}"


def build_platform_wheel(
    *,
    binary: Path,
    version: str,
    target_triple: str,
    out_dir: Path,
    expected_sha256: str | None = None,
) -> Path:
    """Package a compiled Rust ``fwdi`` binary into a PEP 427 platform wheel."""
    plat_tag = PLATFORM_TAGS.get(target_triple)
    if plat_tag is None:
        raise ValueError(f"Unsupported Rust target triple {target_triple!r}; expected one of {sorted(PLATFORM_TAGS)}")
    raw_bin = binary.read_bytes()
    actual_sha = hashlib.sha256(raw_bin).hexdigest()
    if expected_sha256 is not None and actual_sha != expected_sha256.strip().lower():
        raise ValueError(f"Binary SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")

    is_windows = "windows" in target_triple
    bin_name = "fwdi.exe" if is_windows else "fwdi"
    dist = "fwdi_cli"
    dist_info = f"{dist}-{version}.dist-info"
    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / f"{dist}-{version}-py3-none-{plat_tag}.whl"

    metadata = (
        "Metadata-Version: 2.3\n"
        "Name: fwdi-cli\n"
        f"Version: {version}\n"
        "Summary: Official Forward Intelligence native Rust CLI (fwdi & forward)\n"
        "License: Apache-2.0\n"
        "Requires-Python: >=3.9\n"
        "Home-page: https://docs.fwdi.ai\n"
        "Project-URL: Source, https://github.com/fwdi-ai/fwdi-rs\n"
    ).encode("utf-8")
    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: fwdi-cli-wheel-builder\n"
        "Root-Is-Purelib: false\n"
        + "".join(f"Tag: py3-none-{t}\n" for t in plat_tag.split("."))
    ).encode("utf-8")
    entry_points = (
        "[console_scripts]\n"
        "fwdi = fwdi_cli_bin:main\n"
        "forward = fwdi_cli_bin:main\n"
    ).encode("utf-8")
    init_bytes = SHIM_INIT.encode("utf-8")

    files: list[tuple[str, bytes, int]] = [
        ("fwdi_cli_bin/__init__.py", init_bytes, 0o644),
        (f"fwdi_cli_bin/bin/{bin_name}", raw_bin, 0o755),
        (f"{dist_info}/METADATA", metadata, 0o644),
        (f"{dist_info}/WHEEL", wheel_meta, 0o644),
        (f"{dist_info}/entry_points.txt", entry_points, 0o644),
    ]
    records = [_record_entry(rel, data) for rel, data, _ in files]
    records.append(f"{dist_info}/RECORD,,")
    record_bytes = ("\n".join(records) + "\n").encode("utf-8")

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data, mode in files:
            zi = zipfile.ZipInfo(rel)
            zi.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(zi, data)
        zi_rec = zipfile.ZipInfo(f"{dist_info}/RECORD")
        zi_rec.external_attr = (stat.S_IFREG | 0o644) << 16
        zf.writestr(zi_rec, record_bytes)

    return wheel_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build platform wheel for native Rust fwdi-cli.")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True, choices=sorted(PLATFORM_TAGS))
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--sha256", default=None, help="Optional expected SHA-256 digest of the native binary")
    args = parser.parse_args()
    whl = build_platform_wheel(
        binary=args.binary,
        version=args.version,
        target_triple=args.target,
        out_dir=args.out_dir,
        expected_sha256=args.sha256,
    )
    print(f"BUILT_WHEEL={whl}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
