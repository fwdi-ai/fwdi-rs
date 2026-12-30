"""Tests for the zero-dependency PEP 427 native Rust `fwdi-cli` wheel builder (`ENG-10323`)."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

import pytest

from build_wheel import build_platform_wheel


def test_build_platform_wheel_packages_executable_binary_and_both_entrypoints(tmp_path: Path) -> None:
    fake_bin = tmp_path / "fwdi"
    payload = b"\x7fELF-fake-rust-fwdi-binary"
    fake_bin.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    whl = build_platform_wheel(
        binary=fake_bin,
        version="0.3.7",
        target_triple="x86_64-unknown-linux-musl",
        out_dir=tmp_path / "dist",
        expected_sha256=digest,
    )
    assert whl.is_file()
    assert "musllinux_1_1_x86_64" in whl.name

    with zipfile.ZipFile(whl, "r") as zf:
        names = set(zf.namelist())
        assert "fwdi_cli_bin/__init__.py" in names
        assert "fwdi_cli_bin/bin/fwdi" in names
        assert "fwdi_cli-0.3.7.dist-info/METADATA" in names
        assert "fwdi_cli-0.3.7.dist-info/entry_points.txt" in names
        assert "fwdi_cli-0.3.7.dist-info/RECORD" in names
        ep = zf.read("fwdi_cli-0.3.7.dist-info/entry_points.txt").decode("utf-8")
        assert "fwdi = fwdi_cli_bin:main" in ep
        assert "forward = fwdi_cli_bin:main" in ep
        meta = zf.read("fwdi_cli-0.3.7.dist-info/METADATA").decode("utf-8")
        assert "Requires-Dist:" not in meta
        bin_info = zf.getinfo("fwdi_cli_bin/bin/fwdi")
        assert (bin_info.external_attr >> 16) & 0o111 == 0o111


def test_build_platform_wheel_refuses_tampered_binary_digest(tmp_path: Path) -> None:
    fake_bin = tmp_path / "fwdi"
    fake_bin.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        build_platform_wheel(
            binary=fake_bin,
            version="0.3.7",
            target_triple="aarch64-apple-darwin",
            out_dir=tmp_path / "dist",
            expected_sha256="0" * 64,
        )
