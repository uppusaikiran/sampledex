"""Synthetic samples only: random blobs stand in for malware, plus a minimal valid PE."""

from __future__ import annotations

import io
import random
import zipfile
from pathlib import Path

import pytest

from sampledex import Vault


def minimal_pe() -> bytes:
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = (64).to_bytes(4, "little")
    coff = (
        b"PE\x00\x00"
        + (0x14C).to_bytes(2, "little")
        + (1).to_bytes(2, "little")
        + (0x5F5E1000).to_bytes(4, "little")
        + bytes(8)
        + (224).to_bytes(2, "little")
        + (0x0102).to_bytes(2, "little")
    )
    opt = bytearray(224)
    opt[0:2] = (0x10B).to_bytes(2, "little")
    opt[16:20] = (0x1000).to_bytes(4, "little")
    opt[28:32] = (0x400000).to_bytes(4, "little")
    opt[32:36] = (0x1000).to_bytes(4, "little")
    opt[36:40] = (0x200).to_bytes(4, "little")
    opt[40:42] = (4).to_bytes(2, "little")
    opt[48:50] = (4).to_bytes(2, "little")
    opt[56:60] = (0x2000).to_bytes(4, "little")
    opt[60:64] = (0x200).to_bytes(4, "little")
    opt[68:70] = (2).to_bytes(2, "little")
    opt[92:96] = (16).to_bytes(4, "little")
    section = (
        b".text\x00\x00\x00"
        + (0x200).to_bytes(4, "little")
        + (0x1000).to_bytes(4, "little")
        + (0x200).to_bytes(4, "little")
        + (0x200).to_bytes(4, "little")
        + bytes(12)
        + (0xE0000020).to_bytes(4, "little")
    )
    headers = bytes(dos) + coff + bytes(opt) + section
    return headers.ljust(0x200, b"\x00") + b"\xc3".ljust(0x200, b"\x00")


@pytest.fixture
def samples(tmp_path: Path) -> dict[str, Path]:
    rng = random.Random(7)
    d = tmp_path / "incoming"
    d.mkdir()
    blob = bytes(rng.getrandbits(8) for _ in range(6000))
    variant = bytearray(blob)
    variant[1000:1016] = b"VARIANT-PATCHED!"
    docx = io.BytesIO()
    with zipfile.ZipFile(docx, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/vbaProject.bin", b"vba")
    files = {
        "loader": ("invoice.pdf.exe", minimal_pe()),
        "dropper": ("dropper.bin", blob + b"SAMPLEDEX-MARKER"),
        "variant": ("dropper_v2.bin", bytes(variant) + b"SAMPLEDEX-MARKER"),
        "pdf": ("statement.pdf", b"%PDF-1.4\n1 0 obj\n<< /JavaScript (x) >>\nendobj\n%%EOF\n"),
        "macro": ("report.docm", docx.getvalue()),
        "script": ("run.sh", b"#!/bin/sh\necho hello\n"),
        "clean": ("readme.txt", b"just a harmless text file\n" * 20),
    }
    out = {}
    for key, (name, data) in files.items():
        p = d / name
        p.write_bytes(data)
        out[key] = p
    return out


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    v = Vault.create(tmp_path / "vault")
    yield v
    v.close()
