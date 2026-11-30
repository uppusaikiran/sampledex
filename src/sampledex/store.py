"""Sealed storage. Each sample lives in its own AES-256 zip (password `infected`, the community
convention), named by SHA-256 with no extension, in a two-level sharded tree:

    samples/ab/cd/abcd…ef.zip   →   contains one member named abcd…ef

Nothing in the vault can be double-clicked into execution, and AV / mail scanners can't
quarantine or detonate it. Files are written owner-read/write only.
"""

from __future__ import annotations

import io
import os
from pathlib import Path

import pyzipper

PASSWORD = b"infected"


def shard(root: Path, sha256: str) -> Path:
    return root / "samples" / sha256[:2] / sha256[2:4] / f"{sha256}.zip"


def seal(data: bytes, member: str, password: bytes = PASSWORD) -> bytes:
    buf = io.BytesIO()
    with pyzipper.AESZipFile(
        buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
    ) as z:
        z.setpassword(password)
        z.setencryption(pyzipper.WZ_AES, nbits=256)
        z.writestr(member, data)
    return buf.getvalue()


def unseal(blob: bytes, password: bytes = PASSWORD) -> bytes:
    with pyzipper.AESZipFile(io.BytesIO(blob)) as z:
        z.setpassword(password)
        names = z.namelist()
        if len(names) != 1:
            raise ValueError(f"sealed sample should hold exactly one member, found {len(names)}")
        return z.read(names[0])


def write_sealed(root: Path, sha256: str, data: bytes) -> Path:
    path = shard(root, sha256)
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(seal(data, sha256))
    os.replace(tmp, path)  # atomic: a crash never leaves a half-written sample
    return path


def read_sealed(root: Path, sha256: str) -> bytes:
    return unseal(shard(root, sha256).read_bytes())
