"""Everything we learn about a sample from its bytes alone: hashes, size, entropy, file type,
and similarity fingerprints (TLSH for any file, imphash for Windows executables)."""

from __future__ import annotations

import hashlib
import math
import zipfile
from collections import Counter
from dataclasses import dataclass
from io import BytesIO

_SIGNATURES: list[tuple[bytes, int, str, str]] = [
    (b"%PDF-", 0, "pdf", "PDF document"),
    (b"\x7fELF", 0, "elf", "ELF executable"),
    (b"\xcf\xfa\xed\xfe", 0, "macho", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", 0, "macho", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", 0, "macho", "Mach-O universal binary / Java class"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole", "OLE compound file (legacy Office, MSI)"),
    (b"{\\rt", 0, "rtf", "Rich Text Format"),
    (b"\x1f\x8b", 0, "gzip", "gzip archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z", "7-Zip archive"),
    (b"Rar!\x1a\x07", 0, "rar", "RAR archive"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "lnk", "Windows shortcut"),
    (b"CD001", 0x8001, "iso", "ISO disk image"),
    (b"ustar", 257, "tar", "tar archive"),
    (b"dex\n", 0, "dex", "Android DEX bytecode"),
]


@dataclass(frozen=True)
class Fingerprint:
    md5: str
    sha1: str
    sha256: str
    size: int
    entropy: float
    type: str
    description: str
    tlsh: str | None
    imphash: str | None


def fingerprint(data: bytes) -> Fingerprint:
    kind, description = file_type(data)
    return Fingerprint(
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        entropy=entropy(data),
        type=kind,
        description=description,
        tlsh=tlsh_hash(data),
        imphash=imphash(data) if kind == "pe" else None,
    )


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in Counter(data).values()), 3)


def file_type(data: bytes) -> tuple[str, str]:
    """Identify by content, never by extension."""
    if data[:2] == b"MZ":
        offset = int.from_bytes(data[0x3C:0x40], "little") if len(data) >= 0x40 else 0
        if data[offset : offset + 4] == b"PE\x00\x00":
            return "pe", "Windows executable (PE)"
        return "mz", "DOS executable (MZ)"
    for magic, offset, kind, description in _SIGNATURES:
        if data[offset : offset + len(magic)] == magic:
            return kind, description
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return _zip_type(data)
    head = data[:512].lstrip().lower()
    if head.startswith(b"#!"):
        return "script", "script with shebang"
    if head.startswith((b"<!doctype html", b"<html", b"<script")):
        return "html", "HTML document"
    if head and all(32 <= b < 127 or b in (9, 10, 13) for b in head):
        return "text", "plain text"
    return "unknown", "unrecognised format"


def _zip_type(data: bytes) -> tuple[str, str]:
    try:
        names = zipfile.ZipFile(BytesIO(data)).namelist()
    except zipfile.BadZipFile:
        return "zip", "ZIP archive (damaged)"
    if "[Content_Types].xml" in names:
        macro = any(n.lower().endswith("vbaproject.bin") for n in names)
        return "ooxml", "Office document (OOXML)" + (", macro-enabled" if macro else "")
    if "AndroidManifest.xml" in names:
        return "apk", "Android package"
    if "META-INF/MANIFEST.MF" in names:
        return "jar", "Java archive"
    return "zip", "ZIP archive"


def tlsh_hash(data: bytes) -> str | None:
    """Locality-sensitive hash: similar files get similar hashes. Needs ~50+ varied bytes."""
    try:
        import tlsh
    except ImportError:
        return None
    value = tlsh.hash(data)
    return None if value in ("", "TNULL") else value


def tlsh_distance(a: str, b: str) -> int | None:
    try:
        import tlsh
    except ImportError:
        return None
    return tlsh.diff(a, b)


def imphash(data: bytes) -> str | None:
    """Hash of a PE's imported functions: samples built from the same code share it."""
    try:
        import pefile
    except ImportError:
        return None
    try:
        pe = pefile.PE(data=data)
    except pefile.PEFormatError:
        return None
    try:
        return pe.get_imphash() or None
    finally:
        pe.close()
