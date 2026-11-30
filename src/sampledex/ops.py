"""Bulk operations on a vault: variant hunting, YARA, triage enrichment, export and import."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sampledex import store
from sampledex.fingerprint import tlsh_distance
from sampledex.vault import Vault, now

MANIFEST = "manifest.json"
BUNDLE_FORMAT = "sampledex-bundle-v1"


def _selection(vault: Vault, query: str, limit: int = 1_000_000) -> list[str]:
    return [r["sha256"] for r in vault.search(query, limit=limit)]


# ── variants ────────────────────────────────────────────────────────────────────────────────
def similar(vault: Vault, ref: str, max_distance: int = 100, limit: int = 20) -> list[dict]:
    """Find variants: TLSH distance (lower = closer; under ~50 is very close) and shared imphash."""
    sha = vault.resolve(ref)
    me = vault.con.execute("SELECT tlsh, imphash FROM samples WHERE sha256 = ?", (sha,)).fetchone()
    hits: dict[str, dict[str, Any]] = {}
    if me["tlsh"]:
        for row in vault.con.execute(
            "SELECT sha256, tlsh, label, family FROM samples "
            "WHERE tlsh IS NOT NULL AND sha256 != ?",
            (sha,),
        ):
            distance = tlsh_distance(me["tlsh"], row["tlsh"])
            if distance is not None and distance <= max_distance:
                hits[row["sha256"]] = {
                    "sha256": row["sha256"],
                    "tlsh_distance": distance,
                    "same_imphash": False,
                    "label": row["label"],
                    "family": row["family"],
                }
    if me["imphash"]:
        for row in vault.con.execute(
            "SELECT sha256, label, family FROM samples WHERE imphash = ? AND sha256 != ?",
            (me["imphash"], sha),
        ):
            entry = hits.setdefault(
                row["sha256"],
                {
                    "sha256": row["sha256"],
                    "tlsh_distance": None,
                    "label": row["label"],
                    "family": row["family"],
                },
            )
            entry["same_imphash"] = True
    ranked = sorted(
        hits.values(),
        key=lambda h: (h["tlsh_distance"] is None, h["tlsh_distance"] or 0, not h["same_imphash"]),
    )
    return ranked[:limit]


# ── YARA ────────────────────────────────────────────────────────────────────────────────────
def yara_scan(vault: Vault, rules_dir: str | Path, query: str = "") -> dict[str, list[str]]:
    """Match every selected sample (decrypted in memory only) and record hits in the index."""
    try:
        import yara
    except ImportError as exc:
        raise RuntimeError("install with: pip install 'sampledex[yara]'") from exc
    rules_path = Path(rules_dir)
    files = {f"r{i}": str(f) for i, f in enumerate(sorted(rules_path.rglob("*.yar*")))}
    if not files:
        raise ValueError(f"no .yar/.yara files under {rules_dir}")
    rules = yara.compile(filepaths=files)
    hits: dict[str, list[str]] = {}
    ts = now()
    for sha in _selection(vault, query):
        matches = sorted({m.rule for m in rules.match(data=vault.read(sha), timeout=60)})
        hits[sha] = matches
        with vault.con:
            vault.con.execute(
                "DELETE FROM yara_hits WHERE sha256 = ? AND ruleset = ?", (sha, rules_path.name)
            )
            vault.con.executemany(
                "INSERT OR REPLACE INTO yara_hits VALUES (?,?,?,?)",
                [(sha, rule, rules_path.name, ts) for rule in matches],
            )
    return hits


# ── triage enrichment (biopsy) ──────────────────────────────────────────────────────────────
def enrich(vault: Vault, query: str = "") -> dict[str, dict[str, Any]]:
    """Run `biopsy` static triage on each selected sample and store its verdict.

    biopsy reads files, so each sample is written for a moment to a private temporary
    directory (owner-only, extension-less name) and deleted straight after."""
    try:
        from biopsy import examine
    except ImportError as exc:
        raise RuntimeError(
            'install biopsy: pip install "biopsy @ git+https://github.com/uppusaikiran/biopsy"'
        ) from exc
    out: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="sampledex-") as tmp:
        os.chmod(tmp, 0o700)
        for sha in _selection(vault, query):
            path = Path(tmp) / sha
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(vault.read(sha))
            try:
                report = examine(path)
            finally:
                path.unlink()
            summary = {
                "verdict": report.verdict,
                "score": report.score,
                "findings": [f.to_dict() for f in report.findings],
            }
            out[sha] = summary
            with vault.con:
                vault.con.execute(
                    "UPDATE samples SET verdict = ?, score = ?, enrichment = ? WHERE sha256 = ?",
                    (report.verdict, report.score, json.dumps(summary), sha),
                )
    return out


# ── getting samples out ─────────────────────────────────────────────────────────────────────
def extract(vault: Vault, ref: str, out_dir: str | Path, raw: bool = False) -> Path:
    """Copy one sample out: sealed zip by default; live bytes only when `raw` is True."""
    sha = vault.resolve(ref)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if raw:
        target = out / sha  # no extension: nothing to double-click
        _write_private(target, vault.read(sha))
    else:
        target = out / f"{sha}.zip"
        shutil.copyfile(store.shard(vault.root, sha), target)
    return target


def export(
    vault: Vault, query: str, out_dir: str | Path, layout: str = "flat", raw: bool = False
) -> dict[str, Any]:
    """Write selected samples plus a manifest. `layout="yardstick"` splits them into clean/ and
    malicious/ folders ready for `yardstick test --good clean --bad malicious` (needs raw)."""
    if layout not in {"flat", "yardstick"}:
        raise ValueError("layout must be 'flat' or 'yardstick'")
    if layout == "yardstick" and not raw:
        raise ValueError("the yardstick layout needs live files: pass raw=True / --raw")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    records = []
    for sha in _selection(vault, query):
        record = vault.show(sha)
        folder = out / (record["label"] if layout == "yardstick" else "")
        folder.mkdir(parents=True, exist_ok=True)
        path = extract(vault, sha, folder, raw=raw)
        records.append(
            {
                "sha256": sha,
                "file": str(path.relative_to(out)),
                "label": record["label"],
                "family": record["family"],
                "type": record["type"],
                "names": record["names"],
                "tags": record["tags"],
                "first_seen": record["first_seen"],
            }
        )
    manifest = {
        "format": BUNDLE_FORMAT,
        "exported_at": now(),
        "query": query,
        "sealed": not raw,
        "samples": records,
    }
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2))
    return manifest


def import_bundle(vault: Vault, bundle_dir: str | Path, source: str | None = None) -> dict:
    """Load a bundle written by `export` (sealed or raw), verifying every hash."""
    bundle = Path(bundle_dir)
    manifest = json.loads((bundle / MANIFEST).read_text())
    if manifest.get("format") != BUNDLE_FORMAT:
        raise ValueError(f"{bundle} is not a sampledex bundle")
    added, rejected = [], []
    for rec in manifest["samples"]:
        path = (bundle / rec["file"]).resolve()
        if not path.is_relative_to(bundle.resolve()) or not path.is_file():
            rejected.append({"sha256": rec["sha256"], "reason": "file missing or outside bundle"})
            continue
        blob = path.read_bytes()
        data = store.unseal(blob) if manifest.get("sealed", True) else blob
        if hashlib.sha256(data).hexdigest() != rec["sha256"]:
            rejected.append({"sha256": rec["sha256"], "reason": "hash mismatch"})
            continue
        with tempfile.TemporaryDirectory(prefix="sampledex-import-") as tmp:
            name = (rec.get("names") or [rec["sha256"]])[0]
            staged = Path(tmp) / Path(name).name
            _write_private(staged, data)
            vault.ingest(
                [staged],
                label=rec.get("label", "unknown"),
                source=source or f"bundle:{bundle.name}",
                tags=rec.get("tags", []),
                family=rec.get("family"),
            )
        added.append(rec["sha256"])
    return {"imported": added, "rejected": rejected}


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def iter_samples(vault: Vault, query: str = "") -> Iterator[tuple[str, bytes]]:
    """Library helper: (sha256, decrypted bytes) for each selected sample, in memory."""
    for sha in _selection(vault, query):
        yield sha, vault.read(sha)
