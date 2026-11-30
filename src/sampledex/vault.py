"""The vault: sealed samples on disk plus a searchable index."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sampledex import db, store
from sampledex.fingerprint import fingerprint
from sampledex.query import compile_query

LABELS = ("malicious", "clean", "unknown")
MAX_BYTES = 256 * 1024 * 1024
INDEX = "index.db"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class IngestResult:
    added: list[str] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (path, reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": self.added,
            "duplicates": self.duplicates,
            "skipped": [{"path": p, "reason": r} for p, r in self.skipped],
        }


class Vault:
    def __init__(self, root: str | Path, create: bool = False) -> None:
        self.root = Path(root).expanduser().resolve()
        if not (self.root / INDEX).exists() and not create:
            raise FileNotFoundError(f"no vault at {self.root} (run `sampledex init` first)")
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.con = db.connect(self.root / INDEX)

    @classmethod
    def create(cls, root: str | Path) -> Vault:
        return cls(root, create=True)

    def close(self) -> None:
        self.con.close()

    def __enter__(self) -> Vault:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ── ingest ──────────────────────────────────────────────────────────────────────────────
    def ingest(
        self,
        paths: list[str | Path],
        label: str = "unknown",
        source: str | None = None,
        author: str | None = None,
        tags: list[str] | None = None,
        family: str | None = None,
        move: bool = False,
        max_bytes: int = MAX_BYTES,
    ) -> IngestResult:
        if label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}")
        result = IngestResult()
        for file in self._walk(paths, result):
            try:
                size = file.stat().st_size
                if size > max_bytes:
                    result.skipped.append((str(file), f"larger than {max_bytes} bytes"))
                    continue
                if size == 0:
                    result.skipped.append((str(file), "empty file"))
                    continue
                data = file.read_bytes()
            except OSError as exc:
                result.skipped.append((str(file), f"unreadable: {exc.strerror}"))
                continue
            sha = self._ingest_one(data, file, label, source, author, tags or [], family)
            (
                result.duplicates if sha in result.added or self._seen_before(sha) else result.added
            ).append(sha)
            if move:
                file.unlink()
        return result

    def _walk(self, paths: list[str | Path], result: IngestResult) -> list[Path]:
        files: list[Path] = []
        for raw in paths:
            p = Path(raw).expanduser()
            candidates = sorted(p.rglob("*")) if p.is_dir() else [p]
            for f in candidates:
                if f.is_symlink():
                    result.skipped.append((str(f), "symlink (not followed)"))
                elif not f.exists():
                    result.skipped.append((str(f), "not found"))
                elif f.is_file():
                    if f.resolve().is_relative_to(self.root):
                        result.skipped.append((str(f), "inside the vault"))
                    else:
                        files.append(f)
        return files

    def _seen_before(self, sha: str) -> bool:
        row = self.con.execute("SELECT times_seen FROM samples WHERE sha256 = ?", (sha,)).fetchone()
        return bool(row and row["times_seen"] > 1)

    def _ingest_one(
        self,
        data: bytes,
        file: Path,
        label: str,
        source: str | None,
        author: str | None,
        tags: list[str],
        family: str | None,
    ) -> str:
        fp = fingerprint(data)
        store.write_sealed(self.root, fp.sha256, data)
        ts = now()
        with self.con:
            existing = self.con.execute(
                "SELECT label FROM samples WHERE sha256 = ?", (fp.sha256,)
            ).fetchone()
            if existing is None:
                self.con.execute(
                    "INSERT INTO samples (sha256, md5, sha1, size, entropy, type, description, "
                    "tlsh, imphash, label, family, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        fp.sha256,
                        fp.md5,
                        fp.sha1,
                        fp.size,
                        fp.entropy,
                        fp.type,
                        fp.description,
                        fp.tlsh,
                        fp.imphash,
                        label,
                        family,
                        ts,
                        ts,
                    ),
                )
            else:
                new_label = _merge_label(existing["label"], label)
                self.con.execute(
                    "UPDATE samples SET last_seen = ?, times_seen = times_seen + 1, label = ?, "
                    "family = coalesce(?, family) WHERE sha256 = ?",
                    (ts, new_label, family, fp.sha256),
                )
                if {existing["label"], label} == {"malicious", "clean"}:
                    self._note(
                        fp.sha256,
                        f"label conflict: seen as {label} from "
                        f"{source or 'unknown source'}; kept malicious",
                    )
            self.con.execute("INSERT OR IGNORE INTO names VALUES (?, ?)", (fp.sha256, file.name))
            self.con.executemany(
                "INSERT OR IGNORE INTO tags VALUES (?, ?)",
                [(fp.sha256, t.strip().lower()) for t in tags if t.strip()],
            )
            self.con.execute(
                "INSERT INTO sightings (sha256, source, author, seen_at, original_path) "
                "VALUES (?,?,?,?,?)",
                (fp.sha256, source, author, ts, str(file)),
            )
        return fp.sha256

    # ── lookup ──────────────────────────────────────────────────────────────────────────────
    def resolve(self, ref: str) -> str:
        """Accept a full or prefix SHA-256, an MD5 or a SHA-1."""
        ref = ref.lower().strip()
        rows = self.con.execute(
            "SELECT sha256 FROM samples WHERE sha256 LIKE ? OR md5 = ? OR sha1 = ? LIMIT 2",
            (f"{ref}%", ref, ref),
        ).fetchall()
        if not rows:
            raise KeyError(f"no sample matches '{ref}'")
        if len(rows) > 1:
            raise KeyError(f"'{ref}' is ambiguous; use more characters")
        return rows[0]["sha256"]

    def search(self, query: str = "", limit: int = 100) -> list[dict[str, Any]]:
        q = compile_query(query)
        # Safe: `where` is assembled only from fixed fragments in query.py, and every
        # user-supplied value is bound as a parameter.
        sql = f"SELECT s.* FROM samples s WHERE {q.where} ORDER BY s.last_seen DESC LIMIT ?"  # noqa: S608  # nosec B608
        rows = self.con.execute(sql, [*q.params, limit]).fetchall()
        return [self._summary(r) for r in rows]

    def _summary(self, row: Any) -> dict[str, Any]:
        sha = row["sha256"]
        return {
            **{
                k: row[k]
                for k in (
                    "sha256",
                    "md5",
                    "type",
                    "size",
                    "label",
                    "family",
                    "first_seen",
                    "last_seen",
                    "times_seen",
                    "verdict",
                    "score",
                )
            },
            "names": [
                r[0]
                for r in self.con.execute(
                    "SELECT name FROM names WHERE sha256 = ? ORDER BY name", (sha,)
                )
            ],
            "tags": [
                r[0]
                for r in self.con.execute(
                    "SELECT tag FROM tags WHERE sha256 = ? ORDER BY tag", (sha,)
                )
            ],
        }

    def show(self, ref: str) -> dict[str, Any]:
        sha = self.resolve(ref)
        row = self.con.execute("SELECT * FROM samples WHERE sha256 = ?", (sha,)).fetchone()
        record = dict(row)
        record["names"] = [
            r[0]
            for r in self.con.execute(
                "SELECT name FROM names WHERE sha256 = ? ORDER BY name", (sha,)
            )
        ]
        record["tags"] = [
            r[0]
            for r in self.con.execute("SELECT tag FROM tags WHERE sha256 = ? ORDER BY tag", (sha,))
        ]
        record["sightings"] = [
            dict(r)
            for r in self.con.execute(
                "SELECT source, author, seen_at, original_path FROM sightings WHERE sha256 = ? "
                "ORDER BY seen_at",
                (sha,),
            )
        ]
        record["notes"] = [
            dict(r)
            for r in self.con.execute(
                "SELECT created_at, text FROM notes WHERE sha256 = ? ORDER BY id", (sha,)
            )
        ]
        record["yara"] = [
            dict(r)
            for r in self.con.execute(
                "SELECT rule, ruleset, scanned_at FROM yara_hits WHERE sha256 = ? ORDER BY rule",
                (sha,),
            )
        ]
        record["stored_at"] = str(store.shard(self.root, sha).relative_to(self.root))
        return record

    # ── curation ────────────────────────────────────────────────────────────────────────────
    def tag(self, ref: str, tags: list[str], remove: bool = False) -> None:
        sha = self.resolve(ref)
        with self.con:
            sql = (
                "DELETE FROM tags WHERE sha256 = ? AND tag = ?"
                if remove
                else "INSERT OR IGNORE INTO tags VALUES (?, ?)"
            )
            self.con.executemany(sql, [(sha, t.strip().lower()) for t in tags if t.strip()])

    def note(self, ref: str, text: str) -> None:
        with self.con:
            self._note(self.resolve(ref), text)

    def _note(self, sha: str, text: str) -> None:
        self.con.execute(
            "INSERT INTO notes (sha256, created_at, text) VALUES (?,?,?)", (sha, now(), text)
        )

    def set_label(self, ref: str, label: str) -> None:
        if label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}")
        with self.con:
            self.con.execute(
                "UPDATE samples SET label = ? WHERE sha256 = ?", (label, self.resolve(ref))
            )

    def set_family(self, ref: str, family: str | None) -> None:
        with self.con:
            self.con.execute(
                "UPDATE samples SET family = ? WHERE sha256 = ?",
                (family or None, self.resolve(ref)),
            )

    def read(self, ref: str) -> bytes:
        """Decrypt a sample into memory. Callers decide whether bytes may touch disk."""
        return store.read_sealed(self.root, self.resolve(ref))

    # ── health ──────────────────────────────────────────────────────────────────────────────
    def verify(self) -> list[dict[str, str]]:
        """Re-hash every stored sample. Reports missing, unreadable, tampered and orphan files."""
        import hashlib

        problems: list[dict[str, str]] = []
        indexed = {r[0] for r in self.con.execute("SELECT sha256 FROM samples")}
        for sha in sorted(indexed):
            path = store.shard(self.root, sha)
            if not path.exists():
                problems.append({"sha256": sha, "problem": "missing from storage"})
                continue
            try:
                data = store.unseal(path.read_bytes())
            except Exception as exc:  # noqa: BLE001  any decode failure is a finding, not a crash
                problems.append({"sha256": sha, "problem": f"cannot unseal: {exc}"})
                continue
            if hashlib.sha256(data).hexdigest() != sha:
                problems.append({"sha256": sha, "problem": "content does not match its hash"})
        for path in (self.root / "samples").rglob("*.zip"):
            if path.stem not in indexed:
                problems.append({"sha256": path.stem, "problem": "stored but not in the index"})
        return problems

    def stats(self) -> dict[str, Any]:
        def counts(sql: str) -> dict[str, int]:
            return {str(k): v for k, v in self.con.execute(sql)}

        total = self.con.execute("SELECT count(*), coalesce(sum(size), 0) FROM samples").fetchone()
        return {
            "samples": total[0],
            "bytes": total[1],
            "by_label": counts("SELECT label, count(*) FROM samples GROUP BY label"),
            "by_type": counts(
                "SELECT type, count(*) FROM samples GROUP BY type ORDER BY count(*) DESC"
            ),
            "top_families": counts(
                "SELECT family, count(*) FROM samples WHERE family IS NOT NULL "
                "GROUP BY family ORDER BY count(*) DESC LIMIT 10"
            ),
            "top_tags": counts(
                "SELECT tag, count(*) FROM tags GROUP BY tag ORDER BY count(*) DESC LIMIT 10"
            ),
            "top_sources": counts(
                "SELECT source, count(DISTINCT sha256) FROM sightings "
                "WHERE source IS NOT NULL GROUP BY source "
                "ORDER BY 2 DESC LIMIT 10"
            ),
        }


def _merge_label(old: str, new: str) -> str:
    """A sample once seen as malicious stays malicious; known beats unknown."""
    if "malicious" in (old, new):
        return "malicious"
    if old == "unknown":
        return new
    return old
