"""A small search language compiled to parameterised SQL (values never touch the SQL text).

    label:malicious type:pe size:>100k tag:loader -tag:test seen:>=2026-01-01 invoice

Terms are ANDed. `-` negates a term. Bare words match names, family, tags and notes.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

FIELDS = {
    "label",
    "type",
    "family",
    "tag",
    "source",
    "author",
    "name",
    "note",
    "hash",
    "sha256",
    "md5",
    "sha1",
    "imphash",
    "size",
    "seen",
    "first",
    "last",
    "yara",
    "score",
    "verdict",
    "entropy",
    "times",
}
_CMP = re.compile(r"^(>=|<=|>|<|=)?(.+)$")
_UNITS = {"k": 1024, "kb": 1024, "m": 1024**2, "mb": 1024**2, "g": 1024**3, "gb": 1024**3}


class QueryError(ValueError):
    pass


@dataclass(frozen=True)
class Compiled:
    where: str
    params: list[object]


def compile_query(text: str) -> Compiled:
    clauses: list[str] = []
    params: list[object] = []
    try:
        tokens = shlex.split(text or "")
    except ValueError as exc:
        raise QueryError(f"cannot parse query: {exc}") from exc
    for token in tokens:
        negate = token.startswith("-") and len(token) > 1
        token = token[1:] if negate else token
        key, sep, value = token.partition(":")
        if sep and key.lower() in FIELDS:
            clause, args = _term(key.lower(), value)
        elif sep and key.lower() not in FIELDS:
            raise QueryError(f"unknown field '{key}' (known: {', '.join(sorted(FIELDS))})")
        else:
            clause, args = _free_text(token)
        clauses.append(f"NOT ({clause})" if negate else clause)
        params += args
    return Compiled(" AND ".join(clauses) or "1=1", params)


# Every SQL fragment below is a fixed string: user input only ever travels as a parameter.
_EQUALS = {
    "label": "lower(s.label) = lower(?)",
    "type": "lower(s.type) = lower(?)",
    "family": "lower(s.family) = lower(?)",
    "verdict": "lower(s.verdict) = lower(?)",
}
_PREFIX = {
    "sha256": "s.sha256 LIKE ?",
    "md5": "s.md5 LIKE ?",
    "sha1": "s.sha1 LIKE ?",
    "imphash": "s.imphash LIKE ?",
}
_RELATED = {  # field → (exact match, wildcard match)
    "tag": (
        "EXISTS (SELECT 1 FROM tags t WHERE t.sha256 = s.sha256 AND t.tag = lower(?))",
        "EXISTS (SELECT 1 FROM tags t WHERE t.sha256 = s.sha256 AND t.tag LIKE lower(?))",
    ),
    "yara": (
        "EXISTS (SELECT 1 FROM yara_hits y WHERE y.sha256 = s.sha256 AND lower(y.rule) = lower(?))",
        "EXISTS (SELECT 1 FROM yara_hits y WHERE y.sha256 = s.sha256 AND y.rule LIKE ?)",
    ),
    "source": (
        "EXISTS (SELECT 1 FROM sightings g WHERE g.sha256 = s.sha256 "
        "AND lower(g.source) = lower(?))",
        "EXISTS (SELECT 1 FROM sightings g WHERE g.sha256 = s.sha256 AND g.source LIKE ?)",
    ),
    "author": (
        "EXISTS (SELECT 1 FROM sightings g WHERE g.sha256 = s.sha256 "
        "AND lower(g.author) = lower(?))",
        "EXISTS (SELECT 1 FROM sightings g WHERE g.sha256 = s.sha256 AND g.author LIKE ?)",
    ),
}
_CONTAINS = {
    "name": "EXISTS (SELECT 1 FROM names n WHERE n.sha256 = s.sha256 AND n.name LIKE ?)",
    "note": "EXISTS (SELECT 1 FROM notes o WHERE o.sha256 = s.sha256 AND o.text LIKE ?)",
}
_NUMERIC = {"size": "s.size", "score": "s.score", "entropy": "s.entropy", "times": "s.times_seen"}
_DATES = {"seen": "s.first_seen", "first": "s.first_seen", "last": "s.last_seen"}
_OPS = {"=", "<", ">", "<=", ">="}


def _term(key: str, value: str) -> tuple[str, list[object]]:
    if not value:
        raise QueryError(f"'{key}:' needs a value")
    if key in _EQUALS:
        return _EQUALS[key], [value]
    if key in _PREFIX:
        return _PREFIX[key], [f"{value.lower()}%"]
    if key == "hash":
        v = value.lower()
        return "(s.sha256 LIKE ? OR s.md5 = ? OR s.sha1 = ?)", [f"{v}%", v, v]
    if key in _RELATED:
        exact, wildcard = _RELATED[key]
        return (wildcard, [value.replace("*", "%")]) if "*" in value else (exact, [value])
    if key in _CONTAINS:
        return _CONTAINS[key], [f"%{value}%"]
    if key in _NUMERIC:
        return _numeric(key, value)
    if key in _DATES:
        return _date(key, value)
    raise QueryError(f"unsupported field '{key}'")  # pragma: no cover


def _numeric(key: str, value: str) -> tuple[str, list[object]]:
    op, number = _comparison(value)
    if key == "size":
        return f"{_NUMERIC[key]} {op} ?", [_bytes(number)]
    try:
        return f"{_NUMERIC[key]} {op} ?", [float(number)]
    except ValueError as exc:
        raise QueryError(f"'{key}:' expects a number, got '{number}'") from exc


def _date(key: str, value: str) -> tuple[str, list[object]]:
    op, date = _comparison(value)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}(T[\d:]+)?", date):
        raise QueryError(f"'{key}:' expects a date like 2026-01-31, got '{date}'")
    return f"substr({_DATES[key]}, 1, {len(date)}) {op} ?", [date]


def _free_text(word: str) -> tuple[str, list[object]]:
    like = f"%{word}%"
    return (
        "(lower(coalesce(s.family, '')) LIKE lower(?) "
        "OR EXISTS (SELECT 1 FROM names n WHERE n.sha256 = s.sha256 AND n.name LIKE ?) "
        "OR EXISTS (SELECT 1 FROM tags t WHERE t.sha256 = s.sha256 AND t.tag LIKE ?) "
        "OR EXISTS (SELECT 1 FROM notes o WHERE o.sha256 = s.sha256 AND o.text LIKE ?))",
        [like, like, like, like],
    )


def _comparison(value: str) -> tuple[str, str]:
    m = _CMP.match(value)
    if m is None or (m.group(1) or "=") not in _OPS:
        raise QueryError(f"cannot read comparison '{value}'")
    return (m.group(1) or "="), m.group(2)


def _bytes(text: str) -> int:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([a-zA-Z]*)", text.strip())
    if not m:
        raise QueryError(f"cannot read size '{text}' (try 500, 100k, 2mb)")
    unit = m.group(2).lower()
    if unit and unit not in _UNITS and unit not in {"b", "bytes"}:
        raise QueryError(f"unknown size unit '{m.group(2)}'")
    return int(float(m.group(1)) * _UNITS.get(unit, 1))
