"""sampledex CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sampledex import __version__, ops
from sampledex.query import QueryError
from sampledex.vault import LABELS, Vault

DEFAULT_VAULT = os.environ.get("SAMPLEDEX_VAULT", "./vault")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sampledex", description="Catch, catalogue and search malware samples."
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument(
        "--vault", default=DEFAULT_VAULT, help="vault folder (default: $SAMPLEDEX_VAULT or ./vault)"
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new vault")

    i = sub.add_parser("ingest", help="add files or folders (deduplicated, sealed)")
    i.add_argument("paths", nargs="+")
    i.add_argument("-l", "--label", choices=LABELS, default="unknown")
    i.add_argument("-s", "--source", help="where the samples came from")
    i.add_argument("-a", "--author", help="who collected them")
    i.add_argument("-t", "--tag", action="append", default=[], help="repeatable")
    i.add_argument("-f", "--family", help="malware family, if known")
    i.add_argument("--move", action="store_true", help="delete originals after sealing")

    s = sub.add_parser("search", help="query the index (see README for the language)")
    s.add_argument("query", nargs="*", help="e.g. label:malicious type:pe size:>100k tag:loader")
    s.add_argument("-n", "--limit", type=int, default=50)

    sh = sub.add_parser("show", help="everything known about one sample")
    sh.add_argument("ref", help="SHA-256 (or prefix), MD5 or SHA-1")

    _add_curation(sub)
    _add_bulk(sub)
    return p


def _add_curation(sub: Any) -> None:
    for name, helptext in (("tag", "add tags"), ("untag", "remove tags")):
        t = sub.add_parser(name, help=helptext)
        t.add_argument("ref")
        t.add_argument("tags", nargs="+")

    n = sub.add_parser("note", help="attach a note")
    n.add_argument("ref")
    n.add_argument("text")

    lb = sub.add_parser("label", help="set malicious / clean / unknown")
    lb.add_argument("ref")
    lb.add_argument("label", choices=LABELS)

    fm = sub.add_parser("family", help="set or clear the family")
    fm.add_argument("ref")
    fm.add_argument("family", nargs="?")


def _add_bulk(sub: Any) -> None:
    si = sub.add_parser("similar", help="find variants (TLSH distance, shared imphash)")
    si.add_argument("ref")
    si.add_argument("--max-distance", type=int, default=100)

    sub.add_parser("verify", help="re-hash every stored sample; exit 1 on problems")
    sub.add_parser("stats", help="what is in the vault")

    ex = sub.add_parser("extract", help="copy one sample out (sealed unless --raw)")
    ex.add_argument("ref")
    ex.add_argument("-o", "--out", default=".")
    ex.add_argument("--raw", action="store_true", help="write LIVE bytes (dangerous)")

    xp = sub.add_parser("export", help="write a bundle of samples + manifest")
    xp.add_argument("query", nargs="*")
    xp.add_argument("-o", "--out", required=True)
    xp.add_argument("--layout", choices=("flat", "yardstick"), default="flat")
    xp.add_argument("--raw", action="store_true", help="write LIVE bytes (dangerous)")

    im = sub.add_parser("import", help="load a bundle written by export")
    im.add_argument("bundle")
    im.add_argument("-s", "--source")

    y = sub.add_parser("yara", help="scan the vault with YARA rules; hits become searchable")
    y.add_argument("rules", help="folder of .yar/.yara files")
    y.add_argument("query", nargs="*", help="limit to a selection")

    e = sub.add_parser("enrich", help="store biopsy triage verdicts for samples")
    e.add_argument("query", nargs="*")


def _print(args: argparse.Namespace, data: Any, text: str) -> None:
    print(json.dumps(data, indent=2, default=str) if args.json else text)


def _table(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "(no samples)"
    lines = []
    for r in rows:
        name = (r["names"] or ["?"])[0]
        tags = f"  [{', '.join(r['tags'])}]" if r["tags"] else ""
        family = f" {r['family']}" if r["family"] else ""
        lines.append(
            f"{r['sha256'][:16]}  {r['label']:<9} {r['type']:<7} {r['size']:>10,}  "
            f"{name}{family}{tags}"
        )
    return "\n".join(lines) + f"\n\n{len(rows)} sample(s)"


def _stats_text(st: dict[str, Any]) -> str:
    lines = [f"{st['samples']:,} samples · {st['bytes'] / 1_048_576:.1f} MB"]
    for key, title in (
        ("by_label", "label"),
        ("by_type", "type"),
        ("top_families", "family"),
        ("top_tags", "tag"),
        ("top_sources", "source"),
    ):
        if st[key]:
            parts = "  ".join(f"{name} {count}" for name, count in st[key].items())
            lines.append(f"{title:>8}: {parts}")
    return "\n".join(lines)


def _live_warning(args: argparse.Namespace) -> None:
    if getattr(args, "raw", False):
        print(
            "warning: writing LIVE malware bytes to disk; handle in an isolated lab only",
            file=sys.stderr,
        )


Handler = Callable[[Vault, argparse.Namespace], int | None]


def _ingest(v: Vault, a: argparse.Namespace) -> None:
    r = v.ingest(
        a.paths,
        label=a.label,
        source=a.source,
        author=a.author,
        tags=a.tag,
        family=a.family,
        move=a.move,
    )
    skipped = "".join(f"\n  skipped {p}: {why}" for p, why in r.skipped)
    _print(
        a,
        r.to_dict(),
        f"added {len(r.added)} · duplicates {len(r.duplicates)} · "
        f"skipped {len(r.skipped)}{skipped}",
    )


def _search(v: Vault, a: argparse.Namespace) -> None:
    rows = v.search(" ".join(a.query), limit=a.limit)
    _print(a, rows, _table(rows))


def _show(v: Vault, a: argparse.Namespace) -> None:
    record = v.show(a.ref)
    _print(
        a, record, "\n".join(f"{k:>12}: {val}" for k, val in record.items() if k != "enrichment")
    )


def _tag(v: Vault, a: argparse.Namespace) -> None:
    v.tag(a.ref, a.tags, remove=a.command == "untag")
    tags = v.show(a.ref)["tags"]
    _print(a, tags, f"tags: {', '.join(tags) or '(none)'}")


def _note(v: Vault, a: argparse.Namespace) -> None:
    v.note(a.ref, a.text)
    _print(a, {"ok": True}, "note added")


def _label(v: Vault, a: argparse.Namespace) -> None:
    v.set_label(a.ref, a.label)
    _print(a, {"ok": True}, f"labelled {a.label}")


def _family(v: Vault, a: argparse.Namespace) -> None:
    v.set_family(a.ref, a.family)
    _print(a, {"ok": True}, f"family: {a.family or '(cleared)'}")


def _similar(v: Vault, a: argparse.Namespace) -> None:
    hits = ops.similar(v, a.ref, a.max_distance)
    lines = []
    for h in hits:
        distance = "-" if h["tlsh_distance"] is None else str(h["tlsh_distance"])
        imphash = "  same imphash" if h.get("same_imphash") else ""
        family = f" {h['family']}" if h["family"] else ""
        lines.append(f"{h['sha256'][:16]}  distance {distance:>4}{imphash}  {h['label']}{family}")
    _print(a, hits, "\n".join(lines) or "(no variants)")


def _verify(v: Vault, a: argparse.Namespace) -> int:
    problems = v.verify()
    text = "\n".join(f"{p['sha256'][:16]}  {p['problem']}" for p in problems)
    _print(a, problems, text or "all samples verified")
    return 1 if problems else 0


def _stats(v: Vault, a: argparse.Namespace) -> None:
    st = v.stats()
    _print(a, st, _stats_text(st))


def _extract(v: Vault, a: argparse.Namespace) -> None:
    _live_warning(a)
    path = ops.extract(v, a.ref, a.out, raw=a.raw)
    _print(a, {"path": str(path)}, str(path))


def _export(v: Vault, a: argparse.Namespace) -> None:
    _live_warning(a)
    m = ops.export(v, " ".join(a.query), a.out, layout=a.layout, raw=a.raw)
    _print(a, m, f"exported {len(m['samples'])} sample(s) to {a.out}")


def _import(v: Vault, a: argparse.Namespace) -> None:
    r = ops.import_bundle(v, a.bundle, source=a.source)
    _print(a, r, f"imported {len(r['imported'])} · rejected {len(r['rejected'])}")


def _yara(v: Vault, a: argparse.Namespace) -> None:
    hits = ops.yara_scan(v, a.rules, " ".join(a.query))
    matched = {k: val for k, val in hits.items() if val}
    lines = [f"{k[:16]}  {', '.join(val)}" for k, val in matched.items()]
    lines.append(f"{len(matched)} of {len(hits)} samples matched")
    _print(a, hits, "\n".join(lines))


def _enrich(v: Vault, a: argparse.Namespace) -> None:
    out = ops.enrich(v, " ".join(a.query))
    text = "\n".join(f"{k[:16]}  {val['verdict']} ({val['score']})" for k, val in out.items())
    _print(a, out, text or "(nothing selected)")


HANDLERS: dict[str, Handler] = {
    "ingest": _ingest,
    "search": _search,
    "show": _show,
    "tag": _tag,
    "untag": _tag,
    "note": _note,
    "label": _label,
    "family": _family,
    "similar": _similar,
    "verify": _verify,
    "stats": _stats,
    "extract": _extract,
    "export": _export,
    "import": _import,
    "yara": _yara,
    "enrich": _enrich,
}


def run(args: argparse.Namespace) -> int:
    if args.command == "init":
        root = Path(args.vault).resolve()
        Vault.create(root).close()
        _print(args, {"vault": str(root)}, f"vault ready at {root}")
        return 0
    with Vault(args.vault) as v:
        return HANDLERS[args.command](v, args) or 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (FileNotFoundError, KeyError, ValueError, QueryError, RuntimeError) as exc:
        message = exc.args[0] if isinstance(exc, KeyError) and exc.args else exc
        print(f"sampledex: {message}", file=sys.stderr)
        return 2
