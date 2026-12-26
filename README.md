<img src="assets/logo.svg" width="96" height="96" alt="sampledex logo: a bug in a sealed jar">

# sampledex

**Catch, catalogue and search malware samples.** A local vault for analysts: every sample is
sealed in an AES-256 zip, indexed in SQLite, searchable with a small query language, linked to
its variants, and enriched with YARA hits and triage verdicts.

```console
$ sampledex ingest incoming/ --label malicious --source phishing-wave --tag q4
added 7 · duplicates 0 · skipped 0

$ sampledex search "label:malicious size:>1k"
037e2556140bf5fb  malicious unknown      6,016  dropper.bin  [q4]
256174226a0ce76e  malicious unknown      6,016  dropper_v2.bin  [q4]

$ sampledex similar 037e2556140b
256174226a0ce76e  distance   12  malicious          ← a variant: different hash, near-identical bytes

$ sampledex yara rules/
037e2556140bf5fb  demo_marker
256174226a0ce76e  demo_marker
2 of 7 samples matched

$ sampledex verify
all samples verified
```

## Why

Every analyst ends up with a folder of samples: zipped, renamed, duplicated, half-labelled.
sampledex replaces that folder with something you can **trust** (sealed, verified), **search**
(by any attribute) and **share** (sealed bundles with a manifest).

## Features

| | |
|---|---|
| **Sealed storage** | AES-256 zip per sample with the password `infected` (the sample-sharing convention), named by SHA-256 with **no extension**, owner-only permissions, atomic writes. Nothing in the vault can be double-clicked or detonated by an AV scan. |
| **Deduplication** | By SHA-256. Re-ingesting a known sample adds its new file name, a new sighting (source, author, time, path) and bumps `times_seen`. |
| **Safe labels** | `malicious` / `clean` / `unknown`. A sample ever seen as malicious stays malicious, and the conflict is recorded as a note. |
| **Fingerprints** | MD5, SHA-1, SHA-256, size, entropy, file type from bytes (PE, ELF, Mach-O, PDF, OLE, OOXML incl. macro-enabled, RTF, APK, JAR, DEX, ISO, LNK, archives, scripts, …), **TLSH** and **imphash**. |
| **Variant hunting** | `similar` ranks samples by TLSH distance (under ~50 is very close) and shared imphash, so a recompiled or patched build still links to its family. |
| **Query language** | `label:` `type:` `family:` `tag:` (wildcards) `source:` `author:` `name:` `note:` `hash:` `size:>100k` `seen:>=2026-01-01` `yara:` `score:` `entropy:` `times:`, negation with `-`, bare words for free text. Compiled to parameterised SQL. |
| **YARA** | `sampledex yara rules/` scans the vault in memory and stores hits, so `search yara:emotet_loader` works afterwards. |
| **Triage enrichment** | `sampledex enrich` stores a [biopsy](https://github.com/uppusaikiran/biopsy) verdict and score per sample (`search score:>=60`). |
| **Bundles** | `export` writes sealed samples plus `manifest.json`; `import` verifies every hash before accepting a sample. `--layout yardstick --raw` writes `clean/` and `malicious/` corpora for [yardstick](https://github.com/uppusaikiran/yardstick) rule testing. |
| **Integrity** | `verify` re-hashes every stored sample and reports missing, unreadable, tampered and orphaned files (exit 1 on problems). |
| **Curation** | `tag` / `untag`, `note`, `label`, `family`, `show` (full history), `stats`. |
| **Python API** | Everything the CLI does: `Vault`, `ops.similar`, `ops.yara_scan`, `ops.export`, … |

## Install

```bash
pip install "sampledex[all] @ git+https://github.com/uppusaikiran/sampledex"
```

The core needs only `pyzipper`. Extras: `similarity` (TLSH), `pe` (imphash), `yara`.
For `enrich`, also install [biopsy](https://github.com/uppusaikiran/biopsy).

## Use

```bash
export SAMPLEDEX_VAULT=~/lab/vault        # or pass --vault each time
sampledex init
sampledex ingest ~/Downloads/samples --label malicious --source mwdb --family qakbot --move
sampledex ingest ~/goodware --label clean --source baseline

sampledex search 'type:pe -family:qakbot entropy:>7.2'      # packed PEs we haven't classified
sampledex search 'seen:>=2026-11-01 source:phishing-wave'   # this month's campaign
sampledex show 3f9a1c                                       # names, sightings, notes, YARA, verdict
sampledex tag 3f9a1c loader stage1 && sampledex note 3f9a1c "C2 rotates daily"

sampledex export 'family:qakbot' -o qakbot-bundle/           # sealed, safe to hand over
sampledex import qakbot-bundle/ --source teammate

sampledex export '' -o corpora/ --layout yardstick --raw     # live files for rule testing
yardstick test rules/ --good corpora/clean --bad corpora/malicious
```

Every command takes `--json`.

```python
from sampledex import Vault, ops

with Vault("~/lab/vault") as vault:
    vault.ingest(["sample.exe"], label="malicious", tags=["loader"])
    for row in vault.search("type:pe score:>=60"):
        print(row["sha256"], row["names"], ops.similar(vault, row["sha256"])[:3])
```

## Safety model

- Samples are **never executed**, opened by a viewer or written with their original extension.
- Live bytes leave the vault only with an explicit `--raw` (CLI warns) or `raw=True`.
- `enrich` writes each sample for a moment to a private, owner-only temp folder with an
  extension-less name, and deletes it right after biopsy reads it.
- Symlinks are not followed, oversized files are skipped, and files already inside the vault are refused.
- Bundles are imported only when every file's SHA-256 matches its manifest.

Run it on an analysis machine, not your daily laptop. Sealing protects against accidents, not
against deliberately opening a sample.

## Vault layout

```
vault/
├── index.db                         SQLite (schema-versioned; migrates in place)
└── samples/ab/cd/abcd…ef.zip        one sealed sample per file, sharded by hash
```

## Develop

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest && ruff check .
```

Tests use synthetic samples (random blobs, a patched variant, a minimal PE, a PDF, a
macro-enabled document, a script) and cover sealing, dedup, label merging, the query language
(including SQL-injection attempts), variants, YARA, enrichment, bundles and tamper detection.

## History

Version 1 (2018) was `malware-organiser`: it hashed files, sorted them into `malicious/` and
`clean/` folders and recorded metadata in MySQL. Version 2 keeps that model (ingest with source,
label, author and tags; dedup; organised storage; query by type, source, label, author and size)
and rebuilds it around sealed storage, a portable SQLite index, variant hunting and
integrations with the rest of the toolkit.

## License

MIT
