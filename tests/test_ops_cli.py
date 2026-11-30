import importlib.util
import json

import pytest

from sampledex import Vault, ops, store
from sampledex.cli import main


def test_similar_finds_the_variant(vault, samples):
    vault.ingest([samples["dropper"], samples["variant"], samples["clean"]])
    base = vault.search("name:dropper.bin")[0]["sha256"]
    hits = ops.similar(vault, base)
    assert hits[0]["sha256"] == vault.search("name:dropper_v2")[0]["sha256"]
    assert hits[0]["tlsh_distance"] < 60


def test_yara_hits_become_searchable(vault, samples, tmp_path):
    vault.ingest(list(samples.values()))
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "m.yar").write_text(
        'rule sampledex_marker { strings: $m = "SAMPLEDEX-MARKER" condition: $m }'
    )
    hits = ops.yara_scan(vault, rules)
    assert sum(bool(v) for v in hits.values()) == 2
    assert len(vault.search("yara:sampledex_marker")) == 2
    assert (
        vault.show(vault.search("yara:sampledex_marker")[0]["sha256"])["yara"][0]["ruleset"]
        == "rules"
    )


@pytest.mark.skipif(importlib.util.find_spec("biopsy") is None, reason="biopsy not installed")
def test_enrich_with_biopsy(vault, samples):
    vault.ingest([samples["pdf"], samples["loader"]])
    out = ops.enrich(vault)
    assert len(out) == 2 and all("verdict" in v for v in out.values())
    assert vault.search("score:>=0")  # verdicts are queryable


def test_extract_sealed_and_raw(vault, samples, tmp_path):
    sha = vault.ingest([samples["script"]]).added[0]
    sealed = ops.extract(vault, sha, tmp_path / "out")
    assert (
        sealed.suffix == ".zip"
        and store.unseal(sealed.read_bytes()) == samples["script"].read_bytes()
    )
    raw = ops.extract(vault, sha, tmp_path / "out", raw=True)
    assert raw.name == sha and raw.read_bytes() == samples["script"].read_bytes()


def test_export_import_roundtrip(vault, samples, tmp_path):
    vault.ingest(
        [samples["loader"], samples["dropper"]], label="malicious", tags=["wave1"], family="demo"
    )
    vault.ingest([samples["clean"]], label="clean")
    manifest = ops.export(vault, "", tmp_path / "bundle")
    assert manifest["sealed"] and len(manifest["samples"]) == 3
    with Vault.create(tmp_path / "vault2") as other:
        result = ops.import_bundle(other, tmp_path / "bundle", source="teammate")
        assert len(result["imported"]) == 3 and not result["rejected"]
        assert len(other.search("label:malicious family:demo tag:wave1")) == 2
        assert other.verify() == []


def test_import_rejects_tampered_bundle(vault, samples, tmp_path):
    vault.ingest([samples["pdf"]])
    m = ops.export(vault, "", tmp_path / "b")
    (tmp_path / "b" / m["samples"][0]["file"]).write_bytes(store.seal(b"swapped", "x"))
    with Vault.create(tmp_path / "v2") as other:
        assert ops.import_bundle(other, tmp_path / "b")["rejected"][0]["reason"] == "hash mismatch"


def test_yardstick_layout_needs_raw_and_splits_labels(vault, samples, tmp_path):
    vault.ingest([samples["dropper"]], label="malicious")
    vault.ingest([samples["clean"]], label="clean")
    with pytest.raises(ValueError):
        ops.export(vault, "", tmp_path / "ys", layout="yardstick")
    ops.export(vault, "", tmp_path / "ys", layout="yardstick", raw=True)
    assert len(list((tmp_path / "ys" / "malicious").iterdir())) == 1
    assert len(list((tmp_path / "ys" / "clean").iterdir())) == 1


def test_cli_end_to_end(tmp_path, samples, capsys):
    v = str(tmp_path / "cli-vault")
    assert main(["--vault", v, "init"]) == 0
    assert (
        main(
            [
                "--vault",
                v,
                "ingest",
                str(samples["loader"]),
                "-l",
                "malicious",
                "-t",
                "loader",
                "-f",
                "demo",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["--vault", v, "--json", "search", "label:malicious", "type:pe"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["names"] == ["invoice.pdf.exe"] and rows[0]["tags"] == ["loader"]
    assert main(["--vault", v, "show", rows[0]["sha256"][:12]]) == 0
    assert main(["--vault", v, "verify"]) == 0
    assert main(["--vault", v, "stats"]) == 0


def test_cli_errors_are_friendly(tmp_path, capsys):
    assert main(["--vault", str(tmp_path / "missing"), "search"]) == 2
    assert "run `sampledex init` first" in capsys.readouterr().err
    v = str(tmp_path / "v")
    main(["--vault", v, "init"])
    assert main(["--vault", v, "search", "colour:red"]) == 2
    assert "unknown field" in capsys.readouterr().err
    assert main(["--vault", v, "show", "deadbeef"]) == 2
