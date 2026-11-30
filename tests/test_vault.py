import os
import stat

import pytest

from sampledex import Vault, store


def test_open_missing_vault_fails(tmp_path):
    with pytest.raises(FileNotFoundError):
        Vault(tmp_path / "nope")


def test_ingest_seals_and_indexes(vault, samples):
    r = vault.ingest(
        [samples["loader"], samples["clean"]],
        label="malicious",
        source="mail",
        author="analyst",
        tags=["Phishing"],
        family="Agenttesla",
    )
    assert len(r.added) == 2 and not r.duplicates
    sha = r.added[0]
    path = store.shard(vault.root, sha)
    assert path.exists() and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert samples["loader"].read_bytes() not in path.read_bytes()
    record = vault.show(sha)
    assert record["type"] == "pe" and record["names"] == ["invoice.pdf.exe"]
    assert record["tags"] == ["phishing"] and record["family"] == "Agenttesla"
    assert record["sightings"][0]["source"] == "mail"


def test_duplicates_merge_names_and_sightings(vault, samples, tmp_path):
    vault.ingest([samples["dropper"]], label="unknown", source="sandbox")
    copy = tmp_path / "renamed.exe"
    copy.write_bytes(samples["dropper"].read_bytes())
    r = vault.ingest([copy], label="malicious", source="edr")
    assert not r.added and len(r.duplicates) == 1
    rec = vault.show(r.duplicates[0])
    assert rec["times_seen"] == 2 and rec["label"] == "malicious"
    assert rec["names"] == ["dropper.bin", "renamed.exe"]
    assert [s["source"] for s in rec["sightings"]] == ["sandbox", "edr"]


def test_label_conflict_keeps_malicious_and_notes_it(vault, samples, tmp_path):
    vault.ingest([samples["script"]], label="malicious", source="feed")
    again = tmp_path / "again.sh"
    again.write_bytes(samples["script"].read_bytes())
    sha = vault.ingest([again], label="clean", source="intranet").duplicates[0]
    rec = vault.show(sha)
    assert rec["label"] == "malicious" and "label conflict" in rec["notes"][0]["text"]


def test_move_deletes_originals(vault, samples):
    vault.ingest([samples["pdf"]], move=True)
    assert not samples["pdf"].exists()


def test_skips_symlinks_empty_and_vault_files(vault, samples, tmp_path):
    link = tmp_path / "incoming" / "link"
    link.symlink_to(samples["clean"])
    (tmp_path / "incoming" / "empty").write_bytes(b"")
    r = vault.ingest([tmp_path / "incoming", vault.root / "index.db"])
    reasons = {why for _, why in r.skipped}
    assert {"symlink (not followed)", "empty file", "inside the vault"} <= reasons
    assert len(r.added) == 7


def test_search_language(vault, samples):
    vault.ingest([samples["loader"], samples["dropper"]], label="malicious", tags=["loader"])
    vault.ingest([samples["clean"], samples["script"]], label="clean")
    assert {r["type"] for r in vault.search("label:malicious")} == {"pe", "unknown"}
    assert [r["type"] for r in vault.search("type:pe")] == ["pe"]
    assert len(vault.search("tag:load*")) == 2 and len(vault.search("-tag:loader")) == 2
    assert len(vault.search("size:>5k")) == 1
    assert vault.search("invoice")[0]["names"] == ["invoice.pdf.exe"]


def test_resolve_by_prefix_md5_sha1(vault, samples):
    sha = vault.ingest([samples["pdf"]]).added[0]
    rec = vault.show(sha[:10])
    assert vault.resolve(rec["md5"]) == sha == vault.resolve(rec["sha1"])
    with pytest.raises(KeyError):
        vault.resolve("ffffffffff")


def test_curation(vault, samples):
    sha = vault.ingest([samples["macro"]]).added[0]
    vault.tag(sha, ["Macro", "triage"])
    vault.tag(sha, ["triage"], remove=True)
    vault.note(sha, "seen in finance phishing wave")
    vault.set_label(sha, "malicious")
    vault.set_family(sha, "Emotet")
    rec = vault.show(sha)
    assert rec["tags"] == ["macro"] and rec["label"] == "malicious" and rec["family"] == "Emotet"
    assert vault.search("note:finance")[0]["sha256"] == sha
    assert rec["description"].endswith("macro-enabled")


def test_verify_detects_tamper_missing_and_orphans(vault, samples):
    a, b = vault.ingest([samples["pdf"], samples["script"]]).added
    assert vault.verify() == []
    store.shard(vault.root, a).write_bytes(store.seal(b"tampered", a))
    store.shard(vault.root, b).unlink()
    orphan = store.shard(vault.root, "ab" * 32)
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_bytes(b"junk")
    problems = {p["problem"] for p in vault.verify()}
    assert problems == {
        "content does not match its hash",
        "missing from storage",
        "stored but not in the index",
    }


def test_stats(vault, samples):
    vault.ingest(list(samples.values()), label="malicious", source="lab", family="demo")
    st = vault.stats()
    assert st["samples"] == 7 and st["by_label"] == {"malicious": 7}
    assert st["top_families"] == {"demo": 7} and st["top_sources"] == {"lab": 7}
