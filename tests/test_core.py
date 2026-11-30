import hashlib

import pytest
from conftest import minimal_pe

from sampledex import store
from sampledex.fingerprint import fingerprint
from sampledex.query import QueryError, compile_query


def test_seal_roundtrip_hides_content():
    data = b"MALWARE-BYTES-THAT-MUST-NOT-BE-VISIBLE" * 10
    sealed = store.seal(data, "x")
    assert b"MALWARE-BYTES" not in sealed  # AES-encrypted, not just compressed
    assert store.unseal(sealed) == data


def test_wrong_password_fails():
    sealed = store.seal(b"secret" * 50, "x")
    with pytest.raises(RuntimeError):
        store.unseal(sealed, password=b"wrong")


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (minimal_pe(), "pe"),
        (b"MZ" + bytes(62), "mz"),
        (b"%PDF-1.7\n", "pdf"),
        (b"\x7fELF\x02", "elf"),
        (b"#!/bin/sh\n", "script"),
        (b"hello world\n", "text"),
        (bytes(range(256)), "unknown"),
    ],
)
def test_file_types(data, kind):
    assert fingerprint(data).type == kind


def test_hashes_and_tlsh():
    data = bytes((i * 37) % 251 for i in range(5000))
    fp = fingerprint(data)
    assert fp.sha256 == hashlib.sha256(data).hexdigest() and fp.size == 5000
    assert fp.tlsh is not None and fp.tlsh.startswith("T1")
    assert fingerprint(b"tiny").tlsh is None  # too short for TLSH


@pytest.mark.parametrize(
    ("query", "fragment"),
    [
        ("label:malicious", "lower(s.label) = lower(?)"),
        ("size:>100k", "s.size > ?"),
        ("tag:load*", "LIKE lower(?)"),
        ("-tag:test", "NOT ("),
        ("seen:>=2026-01-01", "substr(s.first_seen"),
        ("invoice", "EXISTS (SELECT 1 FROM names"),
    ],
)
def test_query_compiles(query, fragment):
    assert fragment in compile_query(query).where


def test_query_values_are_parameters_not_sql():
    q = compile_query('family:"x\'); DROP TABLE samples; --"')
    assert "DROP" not in q.where and q.params == ["x'); DROP TABLE samples; --"]


def test_size_units():
    assert compile_query("size:2mb").params == [2 * 1024 * 1024]
    assert compile_query("size:<=500").params == [500]


@pytest.mark.parametrize("bad", ["colour:red", "size:huge", "seen:yesterday", "label:", "score:x"])
def test_bad_queries_explain_themselves(bad):
    with pytest.raises(QueryError):
        compile_query(bad)
