"""The origin-binding vectors in vectors/binding (contributed by Tom Cranstoun)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

import cps_attestation
import cps_canonical
import vectors
from verify_site import AUDIT_PATH, verify_site

BINDING = vectors.VECTORS / "binding"
VECTOR_DIRS = sorted(path for path in BINDING.iterdir() if path.is_dir())
IDS = [path.name for path in VECTOR_DIRS]


def load(vector: Path, name: str):
    text = (vector / name).read_text(encoding="utf-8")
    return text if name.endswith(".html") else json.loads(text)


def served(vector: Path):
    """The page, its Record, its key and the expected result, as fetched from fetchUrl."""
    html, expected = load(vector, "input.html"), load(vector, "expected.json")
    record = cps_canonical.find_record(html)
    entry = {key["keyId"]: key for key in load(vector, "keys.json")["keys"]}[record["signature"]["keyId"]]
    return html, record, cps_attestation.public_key_from_jwk(entry["publicKeyJwk"]), expected


@pytest.mark.parametrize("vector", VECTOR_DIRS, ids=IDS)
def test_draft_04_steps_pass(vector: Path) -> None:
    html, record, key, _ = served(vector)
    assert cps_canonical.verify(html, record, key)


@pytest.mark.parametrize("vector", VECTOR_DIRS, ids=IDS)
def test_binding_matches_the_expected_verdict(vector: Path) -> None:
    html, record, _, expected = served(vector)
    binding = cps_canonical.origin_binding(record, expected["fetchUrl"], html)
    assert (binding == "bound") is expected["bound"]
    assert (binding != "mismatch") is expected["valid"]


@pytest.mark.parametrize("vector", VECTOR_DIRS, ids=IDS)
def test_stored_canonical_record_is_reproduced(vector: Path) -> None:
    _, record, _, expected = served(vector)
    if "canonicalRecord" not in expected:
        pytest.skip("vector stores no canonical Record")
    canonical = cps_canonical.canonical_record(record)
    assert canonical.decode("utf-8") == expected["canonicalRecord"]
    assert hashlib.sha256(canonical).hexdigest() == expected["canonicalRecordSha256"]
    assert record == expected["signedRecord"]


@pytest.mark.parametrize("vector", VECTOR_DIRS, ids=IDS)
def test_verify_site_reports_the_expected_verdict(vector: Path) -> None:
    html, record, _, expected = served(vector)
    page_url = expected["fetchUrl"]
    parts = urlsplit(page_url)
    base = f"{parts.scheme}://{parts.netloc}"
    listing = {
        "site": {"keys": base + AUDIT_PATH + "/keys"},
        "documents": [{"@id": record["@id"], "url": page_url, "signature": record["signature"]}],
    }
    responses = {
        base + AUDIT_PATH: json.dumps(listing),
        base + AUDIT_PATH + "/keys": json.dumps(load(vector, "keys.json")),
        page_url: html,
    }

    [result] = verify_site(base, lambda url: (responses[url], "", url))

    assert (result.status == "valid") is expected["valid"]
    if not expected["valid"]:
        assert result.detail == "record url does not belong to the fetched page"
