"""Builds the expected results of the canonicalisation vectors.

Run `uv run python vectors.py` after changing a vector input; the tests then
check that the stored results are reproducible.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import cps_attestation
import cps_canonical

VECTORS = Path(__file__).resolve().parents[2] / "vectors"
CANONICALIZATION = VECTORS / "canonicalization"


def test_key() -> tuple[Ed25519PrivateKey, str, str]:
    key = json.loads((VECTORS / "keys" / "test-key.json").read_text())
    private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key["privateKeySeedHex"]))
    return private_key, key["keyId"], key["publicKeyHex"]


def vector_dirs() -> list[Path]:
    return sorted(path for path in CANONICALIZATION.iterdir() if path.is_dir())


def expected_result(vector: Path) -> dict[str, Any]:
    html = (vector / "input.html").read_text(encoding="utf-8")
    record = json.loads((vector / "record.json").read_text(encoding="utf-8"))
    record["contentHash"] = cps_canonical.content_hash(html)
    canonical = cps_canonical.canonical_record(record)
    private_key, key_id, _ = test_key()
    return {
        "contentHash": record["contentHash"],
        "canonicalRecord": canonical.decode("utf-8"),
        "canonicalRecordSha256": hashlib.sha256(canonical).hexdigest(),
        "signedRecord": cps_canonical.sign(record, private_key, key_id),
    }


ATTESTATIONS = VECTORS / "attestations"
VECTOR_REGISTRY = "did:web:registry.example"
VECTOR_SITE = "https://example.org"


def attestation_vector() -> dict[str, Any]:
    """The identity attestation vector: the RFC 8032 test key signs as site and as registry."""
    private_key, key_id, _ = test_key()
    public = private_key.public_key()
    response = cps_attestation.challenge_response(
        VECTOR_REGISTRY, VECTOR_SITE, "c2lnbmVkLWNoYWxsZW5nZS1ub25jZQ", "2026-11-30T10:00:00Z", private_key, key_id
    )
    attestation = cps_attestation.identity_attestation(
        attestation_id="https://registry.example/attestations/example.org.json",
        issuer=VECTOR_REGISTRY,
        site=VECTOR_SITE,
        keys=[{"keyId": key_id, "publicKeyJwk": cps_attestation.jwk(public)}],
        publisher={"name": "Example publisher", "@id": "https://example.org/about"},
        comment="Test vector; the key is public.",
        issued_at="2026-11-30T10:05:00Z",
        valid_until="2027-11-30T10:05:00Z",
        private_key=private_key,
        key_id=f"{VECTOR_REGISTRY}#key-1",
    )
    did_document = cps_attestation.did_document(
        VECTOR_REGISTRY, {"key-1": public}, ["key-1"], "https://registry.example/", "https://registry.example/revoked.json"
    )
    canonical_response = cps_canonical.canonical_record(response)
    canonical_attestation = cps_canonical.canonical_record(attestation)
    return {
        "challenge-response.json": response,
        "attestation.json": attestation,
        "did.json": did_document,
        "expected.json": {
            "canonicalChallengeResponse": canonical_response.decode("utf-8"),
            "canonicalChallengeResponseSha256": hashlib.sha256(canonical_response).hexdigest(),
            "canonicalAttestation": canonical_attestation.decode("utf-8"),
            "canonicalAttestationSha256": hashlib.sha256(canonical_attestation).hexdigest(),
        },
    }


def write_all() -> None:
    for vector in vector_dirs():
        result = json.dumps(expected_result(vector), indent=2, ensure_ascii=False) + "\n"
        (vector / "expected.json").write_text(result, encoding="utf-8")
        print(f"wrote {vector.name}/expected.json")
    target = ATTESTATIONS / "01-identity"
    target.mkdir(parents=True, exist_ok=True)
    for name, value in attestation_vector().items():
        (target / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote attestations/01-identity/{name}")


if __name__ == "__main__":
    write_all()
