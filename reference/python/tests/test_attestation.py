from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import cps_attestation
import registry
import vectors
from check_endpoint import AUDIT_PATH
from verify_site import verify_identities

VECTOR = vectors.ATTESTATIONS / "01-identity"
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def load(name: str) -> dict:
    return json.loads((VECTOR / name).read_text())


def check(attestation: dict, site: str = vectors.VECTOR_SITE, revoked: set[str] | None = frozenset(), now: datetime = NOW, site_keys: dict | None = None):
    key_id = load("attestation.json")["subject"]["keys"][0]["keyId"]
    keys = site_keys if site_keys is not None else {key_id: load("attestation.json")["subject"]["keys"][0]["publicKeyJwk"]}
    return cps_attestation.check_identity(attestation, {vectors.VECTOR_REGISTRY: load("did.json")}, site, keys, now, revoked)


# --------------------------------------------------------------------------
# Vector
# --------------------------------------------------------------------------

def test_attestation_vector_is_reproducible() -> None:
    for name, value in vectors.attestation_vector().items():
        assert load(name) == value, name


def test_vector_attestation_is_valid_and_covers_the_site_key() -> None:
    result = check(load("attestation.json"))
    assert result.valid, result.detail
    assert result.publisher == "Example publisher"
    assert result.covered_key_ids == {"cps-test-rfc8032-1"}
    assert "domain and key control" in result.detail


def test_vector_challenge_response_proves_the_site_key() -> None:
    private_key, key_id, _ = vectors.test_key()
    problems = cps_attestation.challenge_problems(
        load("challenge-response.json"), vectors.VECTOR_REGISTRY, vectors.VECTOR_SITE, "c2lnbmVkLWNoYWxsZW5nZS1ub25jZQ", {key_id: private_key.public_key()}
    )
    assert problems == []


# --------------------------------------------------------------------------
# Identity checks that must fail
# --------------------------------------------------------------------------

def test_changed_attestation_does_not_verify() -> None:
    attestation = load("attestation.json")
    attestation["statement"]["publisher"]["name"] = "Someone else"
    assert check(attestation).detail == "signature does not verify"


def test_attestation_for_another_site_is_refused() -> None:
    assert not check(load("attestation.json"), site="https://copy.example").valid


def test_expired_and_revoked_attestations_are_refused() -> None:
    attestation = load("attestation.json")
    assert "not valid at this time" in check(attestation, now=datetime(2028, 1, 1, tzinfo=UTC)).detail
    assert check(attestation, revoked={attestation["@id"]}).detail == "revoked by the issuer"


def test_unknown_revocation_state_is_reported_but_accepted() -> None:
    result = check(load("attestation.json"), revoked=None)
    assert result.valid
    assert "not checked for revocation" in result.detail


def test_key_reused_under_the_same_id_is_not_covered() -> None:
    other = cps_attestation.jwk(Ed25519PrivateKey.generate().public_key())
    result = check(load("attestation.json"), site_keys={"cps-test-rfc8032-1": other})
    assert result.valid
    assert result.covered_key_ids == frozenset()


def test_retired_registry_key_cannot_attest() -> None:
    document = load("did.json")
    document["assertionMethod"] = []
    result = cps_attestation.check_identity(load("attestation.json"), {vectors.VECTOR_REGISTRY: document}, vectors.VECTOR_SITE, {}, NOW, set())
    assert "not an assertion key" in result.detail


def test_challenge_response_with_wrong_nonce_or_key_is_refused() -> None:
    _, key_id, _ = vectors.test_key()
    other = Ed25519PrivateKey.generate().public_key()
    problems = cps_attestation.challenge_problems(load("challenge-response.json"), vectors.VECTOR_REGISTRY, vectors.VECTOR_SITE, "other", {key_id: other})
    assert "nonce does not match the challenge" in problems
    assert "signature does not verify with the site key" in problems


@pytest.mark.parametrize(("did", "url"), [
    ("did:web:cms-provenance.org:registry", "https://cms-provenance.org/registry/did.json"),
    ("did:web:example.com", "https://example.com/.well-known/did.json"),
    ("did:web:localhost%3A8443:a:b", "https://localhost:8443/a/b/did.json"),
    ("did:web:example.com#key-1", "https://example.com/.well-known/did.json"),
])
def test_did_web_url(did: str, url: str) -> None:
    assert cps_attestation.did_web_url(did) == url


# --------------------------------------------------------------------------
# Registry flow and verify_site, against a fake site
# --------------------------------------------------------------------------

SITE = "https://demo.example"
REGISTRY_BASE = "https://registry.example/"


def site_responses(site_key: Ed25519PrivateKey, response: dict | None, attestations: list | None = None) -> dict[str, dict]:
    listing = {"site": {"url": SITE + "/", "keys": SITE + AUDIT_PATH + "/keys"}, "documents": []}
    if attestations is not None:
        listing["site"]["attestations"] = attestations
    return {
        SITE + AUDIT_PATH: listing,
        SITE + AUDIT_PATH + "/keys": {"keys": [{"keyId": "site-1", "publicKeyJwk": cps_attestation.jwk(site_key.public_key()), "retiredAt": None}]},
        SITE + cps_attestation.CHALLENGE_PATH: response,
    }


def run_registry(tmp_path: Path) -> tuple[Path, Path, Ed25519PrivateKey]:
    state, out = tmp_path / "state", tmp_path / "out"
    registry.generate_key(state, "key-1")
    registry.write_did_document(out, state, vectors.VECTOR_REGISTRY, REGISTRY_BASE)
    return state, out, Ed25519PrivateKey.generate()


def open_challenge(state: Path) -> str:
    path = registry.challenge_file(state, SITE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"site": SITE, "nonce": "n-1"}))
    return "n-1"


def test_registry_key_file_is_private(tmp_path: Path) -> None:
    path = registry.generate_key(tmp_path, "key-1")
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(registry.RegistryError):
        registry.generate_key(tmp_path, "key-1")


def test_registry_attests_a_site_that_answers_its_challenge(tmp_path: Path) -> None:
    state, out, site_key = run_registry(tmp_path)
    nonce = open_challenge(state)
    response = cps_attestation.challenge_response(vectors.VECTOR_REGISTRY, SITE, nonce, "2026-11-30T10:00:00Z", site_key, "site-1")
    responses = site_responses(site_key, response)

    attestation = registry.attest(SITE, "Demo", "https://example.org/", out, state, vectors.VECTOR_REGISTRY, REGISTRY_BASE, responses.__getitem__)

    assert attestation["@id"] == REGISTRY_BASE + "attestations/demo.example.json"
    assert json.loads((out / "attestations" / "demo.example.json").read_text()) == attestation
    assert [entry["@id"] for entry in json.loads((out / "index.json").read_text())["attestations"]] == [attestation["@id"]]
    assert not registry.challenge_file(state, SITE).exists()
    did_document = json.loads((out / "did.json").read_text())
    result = cps_attestation.check_identity(
        attestation, {vectors.VECTOR_REGISTRY: did_document}, SITE, {"site-1": cps_attestation.jwk(site_key.public_key())}, cps_attestation.utc_now(), set()
    )
    assert result.valid, result.detail
    assert result.covered_key_ids == {"site-1"}


def test_registry_refuses_a_wrong_challenge_response(tmp_path: Path) -> None:
    state, out, site_key = run_registry(tmp_path)
    open_challenge(state)
    response = cps_attestation.challenge_response(vectors.VECTOR_REGISTRY, SITE, "stale", "2026-11-30T10:00:00Z", site_key, "site-1")

    with pytest.raises(registry.RegistryError, match="nonce"):
        registry.attest(SITE, "Demo", "https://example.org/", out, state, vectors.VECTOR_REGISTRY, REGISTRY_BASE, site_responses(site_key, response).__getitem__)
    assert not (out / "attestations").exists()


def test_revocation_is_listed_once(tmp_path: Path) -> None:
    _, out, _ = run_registry(tmp_path)
    registry.revoke("https://registry.example/attestations/demo.example.json", out)
    registry.revoke("https://registry.example/attestations/demo.example.json", out)
    assert len(json.loads((out / "revoked.json").read_text())["revoked"]) == 1


def test_verify_site_reports_the_identity_of_the_listing(tmp_path: Path) -> None:
    state, out, site_key = run_registry(tmp_path)
    nonce = open_challenge(state)
    response = cps_attestation.challenge_response(vectors.VECTOR_REGISTRY, SITE, nonce, "2026-11-30T10:00:00Z", site_key, "site-1")
    attestation = registry.attest(SITE, "Demo", "https://example.org/", out, state, vectors.VECTOR_REGISTRY, REGISTRY_BASE, site_responses(site_key, response).__getitem__)

    json_responses = site_responses(site_key, response, [attestation]) | {
        cps_attestation.did_web_url(vectors.VECTOR_REGISTRY): json.loads((out / "did.json").read_text()),
        REGISTRY_BASE + "revoked.json": json.loads((out / "revoked.json").read_text()),
    }

    def fetch(url: str) -> tuple[str, str, str]:
        return json.dumps(json_responses[url]), "", url

    [result] = verify_identities(SITE, fetch)
    assert result.valid, result.detail
    assert result.detail == "Demo, by did:web:registry.example (domain and key control)"

    registry.revoke(attestation["@id"], out)
    json_responses[REGISTRY_BASE + "revoked.json"] = json.loads((out / "revoked.json").read_text())
    [revoked] = verify_identities(SITE, fetch)
    assert revoked.detail == "revoked by the issuer"


def test_listing_without_attestations_reports_none() -> None:
    responses = site_responses(Ed25519PrivateKey.generate(), None)
    assert verify_identities(SITE, lambda url: (json.dumps(responses[url]), "", url)) == []


def test_listing_with_attestations_matches_the_schema() -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads((vectors.VECTORS.parent / "schemas" / "audit-endpoint.schema.json").read_text())
    attestation_schema = {"$ref": "#/$defs/attestation", "$defs": schema["$defs"]}
    Draft202012Validator(attestation_schema).validate(load("attestation.json"))
