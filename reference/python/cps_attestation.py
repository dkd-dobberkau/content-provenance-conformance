"""Reference implementation of registry attestations (draft for the next
specification version; design: cms-provenance.org,
docs/superpowers/specs/2026-11-29-reference-registry-design.md).

An identity attestation is a signed statement by a registry that a site and
its keys belong to a named publisher. Before attesting, the registry checks a
challenge response the site publishes, signed with its site key. Both objects
are signed like a Record: Ed25519 over the JCS bytes of the object without its
"signature" member (Annex A.4, A.5).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import cps_canonical

CONTEXT = ["https://schema.org", "https://cms-provenance.org/ns/v1"]
DOMAIN_AND_KEY_CONTROL = "https://cms-provenance.org/ns/v1#domainAndKeyControl"
CHALLENGE_PATH = "/.well-known/content-provenance/registry-challenge"
REVOCATION_SERVICE = "CpsRevocationList"


# --------------------------------------------------------------------------
# Signing any CPS object (JCS without "signature", Ed25519)
# --------------------------------------------------------------------------

def sign_object(value: dict[str, Any], private_key: Ed25519PrivateKey, key_id: str) -> dict[str, Any]:
    return cps_canonical.sign(value, private_key, key_id)


def verify_object(value: dict[str, Any], public_key: Ed25519PublicKey) -> bool:
    signature = value.get("signature")
    if not isinstance(signature, dict) or signature.get("algorithm") != "Ed25519":
        return False
    try:
        public_key.verify(_base64url_decode(str(signature.get("signatureValue", ""))), cps_canonical.canonical_record(value))
    except Exception:  # InvalidSignature, or malformed input
        return False
    return True


# --------------------------------------------------------------------------
# Keys as JWK (RFC 8037)
# --------------------------------------------------------------------------

def jwk(public_key: Ed25519PublicKey) -> dict[str, str]:
    raw = public_key.public_bytes_raw()
    return {"kty": "OKP", "crv": "Ed25519", "x": _base64url(raw)}


def public_key_from_jwk(value: Any) -> Ed25519PublicKey | None:
    if not isinstance(value, dict) or value.get("kty") != "OKP" or value.get("crv") != "Ed25519":
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(_base64url_decode(str(value.get("x", ""))))
    except ValueError:
        return None


def same_key(left: Any, right: Any) -> bool:
    """Two JWKs name the same Ed25519 key (members other than kty, crv, x are ignored)."""
    a, b = public_key_from_jwk(left), public_key_from_jwk(right)
    return a is not None and b is not None and a.public_bytes_raw() == b.public_bytes_raw()


# --------------------------------------------------------------------------
# did:web (W3C did:web method)
# --------------------------------------------------------------------------

def did_web_url(did: str) -> str:
    """The URL of the DID document of a did:web DID."""
    if not did.startswith("did:web:"):
        raise ValueError(f"not a did:web DID: {did}")
    parts = [unquote(part) for part in did.removeprefix("did:web:").split("#", 1)[0].split(":")]
    host, path = parts[0], parts[1:]
    return f"https://{host}/" + ("/".join(path) + "/did.json" if path else ".well-known/did.json")


def did_document(did: str, keys: dict[str, Ed25519PublicKey], active: list[str], about_url: str, revocation_url: str) -> dict[str, Any]:
    """A DID document listing every key by fragment; only `active` ones may sign attestations."""
    return {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
        "id": did,
        "verificationMethod": [
            {"id": f"{did}#{fragment}", "type": "JsonWebKey2020", "controller": did, "publicKeyJwk": jwk(key)}
            for fragment, key in keys.items()
        ],
        "assertionMethod": [f"{did}#{fragment}" for fragment in active],
        "service": [
            {"id": f"{did}#revocations", "type": REVOCATION_SERVICE, "serviceEndpoint": revocation_url},
            {"id": f"{did}#about", "type": "LinkedDomains", "serviceEndpoint": about_url},
        ],
    }


def assertion_key(document: dict[str, Any], method_id: str) -> Ed25519PublicKey | None:
    """The public key of a verification method, if the document lets it make assertions."""
    if method_id not in document.get("assertionMethod", []):
        return None
    for method in document.get("verificationMethod", []):
        if method.get("id") == method_id:
            return public_key_from_jwk(method.get("publicKeyJwk"))
    return None


def revocation_url(document: dict[str, Any]) -> str | None:
    for service in document.get("service", []):
        if service.get("type") == REVOCATION_SERVICE and isinstance(service.get("serviceEndpoint"), str):
            return service["serviceEndpoint"]
    return None


# --------------------------------------------------------------------------
# Challenge response (published by the site, checked by the registry)
# --------------------------------------------------------------------------

def challenge_response(registry: str, site: str, nonce: str, issued_at: str, private_key: Ed25519PrivateKey, key_id: str) -> dict[str, Any]:
    return sign_object(
        {"@type": "RegistryChallengeResponse", "registry": registry, "site": site, "nonce": nonce, "issuedAt": issued_at},
        private_key,
        key_id,
    )


def challenge_problems(response: Any, registry: str, site: str, nonce: str, site_keys: dict[str, Ed25519PublicKey]) -> list[str]:
    """Why a challenge response does not prove control of site and key; empty if it does."""
    if not isinstance(response, dict) or response.get("@type") != "RegistryChallengeResponse":
        return ["not a RegistryChallengeResponse"]
    problems = []
    if response.get("registry") != registry:
        problems.append(f"registry is {response.get('registry')!r}, expected {registry!r}")
    if response.get("site") != site:
        problems.append(f"site is {response.get('site')!r}, expected {site!r}")
    if response.get("nonce") != nonce:
        problems.append("nonce does not match the challenge")
    key_id = (response.get("signature") or {}).get("keyId")
    key = site_keys.get(key_id) if isinstance(key_id, str) else None
    if key is None:
        problems.append(f"key {key_id!r} is not an active key of the site")
    elif not verify_object(response, key):
        problems.append("signature does not verify with the site key")
    return problems


# --------------------------------------------------------------------------
# Identity attestation (issued by the registry)
# --------------------------------------------------------------------------

def identity_attestation(
    *,
    attestation_id: str,
    issuer: str,
    site: str,
    keys: list[dict[str, Any]],
    publisher: dict[str, str],
    comment: str,
    issued_at: str,
    valid_until: str,
    private_key: Ed25519PrivateKey,
    key_id: str,
    method: str = DOMAIN_AND_KEY_CONTROL,
) -> dict[str, Any]:
    """keys: [{"keyId": ..., "publicKeyJwk": {...}}]; key_id: the issuer's verification method."""
    return sign_object(
        {
            "@context": CONTEXT,
            "@type": "ProvenanceAttestation",
            "@id": attestation_id,
            "attestationType": "identity",
            "issuer": issuer,
            "subject": {"site": site, "keys": keys},
            "statement": {"publisher": publisher, "method": method, "comment": comment},
            "issuedAt": issued_at,
            "validUntil": valid_until,
        },
        private_key,
        key_id,
    )


@dataclass(frozen=True)
class IdentityCheck:
    valid: bool
    detail: str
    publisher: str = ""
    covered_key_ids: frozenset[str] = frozenset()


def check_identity(
    attestation: Any,
    did_documents: dict[str, dict[str, Any] | None],
    site: str,
    site_keys: dict[str, Any],
    now: datetime,
    revoked: set[str] | None,
) -> IdentityCheck:
    """Check an identity attestation against the site it was served by.

    did_documents maps an issuer DID to its resolved document (None if it could
    not be fetched); site_keys maps keyId to JWK as published at /keys;
    revoked is None when the revocation list could not be fetched.
    """
    if not isinstance(attestation, dict) or attestation.get("@type") != "ProvenanceAttestation":
        return IdentityCheck(False, "not a ProvenanceAttestation")
    if attestation.get("attestationType") != "identity":
        return IdentityCheck(False, f"attestationType is {attestation.get('attestationType')!r}")
    issuer = attestation.get("issuer")
    document = did_documents.get(issuer) if isinstance(issuer, str) else None
    if document is None or document.get("id") != issuer:
        return IdentityCheck(False, f"DID document of {issuer!r} could not be resolved")
    key_id = (attestation.get("signature") or {}).get("keyId", "")
    key = assertion_key(document, key_id)
    if key is None:
        return IdentityCheck(False, f"{key_id!r} is not an assertion key of {issuer}")
    if not verify_object(attestation, key):
        return IdentityCheck(False, "signature does not verify")

    issued_at, valid_until = _time(attestation.get("issuedAt")), _time(attestation.get("validUntil"))
    if issued_at is None or valid_until is None:
        return IdentityCheck(False, "issuedAt or validUntil is not an RFC 3339 date-time")
    if not issued_at <= now < valid_until:
        return IdentityCheck(False, f"not valid at this time (valid until {attestation['validUntil']})")
    if revoked is not None and attestation.get("@id") in revoked:
        return IdentityCheck(False, "revoked by the issuer")

    subject = attestation.get("subject") or {}
    if cps_canonical.origin(str(subject.get("site", ""))) != cps_canonical.origin(site):
        return IdentityCheck(False, f"attests {subject.get('site')!r}, not {site!r}")
    covered = frozenset(
        entry.get("keyId")
        for entry in subject.get("keys", [])
        if isinstance(entry, dict) and same_key(entry.get("publicKeyJwk"), site_keys.get(entry.get("keyId")))
    )
    statement = attestation.get("statement") or {}
    publisher = str((statement.get("publisher") or {}).get("name", ""))
    method = "domain and key control" if statement.get("method") == DOMAIN_AND_KEY_CONTROL else str(statement.get("method", ""))
    detail = f"{publisher}, by {issuer} ({method})"
    if revoked is None:
        detail += "; not checked for revocation"
    return IdentityCheck(True, detail, publisher, covered)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def utc_now() -> datetime:
    return datetime.now(UTC)


def format_time(moment: datetime) -> str:
    return moment.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _base64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
