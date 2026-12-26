"""Checks every signed document of a site against Annex A.5.2.

    uv run python verify_site.py https://example.org/
    uv run python verify_site.py https://project.ddev.site/ --insecure   # local dev certificates

Walks the Audit Endpoint (following rel="next"), resolves keys through the key
endpoint, fetches each document and verifies hash and signature. Exits with 1
if any signed document fails verification.
"""

from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import cps_attestation
import cps_canonical
from check_endpoint import accept_for

AUDIT_PATH = "/.well-known/content-provenance"

# fetch(url) -> (body, Link header value) or (body, Link header value, URL after redirects)
Fetch = Callable[[str], tuple[str, ...]]


@dataclass(frozen=True)
class Result:
    url: str
    status: str  # "valid", "invalid", "unsigned"
    detail: str = ""
    key_id: str = ""  # the key a valid signature was made with


def verify_site(base_url: str, fetch: Fetch) -> list[Result]:
    listing_url = base_url.rstrip("/") + AUDIT_PATH
    entries, keys_url = [], None
    while listing_url:
        body, link = fetch(listing_url)[:2]
        listing = json.loads(body)
        keys_url = keys_url or listing.get("site", {}).get("keys")
        entries.extend(listing.get("documents", []))
        listing_url = _next_link(link)

    keys = _load_keys(keys_url, fetch) if keys_url else {}
    return [_verify_entry(entry, keys, fetch) for entry in entries]


def _verify_entry(entry: dict, keys: dict[str, Ed25519PublicKey], fetch: Fetch) -> Result:
    url = entry["url"]
    if "signature" not in entry:
        return Result(url, "unsigned")

    response = fetch(url)
    html, final_url = response[0], response[2] if len(response) > 2 else url
    record = cps_canonical.find_record(html)
    if record is None:
        return Result(url, "invalid", "page has no provenance record")
    if record.get("@id") != entry.get("@id"):
        return Result(url, "invalid", "record identifier differs from the audit listing")
    binding = cps_canonical.origin_binding(record, final_url, html)
    if binding == "mismatch":
        return Result(url, "invalid", "record url does not belong to the fetched page")
    key = keys.get(record.get("signature", {}).get("keyId", ""))
    if key is None:
        return Result(url, "invalid", "signing key is not published")
    if record.get("contentHash") != cps_canonical.content_hash(html):
        return Result(url, "invalid", "content hash does not match the delivered page")
    if not cps_canonical.verify(html, record, key):
        return Result(url, "invalid", "signature does not verify")
    key_id = record["signature"]["keyId"]
    notes = ["not bound to its origin (record has no url)"] if binding == "unbound" else []
    if cps_canonical.key_owner(key_id, final_url) == "foreign":
        notes.append(f"signing key belongs to {key_id.split('#', 1)[0]}, not to this site (not signed from Draft 0.5)")
    return Result(url, "valid", "; ".join(notes), key_id)


def _load_keys(keys_url: str, fetch: Fetch) -> dict[str, Ed25519PublicKey]:
    keys = {}
    for key_id, jwk in _load_jwks(keys_url, fetch).items():
        if (key := cps_attestation.public_key_from_jwk(jwk)) is not None:
            keys[key_id] = key
    return keys


def _load_jwks(keys_url: str, fetch: Fetch) -> dict[str, dict]:
    body = fetch(keys_url)[0]
    return {key["keyId"]: key.get("publicKeyJwk", {}) for key in json.loads(body).get("keys", []) if "keyId" in key}


def verify_identities(base_url: str, fetch: Fetch, now: datetime | None = None) -> list[cps_attestation.IdentityCheck]:
    """Check the identity attestations of the listing's site object (not part of any level)."""
    site = json.loads(fetch(base_url.rstrip("/") + AUDIT_PATH)[0]).get("site", {})
    attestations = site.get("attestations", [])
    if not attestations:
        return []
    jwks = _load_jwks(site["keys"], fetch) if site.get("keys") else {}
    documents: dict[str, dict | None] = {}
    revoked: dict[str, set[str] | None] = {}
    checks = []
    for attestation in attestations:
        issuer = attestation.get("issuer") if isinstance(attestation, dict) else None
        if isinstance(issuer, str) and issuer not in documents:
            documents[issuer] = _fetch_json(cps_attestation.did_web_url(issuer), fetch) if issuer.startswith("did:web:") else None
            list_url = cps_attestation.revocation_url(documents[issuer] or {})
            listed = _fetch_json(list_url, fetch) if list_url else None
            revoked[issuer] = {entry.get("@id") for entry in listed.get("revoked", [])} if isinstance(listed, dict) else None
        checks.append(cps_attestation.check_identity(
            attestation, documents, base_url.rstrip("/"), jwks, now or cps_attestation.utc_now(), revoked.get(issuer)
        ))
    return checks


def _fetch_json(url: str, fetch: Fetch) -> dict | None:
    try:
        value = json.loads(fetch(url)[0])
    except Exception:  # network errors and invalid JSON count as "could not be fetched"
        return None
    return value if isinstance(value, dict) else None


def _next_link(link_header: str) -> str | None:
    match = re.search(r'<([^>]+)>\s*;\s*rel="next"', link_header or "")
    return match.group(1) if match else None


def http_fetch(insecure: bool = False) -> Fetch:
    context = ssl._create_unverified_context() if insecure else None

    def fetch(url: str) -> tuple[str, str, str]:
        request = urllib.request.Request(url, headers={"User-Agent": "cps-verify-site/0.3", "Accept": accept_for(url)})
        with urllib.request.urlopen(request, context=context, timeout=30) as response:
            return response.read().decode("utf-8"), response.headers.get("Link", ""), response.geturl()

    return fetch


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("site", help="base URL of the site")
    parser.add_argument("--insecure", action="store_true", help="skip TLS certificate checks (local development only)")
    arguments = parser.parse_args()

    results = verify_site(arguments.site, http_fetch(arguments.insecure))
    for result in results:
        print(f"{result.status:9} {result.url}" + (f"  ({result.detail})" if result.detail else ""))
    counts = {status: sum(r.status == status for r in results) for status in ("valid", "invalid", "unsigned")}
    print(f"\n{len(results)} documents: {counts['valid']} valid, {counts['invalid']} invalid, {counts['unsigned']} unsigned")

    used_keys = {result.key_id for result in results if result.status == "valid"}
    for check in verify_identities(arguments.site, http_fetch(arguments.insecure)):
        if not check.valid:
            print(f"identity attestation not accepted: {check.detail}")
            continue
        print(f"identity: {check.detail}")
        uncovered = sorted(used_keys - check.covered_key_ids)
        if uncovered:
            print(f"  does not cover the signing keys {', '.join(uncovered)}")
    return 1 if counts["invalid"] else 0


if __name__ == "__main__":
    sys.exit(main())
