"""Operates a static reference registry: keys, DID document, challenges and
identity attestations, all as files.

The registry signs offline. Its private keys stay in the state directory
(default ~/.config/cps-registry, mode 0600); everything it publishes is written
to the output directory, which is then deployed as static files.

    uv run python registry.py keygen
    uv run python registry.py did-document --out ../../../cms-provenance.org/registry
    uv run python registry.py challenge https://demo.example
    uv run python registry.py attest https://demo.example --name "Demo" --id https://example.org/ --out …
    uv run python registry.py revoke https://…/attestations/demo.example.json --out …
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import ssl
import sys
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import cps_attestation
from check_endpoint import AUDIT_PATH

DEFAULT_DID = "did:web:cms-provenance.org:registry"
DEFAULT_BASE = "https://cms-provenance.org/registry/"
DEFAULT_STATE = Path.home() / ".config" / "cps-registry"
COMMENT = "Reference registry: checks control of the domain and the site key, not the legal identity of the publisher."


class RegistryError(Exception):
    pass


# --------------------------------------------------------------------------
# State: private keys and open challenges
# --------------------------------------------------------------------------

def generate_key(state: Path, fragment: str) -> Path:
    path = state / "keys" / f"{fragment}.json"
    if path.exists():
        raise RegistryError(f"{path} exists; choose another fragment")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    seed = Ed25519PrivateKey.generate().private_bytes_raw()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as file:
        json.dump({"fragment": fragment, "privateKeySeedHex": seed.hex(), "retired": False}, file, indent=2)
    return path


def load_keys(state: Path) -> dict[str, tuple[Ed25519PrivateKey, bool]]:
    """fragment -> (private key, retired), sorted by fragment."""
    keys = {}
    for path in sorted((state / "keys").glob("*.json")):
        entry = json.loads(path.read_text())
        keys[entry["fragment"]] = (Ed25519PrivateKey.from_private_bytes(bytes.fromhex(entry["privateKeySeedHex"])), bool(entry.get("retired")))
    return keys


def active_key(state: Path) -> tuple[str, Ed25519PrivateKey]:
    active = [(fragment, key) for fragment, (key, retired) in load_keys(state).items() if not retired]
    if not active:
        raise RegistryError("no active registry key; run keygen first")
    return active[-1]


def challenge_file(state: Path, site: str) -> Path:
    return state / "challenges" / f"{host_name(site)}.json"


# --------------------------------------------------------------------------
# Published files
# --------------------------------------------------------------------------

def write_did_document(out: Path, state: Path, did: str, base: str) -> Path:
    keys = load_keys(state)
    if not keys:
        raise RegistryError("no registry key; run keygen first")
    public = {fragment: key.public_key() for fragment, (key, _) in keys.items()}
    active = [fragment for fragment, (_, retired) in keys.items() if not retired]
    document = cps_attestation.did_document(did, public, active, base, base + "revoked.json")
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / "did.json", document)
    for name, empty in (("revoked.json", {"revoked": []}), ("index.json", {"attestations": []})):
        if not (out / name).exists():
            _write_json(out / name, empty)
    return out / "did.json"


def attest(site: str, name: str, publisher_id: str, out: Path, state: Path, did: str, base: str, fetch_json, valid_days: int = 365) -> dict[str, Any]:
    site = site.rstrip("/")
    pending = challenge_file(state, site)
    if not pending.exists():
        raise RegistryError(f"no open challenge for {site}; run challenge first")
    nonce = json.loads(pending.read_text())["nonce"]

    response = fetch_json(site + cps_attestation.CHALLENGE_PATH)
    site_keys = {
        entry["keyId"]: entry["publicKeyJwk"]
        for entry in fetch_json(site + AUDIT_PATH + "/keys").get("keys", [])
        if entry.get("retiredAt") is None and "keyId" in entry
    }
    active_public = {key_id: key for key_id, value in site_keys.items() if (key := cps_attestation.public_key_from_jwk(value))}
    problems = cps_attestation.challenge_problems(response, did, site, nonce, active_public)
    if problems:
        raise RegistryError("challenge response refused: " + "; ".join(problems))

    # Only the key that signed the challenge is proven to be held by the site.
    challenge_key = response["signature"]["keyId"]
    fragment, private_key = active_key(state)
    now = cps_attestation.utc_now()
    attestation = cps_attestation.identity_attestation(
        attestation_id=f"{base}attestations/{host_name(site)}.json",
        issuer=did,
        site=site,
        keys=[{"keyId": challenge_key, "publicKeyJwk": site_keys[challenge_key]}],
        publisher={"name": name, "@id": publisher_id},
        comment=COMMENT,
        issued_at=cps_attestation.format_time(now),
        valid_until=cps_attestation.format_time(now + timedelta(days=valid_days)),
        private_key=private_key,
        key_id=f"{did}#{fragment}",
    )
    (out / "attestations").mkdir(parents=True, exist_ok=True)
    _write_json(out / "attestations" / f"{host_name(site)}.json", attestation)
    _update_index(out, attestation)
    pending.unlink()
    return attestation


def revoke(attestation_id: str, out: Path) -> None:
    path = out / "revoked.json"
    revoked = json.loads(path.read_text()) if path.exists() else {"revoked": []}
    if attestation_id not in {entry["@id"] for entry in revoked["revoked"]}:
        revoked["revoked"].append({"@id": attestation_id, "revokedAt": cps_attestation.format_time(cps_attestation.utc_now())})
    _write_json(path, revoked)


def _update_index(out: Path, attestation: dict[str, Any]) -> None:
    path = out / "index.json"
    index = json.loads(path.read_text()) if path.exists() else {"attestations": []}
    entries = [entry for entry in index["attestations"] if entry["@id"] != attestation["@id"]]
    entries.append({
        "@id": attestation["@id"],
        "site": attestation["subject"]["site"],
        "issuedAt": attestation["issuedAt"],
        "validUntil": attestation["validUntil"],
    })
    _write_json(path, {"attestations": sorted(entries, key=lambda entry: entry["@id"])})


def host_name(site: str) -> str:
    """File name for a site: its host, and the port if one is given."""
    return urlsplit(site).netloc.replace(":", "_")


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def http_json(insecure: bool = False):
    context = ssl._create_unverified_context() if insecure else None

    def fetch(url: str) -> Any:
        request = urllib.request.Request(url, headers={"User-Agent": "cps-registry/0.1", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, context=context, timeout=30) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise RegistryError(f"{url} answered {error.code}") from error
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise RegistryError(f"{url} could not be read: {error}") from error

    return fetch


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE, help="directory of private keys and open challenges")
    parser.add_argument("--did", default=DEFAULT_DID)
    parser.add_argument("--base", default=DEFAULT_BASE, help="URL the output directory is published at, ending with /")
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="create a registry key")
    keygen.add_argument("--fragment", default="key-" + cps_attestation.utc_now().strftime("%Y-%m"))

    did_document = commands.add_parser("did-document", help="write did.json (and empty index and revocation list)")
    did_document.add_argument("--out", type=Path, required=True)

    challenge = commands.add_parser("challenge", help="open a challenge for a site")
    challenge.add_argument("site")

    attest_command = commands.add_parser("attest", help="check the challenge response and attest the site")
    attest_command.add_argument("site")
    attest_command.add_argument("--name", required=True, help="publisher name")
    attest_command.add_argument("--id", required=True, help="publisher URI")
    attest_command.add_argument("--out", type=Path, required=True)
    attest_command.add_argument("--valid-days", type=int, default=365)
    attest_command.add_argument("--insecure", action="store_true", help="skip TLS certificate checks (local development only)")

    revoke_command = commands.add_parser("revoke", help="revoke an attestation by its @id")
    revoke_command.add_argument("attestation_id")
    revoke_command.add_argument("--out", type=Path, required=True)

    arguments = parser.parse_args()
    try:
        if arguments.command == "keygen":
            print(f"wrote {generate_key(arguments.state, arguments.fragment)}")
        elif arguments.command == "did-document":
            print(f"wrote {write_did_document(arguments.out, arguments.state, arguments.did, arguments.base)}")
        elif arguments.command == "challenge":
            site = arguments.site.rstrip("/")
            nonce = secrets.token_urlsafe(24)
            path = challenge_file(arguments.state, site)
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _write_json(path, {"site": site, "nonce": nonce, "createdAt": cps_attestation.format_time(cps_attestation.utc_now())})
            print(f"nonce: {nonce}\n\nOn the site, publish a signed response at {site}{cps_attestation.CHALLENGE_PATH}")
            print(f"(TYPO3: typo3 provenance:registry:challenge {arguments.did} {nonce}), then run attest.")
        elif arguments.command == "attest":
            attestation = attest(arguments.site, arguments.name, arguments.id, arguments.out, arguments.state,
                                 arguments.did, arguments.base, http_json(arguments.insecure), arguments.valid_days)
            print(f"wrote {attestation['@id']} (valid until {attestation['validUntil']})")
        elif arguments.command == "revoke":
            revoke(arguments.attestation_id, arguments.out)
            print(f"revoked {arguments.attestation_id}")
    except RegistryError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
