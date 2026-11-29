from __future__ import annotations

import base64
import json

import vectors
from verify_site import verify_site

SITE = "https://example.org"
VECTOR = vectors.CANONICALIZATION / "01-basic"


def fake_site(page_html: str) -> dict[str, tuple[str, str]]:
    signed = json.loads((VECTOR / "expected.json").read_text())["signedRecord"]
    _, key_id, public_hex = vectors.test_key()
    x = base64.urlsafe_b64encode(bytes.fromhex(public_hex)).rstrip(b"=").decode()
    page = page_html.replace("</head>", f'<script type="application/ld+json">{json.dumps(signed)}</script></head>')
    listing_1 = {"site": {"keys": f"{SITE}/keys"}, "documents": [{"url": f"{SITE}/a", "@id": signed["@id"], "signature": signed["signature"]}]}
    listing_2 = {"documents": [{"url": f"{SITE}/b", "@id": "urn:x"}]}
    return {
        f"{SITE}/.well-known/content-provenance": (json.dumps(listing_1), f'<{SITE}/audit?page=2>; rel="next"'),
        f"{SITE}/audit?page=2": (json.dumps(listing_2), ""),
        f"{SITE}/keys": (json.dumps({"keys": [{"keyId": key_id, "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": x}}]}), ""),
        f"{SITE}/a": (page, ""),
    }


def test_valid_signed_page_and_unsigned_page_across_listing_pages() -> None:
    responses = fake_site((VECTOR / "input.html").read_text())
    results = verify_site(SITE, responses.__getitem__)
    assert [(r.url, r.status) for r in results] == [(f"{SITE}/a", "valid"), (f"{SITE}/b", "unsigned")]


def test_changed_page_is_reported_invalid() -> None:
    responses = fake_site((VECTOR / "input.html").read_text().replace("Records", "Altered records"))
    results = verify_site(SITE, responses.__getitem__)
    assert results[0].status == "invalid"
    assert "content hash" in results[0].detail


URL_VECTOR = vectors.CANONICALIZATION / "09-record-url"


def bound_site(page_url: str, final_url: str | None = None) -> dict[str, tuple[str, ...]]:
    """A site serving the signed Record of the url vector at page_url."""
    signed = json.loads((URL_VECTOR / "expected.json").read_text())["signedRecord"]
    _, key_id, public_hex = vectors.test_key()
    x = base64.urlsafe_b64encode(bytes.fromhex(public_hex)).rstrip(b"=").decode()
    origin = page_url.split("/", 3)
    origin = f"{origin[0]}//{origin[2]}"
    page = (URL_VECTOR / "input.html").read_text().replace("</head>", f'<script type="application/ld+json">{json.dumps(signed)}</script></head>')
    listing = {"site": {"keys": f"{origin}/keys"}, "documents": [{"url": page_url, "@id": signed["@id"], "signature": signed["signature"]}]}
    return {
        f"{origin}/.well-known/content-provenance": (json.dumps(listing), ""),
        f"{origin}/keys": (json.dumps({"keys": [{"keyId": key_id, "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": x}}]}), ""),
        page_url: (page, "", final_url or page_url),
    }


def test_record_without_url_is_valid_but_reported_unbound() -> None:
    results = verify_site(SITE, fake_site((VECTOR / "input.html").read_text()).__getitem__)
    assert results[0].status == "valid"
    assert "not bound" in results[0].detail


def test_record_with_url_is_valid_on_its_origin() -> None:
    results = verify_site(SITE, bound_site(f"{SITE}/a").__getitem__)
    assert (results[0].status, results[0].detail) == ("valid", "")


def test_record_copied_to_another_origin_is_invalid() -> None:
    other = "https://copy.example"
    results = verify_site(other, bound_site(f"{other}/a").__getitem__)
    assert results[0].status == "invalid"
    assert "record url" in results[0].detail


def test_record_url_is_compared_after_redirects() -> None:
    results = verify_site(SITE, bound_site(f"{SITE}/", final_url=f"{SITE}/a").__getitem__)
    assert results[0].status == "valid"


def test_fetch_returning_the_final_url_everywhere_works() -> None:
    """http_fetch returns (body, Link, final URL) for every request, not only for pages."""
    responses = fake_site((VECTOR / "input.html").read_text())

    def fetch(url: str) -> tuple[str, str, str]:
        body, link = responses[url][:2]
        return body, link, url

    results = verify_site(SITE, fetch)
    assert [(r.url, r.status) for r in results] == [(f"{SITE}/a", "valid"), (f"{SITE}/b", "unsigned")]
