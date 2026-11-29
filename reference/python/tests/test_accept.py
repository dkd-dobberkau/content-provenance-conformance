from check_endpoint import accept_for


def test_documents_are_fetched_as_html() -> None:
    assert accept_for("https://example.org/page") == "text/html"


def test_audit_endpoint_is_fetched_as_json() -> None:
    assert accept_for("https://example.org/.well-known/content-provenance?page=2") == "application/json"
    assert accept_for("https://example.org/.well-known/content-provenance/keys") == "application/json"


def test_json_files_are_fetched_as_json() -> None:
    assert accept_for("https://cms-provenance.org/registry/did.json") == "application/json"
