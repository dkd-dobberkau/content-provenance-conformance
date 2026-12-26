# Content Provenance conformance suite

Test material for implementations of the
[Content Provenance Specification](https://github.com/dkd-dobberkau/content-provenance-spec).

## Contents

| Path | What it is |
| --- | --- |
| `vectors/canonicalization/` | Test vectors for Annex A: canonical text, content hash, canonical Record and Ed25519 signature |
| `vectors/facts/` | Test vectors for Section 3.3: Facts in the Record, their fragment elements and the Web Annotation of each Fact |
| `vectors/binding/` | Test vectors for the `url` member of a signed Record: a bound Record, the same Record replayed from a second origin, and a key held by another host as a counterexample (contributed by Tom Cranstoun) |
| `vectors/attestations/` | Draft for the next specification version: an identity attestation, the challenge response it rests on and the registry's DID document, all signed with the test key |
| `vectors/keys/test-key.json` | The Ed25519 test key from RFC 8032, section 7.1, TEST 1. Public; never use it for real content |
| `schemas/audit-endpoint.schema.json` | JSON Schema (2020-12) of the Audit Endpoint listing, its Document entries and the key resources (Section 3.4) |
| `reference/python/` | Reference implementations of Annex A (`cps_canonical.py`), Section 3.1 (`cps_record.py`) and Section 3.3 (`cps_facts.py`), written for clarity rather than speed, and the site checks below |

Each vector directory contains:

- `input.html`: the published page
- `expected-text.txt`: the canonical text, **written by hand** from the rules in Annex A.2
- `record.json`: the provenance record before signing
- `expected.json`: `contentHash`, the canonical Record (JCS), its SHA-256, and the signed Record

An implementation conforms to Annex A if it reproduces every
`expected-text.txt` and every value in `expected.json`.

Each Fact vector directory contains:

- `input.html`: a published page whose Record lists Facts under `claim`
- `plain.html`: the same page without the fragment elements; its canonical
  text must equal that of `input.html` (wrapping a Fact must not change it)
- `expected.json`, **written by hand**: the Document URL, the text of each
  `fact-{id}` element and the Web Annotation for each Fact. Members that
  Section 3.3 leaves to the implementation, such as `created`, are not listed.

`03-unwrapped-quote` has a Fact whose words are not wrapped and span inline
markup; the TextQuoteSelector still identifies it.

## Verifying a live site

`verify_site.py` walks a site's Audit Endpoint, fetches every signed document
and checks hash and signature as required by Annex A.5.2:

```bash
cd reference/python
uv run python verify_site.py https://example.org/
uv run python verify_site.py https://project.ddev.site/ --insecure   # local certificates
```

It prints one line per document (`valid`, `invalid` with a reason, or
`unsigned`) and exits with 1 if any signed document fails.

### Identity attestations

If the listing's `site` object carries `attestations`, `verify_site.py` also
checks them and prints one line each, for example

```
identity: Content Provenance Specification demo, by did:web:cms-provenance.org:registry (domain and key control)
```

An attestation never changes the result of a document or the exit code. This
follows a draft for the next specification version.

## Operating a reference registry

`registry.py` runs a registry as static files: it keeps its private keys in a
state directory (default `~/.config/cps-registry`, mode 0600) and writes
`did.json`, `index.json`, `revoked.json` and `attestations/` to an output
directory that is published as is.

```bash
cd reference/python
uv run python registry.py keygen
uv run python registry.py did-document --out ../../../cms-provenance.org/registry
uv run python registry.py challenge https://demo.example
# the site publishes a response signed with its site key at
# /.well-known/content-provenance/registry-challenge, then:
uv run python registry.py attest https://demo.example --name "Demo" --id https://example.org/ --out ../../../cms-provenance.org/registry
uv run python registry.py revoke https://cms-provenance.org/registry/attestations/demo.example.json --out ../../../cms-provenance.org/registry
```

The registry checks control of the domain and possession of the site key, not
the legal identity of the publisher; the attestation says so.

## Checking the conformance level of a site

`check_site.py` reports the level each Document of a site reaches and compares
it with the level the Document claims:

```bash
cd reference/python
uv run python check_site.py https://example.org/
```

It takes the Documents from the Audit Endpoint, or from the XML sitemap when
there is none, and checks the levels of Section 4 in turn:

| Level | Checked |
| --- | --- |
| L1 | Listed in the XML sitemap (`/sitemap.xml` or named in `/robots.txt`), an absolute `<link rel="canonical">`, schema.org JSON-LD |
| L2 | A complete Record (`cps_record.py`) |
| L3 | A signature that verifies (`verify_site.py`) |
| L4 | A conforming Audit Endpoint (`check_endpoint.py`) and conforming Facts (`check_facts.py`) |

For each Document it prints the level reached and what blocks the next one.
It exits with 1 if a Document or the Audit Endpoint claims a higher level than
is reached, and with 2 if it finds no Documents (a wrong URL never passes). The three tools below give the details of a level.

## Checking an Audit Endpoint

`check_endpoint.py` checks the Audit Endpoint itself against Section 3.4:

```bash
cd reference/python
uv run python check_endpoint.py https://example.org/
```

It validates every listing page, the key list and each key resource against
`schemas/audit-endpoint.schema.json`, follows the `Link` headers and checks
what a schema cannot express: page numbers, `totalItems` against the listed
documents, duplicate identifiers, `Access-Control-Allow-Origin: *`, private key
members in a JWK and that every `keyId` used in a signature is published.
It prints one line per finding and exits with 1 if there is any.

The schema can be used on its own with any JSON Schema validator. The listing
is the root schema; key list and key entry are `#/$defs/keyList` and
`#/$defs/keyEntry`.

## Checking the Facts of a site

`check_facts.py` walks the Audit Endpoint and checks every Fact in the listed
Documents against Section 3.3: the Fact URI, the quoted words in the
canonical text, the `fact-{id}` element, and the Web Annotation served for the
Fact, compared with the one `cps_facts.py` builds. Additional annotation
members are allowed.

```bash
uv run python check_facts.py https://example.org/
```

Run all three tools to test an implementation: `check_endpoint.py` for the
shape of the endpoint, `verify_site.py` for the signatures and
`check_facts.py` for the Facts.

## Comparing Facts with Wikidata

`check_wikidata.py` is an editorial aid, not part of conformance. For every
Fact a site lists, it resolves the subject (a Wikidata entity URI or a
Wikipedia article URL) to a Wikidata item, maps the predicate to Wikidata
properties (for example `foundingDate` to P571, `parent` to P22/P25) and
compares the object: dates at the precision Wikidata gives, items by their
Q-ID. Each Fact is reported as `confirmed`, `contradicted` or `unknown`.

```bash
uv run python check_wikidata.py https://example.org/
```

It exits with 1 if a Fact is contradicted. Wikidata is a source, not an
arbiter: a contradiction is a reason to check both. Because Wikidata changes,
keep this check out of CI.

## Checking MX meta tags

`check_mx.py` is a bridge check to MX (Machine Experience, the vocabulary
drafted for The Gathering, see Section 5 of the specification), not part of
CPS conformance. For every Document the Audit Endpoint lists, it reports the
MX level the page head reaches and checks that MX and CPS agree:

- MX Level 1: `title`, `description`, `author`, `mx:created`, `mx:modified`
  (MX Core Metadata note §8);
- MX Level 2: plus `mx:canonicalUri`, `mx:summary`, `mx:conformsTo` and
  `mx:trainingDataPolicy` (MX Carrier Formats note §3.2.2).

```bash
uv run python check_mx.py https://example.org/
```

Missing fields only lower the level. It exits with 1 on a contradiction:
`<link rel="canonical">` and `mx:canonicalUri` disagree, `mx:canonicalUri`
is not the URL the Audit Endpoint lists, or `author`, `mx:created`,
`mx:modified` or `mx:maintainedDate` disagree with the Record.

## Running the reference tests

```bash
cd reference/python
uv sync
uv run pytest
```

The tests check the reference implementation against the hand-written texts,
cross-check record canonicalisation against an independent JCS library, verify
every signed record against its page, and make sure that a changed page or a
changed record fails verification.

After changing a vector input, regenerate the stored results with
`uv run python vectors.py` and review the diff.

## License

MIT. See [LICENSE](LICENSE).
