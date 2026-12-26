# Origin-binding vectors

Test vectors for the `url` member of a signed Record and the origin check of
Annex A.5.2. Tom Cranstoun built them on 2026-12-01 against the design note
"Registry-held keys and attestations" (2026-11-29) and contributed them to this
suite. The files are unchanged.

The key is the Ed25519 test key from RFC 8032, section 7.1, TEST 1
(`vectors/keys/test-key.json`). It is public; never use it for real content.

| Vector | What it shows | Verdict |
| --- | --- | --- |
| `01-record-with-url` | A Record that carries `url`, signed over the canonical Record bytes (A.5.1) | valid, bound |
| `02-replay-second-origin` | The Document and key list of vector 01, served from `https://b.example` | every Draft 0.4 step passes; the binding fails |

Each directory contains:

- `input.html`: the Document as served
- `keys.json`: the `/keys` listing at the origin it was fetched from
- `expected.json`: `fetchUrl` (the URL after redirects), the verdict as
  `valid` and `bound`, and for vector 01 the canonical Record, its SHA-256
  and the signed Record

`verify_site.py` reports vector 02 as `invalid` ("record url does not belong
to the fetched page"). Its `expected.json` calls the same result "treated as
unsigned". In both readings the Document does not count as signed.
