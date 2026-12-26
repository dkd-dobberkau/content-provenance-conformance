# Origin-binding vectors

Test vectors for the `url` member of a signed Record and the origin check of
Annex A.5.2. Tom Cranstoun built them on 2026-12-01 against the design note
"Registry-held keys and attestations" (2026-11-29) and contributed them to this
suite. The files are unchanged.

The keys are the Ed25519 test keys from RFC 8032, section 7.1, TEST 1
(`vectors/keys/test-key.json`) and TEST 2. They are public; never use them for
real content.

| Vector | What it shows | Verdict |
| --- | --- | --- |
| `01-record-with-url` | A Record that carries `url`, signed over the canonical Record bytes (A.5.1) | valid, bound |
| `02-replay-second-origin` | The Document and key list of vector 01, served from `https://b.example` | every Draft 0.4 step passes; the binding fails |
| `03-key-held-by-another-host` | A page on `a.example` signed with a key of `did:web:registry.example`, listed at `/keys` with `controller` | a counterexample: valid under Draft 0.4, not signed from Draft 0.5 |

Each directory contains:

- `input.html`: the Document as served
- `keys.json`: the `/keys` listing at the origin it was fetched from
- `expected.json`: `fetchUrl` (the URL after redirects), the verdict as
  `valid` and `bound`, and for vector 01 the canonical Record, its SHA-256
  and the signed Record

`verify_site.py` reports vector 02 as `invalid` ("record url does not belong
to the fetched page"). Its `expected.json` calls the same result "treated as
unsigned". In both readings the Document does not count as signed.

### Vector 03 is a counterexample

Tom's vector shows a key that a registry holds for a site, named by
`controller` in the key entry. The draft of the next version does not allow
this: a Site Key is a verification method in the DID document of the site
itself, `did:web:` followed by the host of the Document. A key of any other
DID does not make a Record signed. The site can still prove its identity
through a registry with an identity attestation (Section 3.5).

The input files are unchanged. Tom's original expectation is in
`expected-as-contributed.json`; `expected.json` states the result in the
draft: `draft04StepsPass` and `bound` are true, `keyBelongsToHost` and
`validFromDraft05` are false. Until the draft is published, `verify_site.py`
reports the page as `valid` with the note "signing key belongs to
did:web:registry.example, not to this site (not signed from Draft 0.5)".

