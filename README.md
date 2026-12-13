# trace-redact-gate

Scrub a span payload before it leaves the process, without the scrubbing itself becoming the leak.

```ts
import { createRedactor } from 'trace-redact-gate';

const gate = createRedactor({
  pseudonymKey: process.env.TRACE_PSEUDONYM_KEY!, // at least 16 bytes, and secret
  maxPayloadBytes: 8192,
});

const { payload, contentHash, truncated, findings } = gate.redact({
  'http.request.header.authorization': `Bearer ${accessToken}`,
  'user.email': 'alice@example.com',
  'tool.output': untrustedDocumentText,
});

// payload      {"http.request.header.authorization":"[redacted:secret:9f21ab73c4d0e15b]", ...}
// contentHash  sha256:... taken over exactly those bytes
// findings     [{ path: '$["user.email"]', rule: 'email', pseudonym: '4c1d...', bytes: 17 }]
```

`findings` records what was replaced and where. It never records what it was.

## Truncating before you redact ships the prefix

The natural pipeline is serialize, cut to the payload cap, run the patterns. Every stage is cheap, the output always fits, and it leaks.

A forty character API key that straddles the cap arrives at the detector as a twenty three character prefix. The pattern needs the full length, so it matches nothing, and the prefix goes to the collector in the clear. Worse than the leak is the reporting: the redactor returns zero findings, which reads as "there was nothing here" rather than "I destroyed the evidence before looking at it."

```
serialize → cut at 256 bytes → redact     ships ghp_ZZZZZZZZZZZZZZZZ, reports nothing
redact → fit → serialize                  ships [redacted:github-token:...], reports the finding
```

So the order here is redaction first, on the parsed tree, and fitting afterwards. Fitting shortens string values inside the tree and measures by re-serializing, because escaping makes the byte cost of a string non linear: adding one character can add six bytes.

Cuts are also constrained. A cut never lands inside a marker this module wrote, inside a region a detector recognizes, or inside a run of sixteen or more token shaped characters. That last rule is the load bearing one. It means no output of this module ever contains a proper prefix of an opaque token, whether or not any detector was able to name it. A value that is nothing but one long run is replaced by `[truncated]` in full rather than kept in part.

One more thing can go wrong after the cut. Several detectors are anchored on a word boundary, so shortening a string can create a match that did not exist in the longer one: twenty digits match no card pattern, and the same run cut to sixteen might. After the pullback the prefix is rescanned, and the cut walks further back until nothing is recognized.

## Patterns over serialized JSON rewrite the encoding

The one line version of this library is:

```ts
JSON.stringify(payload).replace(SECRET_PATTERN, '[REDACTED]')
```

It survives testing because the output usually looks fine. Two ways it does not.

**The escape sequences are data to the pattern.** A string value holding a control character serializes as a backslash, a `u`, and four hex digits. A detector looking for long hex runs sees those digits as part of the run that follows, matches across the escape, and rewrites the middle of it. What comes out contains `\u[REDACTED]`, and the collector rejects the span.

**Object keys are inside the text too.** Span attribute keys are routinely id shaped:

```js
{ "a1b2...32hex": "internal-only", "c3d4...32hex": "attacker-controlled" }
```

Replace both keys with the same constant and the document still parses. It now has one key where it had two, and the later value wins. Whatever the second key held, including tool output that came straight from an untrusted document, is stored under the label the first key carried. Nothing errors and nothing looks unusual in the collector.

Redaction here happens on decoded strings and on keys individually, and serialization happens exactly once afterwards. Distinct secrets get distinct pseudonyms, so distinct keys stay distinct. If a caller's detector configuration would still collapse two keys into one, the module refuses with a `keyCollision` error rather than picking a winner.

Two invariants run on the way out. The serialized payload is parsed back and its key skeleton compared to the tree it was built from, which is the check a byte level redactor cannot pass. Then every decoded string and key in the result is rescanned, and a surviving match is a `residualSecret` error rather than an export. Both are structural: detecting over serialized text has the same boundary problems as rewriting it, and a false alarm there would block a span that was fine.

## The hash has to come after

A content hash taken over the raw payload fails at both jobs it was hired for.

Deduplication stops working. Two spans whose redacted forms are byte identical get different hashes, so the collector stores both. That is the common case, not the exotic one: `alice@example.com` and `Alice@Example.COM` are one subject after normalization and two payloads before it.

And the stored hash becomes a verification oracle. Anyone who can read the trace backend can take a guess at the secret, hash a candidate payload, and compare. For anything drawn from a small space (an email address, a phone number, an employee id, a password from a leak list) that is a complete recovery, performed against the system that was supposed to be the safe copy.

`contentHash` here is `sha256:` followed by the digest of `payload`, so `sha256(result.payload)` reproduces it and a consumer can verify it without knowing anything about this module. The payload is canonical JSON with sorted keys, which costs insertion order and buys matching hashes for two spans that recorded the same attributes in a different order.

## Pseudonyms, and why the key is required

Replacing everything with `[REDACTED]` destroys the trace. Two spans that touched the same account become indistinguishable from two spans that touched different accounts, and the first question anyone asks of a trace stops having an answer.

So the replacement is a pseudonym: deterministic, so the same secret always maps to the same token, and keyed, so the token cannot be walked back. There is no default key, and a short one is refused. An unkeyed digest of a high entropy API key would be fine; the same digest of an email address is recovered by anyone with a wordlist. The pseudonym would leak exactly the value it replaced.

Shape based detection also cannot see a password. `hunter2` matches nothing, has no entropy, and is seven bytes long. The only signal left is the name of the field it arrived under, so `redactKeys` redacts by key name, matching on the normalized name as a suffix: `x-api-key` and `X_API_KEY` both reach `apikey`, while `tokenCount` does not reach `token`. The value under a matching key is collapsed whole, subtree included.

Overlapping detector regions are merged rather than selected. Greedy non overlapping selection would keep a base64 run recognized over `[0, 40)`, drop a JWT recognized over `[30, 90)`, and ship bytes 40 through 90 in the clear: a partial JWT, which is still the header and half the payload.

## Known limitations

**Over redaction is the design bias.** `hex-token` claims any run of thirty two or more hex characters, which includes content hashes, git object ids and checksums. A false positive costs a field that is harder to read. A false negative costs a credential in a store that many people can query. Replace `detectors` if that trade is wrong for you, keeping in mind the option replaces the default set rather than adding to it.

**Detectors see one string at a time.** A private key split across array elements, or a token assembled from two fields, is not detected. Nothing here reasons across values.

**Truncation is conservative to the point of bluntness.** Any run of sixteen or more token characters is atomic, so a base64 blob or a long hyphenated identifier is dropped entirely rather than shortened. Ordinary prose truncates normally because spaces break the runs.

**Key names are never shortened.** Truncating two distinct keys can land them on the same name, which is the relabeling bug arriving through a different door. If key names alone exceed the cap, the payload is replaced by `{"@redact-gate":"payload-omitted","bytes":N}`.

**The content hash describes what shipped, not the original span.** Two spans that differ only past the truncation point share a hash. That is correct for deduplicating exported artifacts and wrong if you wanted a fingerprint of the input.

**Merging changes pseudonym stability.** Because overlapping regions become one region, the same credential surrounded by different neighbouring text can pseudonymize differently. Correlation is the thing that gives way, deliberately.

**Do not run the gate over its own output.** Marker shaped text in the input is rewritten to `[quoted-redacted:` and reported as a `marker-collision` finding, because the module cannot tell its own output from input that copied the format, and treating that ambiguity as forgery is the safe direction. The cost is that redaction is not idempotent.

**A pseudonym is still confirmable by whoever holds the key.** Given the key, a guess can be checked against a pseudonym or a content hash. That is inherent to any deterministic pseudonym. The key belongs outside the system that stores the traces, which is the whole reason it is a parameter.

**Findings record the byte length of what was replaced.** For a password that is a small disclosure. It is kept because "we dropped four kilobytes here" is the difference between a trace you can reason about and one you cannot.

**Custom detector patterns are run over attacker influenced strings.** A pattern with catastrophic backtracking becomes a denial of service on the export path. The configuration check rejects a missing global flag, a sticky flag, a duplicate id, a label that could forge a marker, and a pattern that matches the empty string. It cannot check complexity.

**This is not a compliance control.** Pattern based redaction misses whatever it has no pattern for. A name, a home address, or a secret written out in prose all pass through untouched.

## Test

```bash
npm install
npm test   # 136 tests: detector coverage, escape and key corruption, cut safety, hashing, options
```

The tests run the naive implementation alongside this one where it matters, so the failures being avoided are visible rather than asserted: the serialized redactor produces a payload that will not parse, the same redactor collapses two id shaped keys into one and rebinds a trusted label, the truncate first pipeline ships a credential prefix, and the pre redaction hash confirms a guessed email from a candidate list of two hundred.

## License

MIT

## OTLP/JSON spans

OTLP writes attributes as a list of `{ key, value: { stringValue } }` pairs. Passed to `redact` unchanged, the attribute name is a value and the object key is always `stringValue`, so key name rules such as `authorization` never fire. Flatten the span first:

```ts
import { createRedactor, otlpSpanToPayload } from 'trace-redact-gate';

for (const span of resourceSpans.scopeSpans[0].spans) {
  const { payload, findings } = gate.redact(otlpSpanToPayload(span));
}
```

`otlpAttributesToRecord` does the same for a bare attribute list. A repeated attribute key throws rather than letting the later value win. `intValue` is kept as given, because int64 does not fit a JS number. `traceId` and `spanId` are not copied into the payload: the default `hex-token` detector would pseudonymize them, so keep them next to the result instead.
