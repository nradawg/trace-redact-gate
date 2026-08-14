/**
 * Stable pseudonyms and the replacement marker format.
 *
 * A redactor that writes `[REDACTED]` everywhere destroys the trace. Two
 * spans that touched the same account become indistinguishable from two
 * spans that touched different accounts, and the first question anyone asks
 * of a trace ("did these requests come from the same user?") stops having an
 * answer. So the replacement is a pseudonym: deterministic, so the same
 * secret always maps to the same token, and keyed, so the token cannot be
 * walked back to the secret.
 *
 * The keying is not optional and is not decoration. An unkeyed digest of a
 * high entropy API key is fine, but the same digest of an email address, a
 * phone number, a nine digit identifier or a password from a leak list is
 * recovered by anyone with the wordlist and an afternoon. The pseudonym
 * would then leak precisely the value it replaced, and it would do so from
 * inside the system that was supposed to be the safe copy.
 */

import { createHmac } from 'node:crypto';
import { RedactionError } from './errors.js';

/**
 * Length of the hex pseudonym. Sixty four bits puts the birthday bound at
 * roughly four billion distinct secrets, which is far past what a trace
 * backend holds, while keeping the marker short enough to read in a span
 * viewer.
 */
const PSEUDONYM_HEX_LENGTH = 16;

/** Minimum key length. Shorter than this and the HMAC is brute forceable. */
export const MIN_PSEUDONYM_KEY_BYTES = 16;

const MARKER_OPEN = '[redacted:';
const MARKER_NEUTRALIZED_OPEN = '[quoted-redacted:';

/** Matches a marker this module produced. */
export const MARKER_PATTERN = /\[redacted:[a-z][a-z0-9-]{0,23}:[0-9a-f]{16}\]/g;

/** Placed at the end of a value this module shortened. */
export const TRUNCATION_MARKER = '[truncated]';

export function formatMarker(label: string, pseudonym: string): string {
  return `${MARKER_OPEN}${label}:${pseudonym}]`;
}

/**
 * Rewrites any marker looking text that arrived in the input.
 *
 * Without this, a caller whose tool output contains `[redacted:email:...]`
 * can produce output that is indistinguishable from this module's own work.
 * Two things go wrong. A reviewer auditing the export cannot tell which
 * fields were actually scrubbed, and an attacker can mint a marker whose
 * pseudonym equals a real subject's pseudonym, attaching their own request
 * to somebody else's identity in whatever joins the trace backend performs.
 *
 * The rewrite is not injective: an input that already contained
 * `[quoted-redacted:` is left alone and so collides with a rewritten one.
 * That is acceptable, because neither form can be mistaken for a marker.
 */
export function neutralizeMarkers(text: string): { text: string; collisions: number } {
  if (!text.includes(MARKER_OPEN)) return { text, collisions: 0 };
  const parts = text.split(MARKER_OPEN);
  return { text: parts.join(MARKER_NEUTRALIZED_OPEN), collisions: parts.length - 1 };
}

/** Mints the pseudonym for one canonicalized secret under one label. */
export type Minter = (label: string, canonical: string) => string;

export function createMinter(key: Uint8Array): Minter {
  return (label, canonical) =>
    createHmac('sha256', key)
      .update(label, 'utf8')
      // A separator byte that cannot appear in a label keeps the label and
      // the secret from running together. Without it the pair
      // ("a", "bsecret") and ("ab", "secret") hash identically, so one
      // detector's finding could impersonate another's.
      .update(Uint8Array.of(0x1f))
      .update(canonical, 'utf8')
      .digest('hex')
      .slice(0, PSEUDONYM_HEX_LENGTH);
}

/**
 * Turns the caller supplied key into bytes, refusing anything too short.
 *
 * There is deliberately no default key. A default would be published in this
 * package, which makes every pseudonym in every install reversible by
 * reading npm, and the failure would be invisible because the output looks
 * exactly the same as a correctly keyed one.
 */
export function normalizePseudonymKey(key: string | Uint8Array | undefined): Uint8Array {
  if (key === undefined || key === null) {
    throw new RedactionError(
      'No pseudonymKey was provided. Pseudonyms are keyed HMACs, and without a key this module would have to fall back to a plain digest, which is reversible by dictionary search for anything low entropy such as an email address or a phone number. Supply at least 16 bytes of secret material from your existing configuration.',
      'badOptions',
    );
  }
  const bytes = typeof key === 'string' ? new TextEncoder().encode(key) : key;
  if (!(bytes instanceof Uint8Array)) {
    throw new RedactionError(
      `pseudonymKey must be a string or a Uint8Array, but a value of type ${typeof key} was given. Pass the key material itself rather than an object that wraps it.`,
      'badOptions',
    );
  }
  if (bytes.byteLength < MIN_PSEUDONYM_KEY_BYTES) {
    throw new RedactionError(
      `pseudonymKey is ${bytes.byteLength} bytes, but at least ${MIN_PSEUDONYM_KEY_BYTES} are required. A short key can be searched offline from a single published pseudonym, which recovers the key and therefore every secret that was ever pseudonymized with it. Generate the key with a cryptographic random source rather than typing one.`,
      'badOptions',
    );
  }
  return bytes;
}
