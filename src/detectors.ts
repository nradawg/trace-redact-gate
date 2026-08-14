/**
 * Detection of secret shaped runs inside a single string value.
 *
 * Every detector in this file is applied to one decoded string at a time,
 * never to a serialized document. That restriction is the whole point. A
 * pattern run over `JSON.stringify(payload)` sees the escape sequences the
 * serializer wrote (a backslash u followed by four hex digits, a backslash
 * before a quote, a doubled backslash) as ordinary characters, matches
 * across them, and rewrites bytes that belong to the encoding rather than
 * to the data. The result is a document that either fails to parse or,
 * worse, parses into a different shape than the one you redacted.
 *
 * Detectors are also merged rather than selected. See `scanString`.
 */

import { RedactionError } from './errors.js';

export interface Detector {
  /** Stable identifier reported in findings. */
  readonly id: string;
  /**
   * Short name embedded in the replacement marker. Constrained to
   * `[a-z][a-z0-9-]*` so the marker itself stays machine readable and so a
   * custom detector cannot smuggle a bracket or a colon into the output and
   * forge a differently shaped marker.
   */
  readonly label: string;
  /** Global regular expression. Must not be able to match the empty string. */
  readonly pattern: RegExp;
  /** Rejects false positives that the pattern alone cannot exclude. */
  readonly validate?: (match: string) => boolean;
  /**
   * Maps a match to the form that is fed to the pseudonym function. Two
   * spellings of the same secret should pseudonymize identically, otherwise
   * the same account shows up as two different subjects across a trace.
   */
  readonly normalize?: (match: string) => string;
  /** Higher priority wins the label when two matches overlap. */
  readonly priority: number;
}

export interface DetectorMatch {
  readonly start: number;
  readonly end: number;
  readonly text: string;
  readonly detector: Detector;
}

const LABEL_PATTERN = /^[a-z][a-z0-9-]{0,23}$/;

/**
 * Character class used for "this looks like one opaque token" reasoning.
 * Deliberately wide: base64, base64url, hex, dotted JWT segments and
 * hyphenated keys all live inside it.
 */
const TOKEN_CHARS = 'A-Za-z0-9+/=_.~-';
const TOKEN_RUN_PATTERN = new RegExp(`[${TOKEN_CHARS}]{16,}`, 'g');

/** Shannon entropy in bits per character. */
export function shannonEntropy(text: string): number {
  if (text.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** Luhn check digit validation, used to keep long numeric ids out of the card detector. */
export function luhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    const code = digits.charCodeAt(i) - 48;
    if (code < 0 || code > 9) return false;
    let value = code;
    if (double) {
      value *= 2;
      if (value > 9) value -= 9;
    }
    sum += value;
    double = !double;
  }
  return sum % 10 === 0;
}

function looksRandom(text: string): boolean {
  // A long run is only interesting if it mixes character classes and carries
  // real entropy. A repeated character, a long hyphenated English phrase and a
  // base64 blob all match the same character class, and only the last one is
  // worth pseudonymizing.
  const classes =
    (/[a-z]/.test(text) ? 1 : 0) + (/[A-Z]/.test(text) ? 1 : 0) + (/[0-9]/.test(text) ? 1 : 0);
  if (classes < 2) return false;
  return shannonEntropy(text) >= 3.2;
}

/**
 * The default detector set.
 *
 * The bias throughout is toward over redaction. A false positive costs a
 * field that is harder to read in a trace viewer. A false negative costs a
 * credential sitting in a collector that a hundred people can query.
 */
export const DEFAULT_DETECTORS: readonly Detector[] = Object.freeze([
  {
    id: 'private-key-block',
    label: 'private-key',
    // Highest priority because the block contains base64 that several other
    // detectors would otherwise claim a piece of.
    pattern: /-----BEGIN (?:[A-Z][A-Z ]{0,40} )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z][A-Z ]{0,40} )?PRIVATE KEY-----/g,
    priority: 100,
  },
  {
    id: 'jwt',
    label: 'jwt',
    pattern: /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
    priority: 90,
  },
  {
    id: 'aws-access-key-id',
    label: 'aws-key-id',
    pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA)[A-Z0-9]{16}\b/g,
    priority: 80,
  },
  {
    id: 'github-token',
    // The prefix is written as a character class on purpose. A literal token
    // prefix in source is enough to trip secret scanning on push, and this
    // file is not the place to argue with it.
    label: 'github-token',
    pattern: /\bgh[pousr]_[A-Za-z0-9]{20,255}\b/g,
    priority: 80,
  },
  {
    id: 'stripe-key',
    label: 'stripe-key',
    pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    priority: 80,
  },
  {
    id: 'slack-token',
    label: 'slack-token',
    pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
    priority: 80,
  },
  {
    id: 'bearer-token',
    label: 'bearer-token',
    // Lookbehind so the scheme word survives. Seeing that a request carried a
    // bearer credential is useful; seeing the credential is not.
    pattern: /(?<=\b[Bb]earer\s)[A-Za-z0-9._~+/-]{16,}={0,2}/g,
    priority: 70,
  },
  {
    id: 'basic-auth',
    label: 'basic-auth',
    pattern: /(?<=\b[Bb]asic\s)[A-Za-z0-9+/]{12,}={0,2}/g,
    priority: 70,
  },
  {
    id: 'email',
    label: 'email',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
    // Address comparison is case insensitive in practice, so the same mailbox
    // written two ways has to land on one pseudonym or correlation breaks.
    normalize: (match) => match.toLowerCase(),
    priority: 60,
  },
  {
    id: 'credit-card',
    label: 'card',
    pattern: /\b(?:\d[ -]?){12,18}\d\b/g,
    validate: (match) => luhn(match.replace(/[ -]/g, '')),
    normalize: (match) => match.replace(/[ -]/g, ''),
    priority: 60,
  },
  {
    id: 'ipv4',
    label: 'ipv4',
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
    priority: 40,
  },
  {
    id: 'hex-token',
    label: 'hex-token',
    pattern: /\b[0-9a-fA-F]{32,}\b/g,
    normalize: (match) => match.toLowerCase(),
    priority: 30,
  },
  {
    id: 'entropy-token',
    label: 'opaque-token',
    pattern: /[A-Za-z0-9+/=_-]{32,}/g,
    validate: looksRandom,
    priority: 20,
  },
]);

/**
 * Validates a detector set at configuration time rather than at scan time.
 *
 * A pattern without the global flag silently matches only the first
 * occurrence, so the second copy of a credential in the same string ships in
 * the clear. A pattern that can match the empty string produces an unbounded
 * number of zero width matches. Neither should be discovered in production.
 */
export function assertDetectorsUsable(detectors: readonly Detector[]): void {
  if (detectors.length === 0) {
    throw new RedactionError(
      'The detector list is empty, so nothing would ever be redacted. Pass at least one detector, or omit the option to use DEFAULT_DETECTORS.',
      'badOptions',
    );
  }
  const seen = new Set<string>();
  for (const detector of detectors) {
    if (seen.has(detector.id)) {
      throw new RedactionError(
        `Two detectors share the id ${JSON.stringify(detector.id)}, which makes findings ambiguous because a reader cannot tell which rule fired. Give every detector a distinct id.`,
        'badOptions',
      );
    }
    seen.add(detector.id);

    if (!LABEL_PATTERN.test(detector.label)) {
      throw new RedactionError(
        `Detector ${JSON.stringify(detector.id)} has label ${JSON.stringify(detector.label)}, which does not match /^[a-z][a-z0-9-]{0,23}$/. The label is embedded verbatim in the replacement marker, so a label containing a colon or a bracket would produce a marker that cannot be told apart from surrounding text. Rename the label using lowercase letters, digits and hyphens.`,
        'badOptions',
      );
    }
    if (!detector.pattern.global) {
      throw new RedactionError(
        `Detector ${JSON.stringify(detector.id)} has a pattern without the global flag, so only the first match in a string would be replaced and every later copy of the same credential would ship in the clear. Add the g flag to the pattern.`,
        'badOptions',
      );
    }
    if (detector.pattern.sticky) {
      throw new RedactionError(
        `Detector ${JSON.stringify(detector.id)} has a sticky pattern, which anchors each attempt to the previous match end and therefore misses everything after the first gap. Remove the y flag.`,
        'badOptions',
      );
    }
    const probe = new RegExp(detector.pattern.source, detector.pattern.flags.replace('g', ''));
    if (probe.test('')) {
      throw new RedactionError(
        `Detector ${JSON.stringify(detector.id)} matches the empty string, which would produce a zero width match at every position and replace nothing useful. Require at least one character in the pattern.`,
        'badOptions',
      );
    }
  }
}

/**
 * Finds every region of `text` that a detector recognizes, then merges
 * regions that touch or overlap.
 *
 * Merging matters more than it looks. The obvious approach is to sort the
 * matches and greedily keep the non overlapping ones, but consider a base64
 * run recognized over [0, 40) and a JWT recognized over [30, 90). Greedy
 * selection keeps the first, drops the second, and the bytes in [40, 90)
 * ship in the clear: a partial JWT, which is still the header and half the
 * payload. Taking the union instead can only ever redact more.
 *
 * The cost of merging is that the pseudonym is minted over the merged span,
 * so the same credential surrounded by different neighbouring text can
 * pseudonymize differently. That is the correct trade: correlation is a
 * convenience and leaking half a token is not.
 */
export function scanString(text: string, detectors: readonly Detector[]): DetectorMatch[] {
  const raw: DetectorMatch[] = [];
  for (const detector of detectors) {
    for (const match of text.matchAll(detector.pattern)) {
      const start = match.index;
      const found = match[0];
      if (start === undefined || found.length === 0) continue;
      if (detector.validate && !detector.validate(found)) continue;
      raw.push({ start, end: start + found.length, text: found, detector });
    }
  }
  if (raw.length === 0) return [];

  raw.sort(
    (a, b) => a.start - b.start || b.end - a.end || b.detector.priority - a.detector.priority,
  );

  const merged: { start: number; end: number; detector: Detector }[] = [];
  for (const match of raw) {
    const last = merged[merged.length - 1];
    if (last !== undefined && match.start <= last.end) {
      last.end = Math.max(last.end, match.end);
      if (match.detector.priority > last.detector.priority) last.detector = match.detector;
      continue;
    }
    merged.push({ start: match.start, end: match.end, detector: match.detector });
  }

  return merged.map((region) => ({
    start: region.start,
    end: region.end,
    text: text.slice(region.start, region.end),
    detector: region.detector,
  }));
}

/**
 * Maximal runs of token shaped characters, used by the truncator.
 *
 * These are not secrets by themselves. They are the regions a cut must not
 * land inside, because the surviving prefix of an opaque blob is exactly the
 * thing this module exists to keep out of a collector.
 */
export function tokenRuns(text: string): { start: number; end: number }[] {
  const runs: { start: number; end: number }[] = [];
  for (const match of text.matchAll(TOKEN_RUN_PATTERN)) {
    const start = match.index;
    if (start === undefined) continue;
    runs.push({ start, end: start + match[0].length });
  }
  return runs;
}
