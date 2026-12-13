/**
 * trace-redact-gate: scrub a span payload before it leaves the process.
 *
 * Three decisions carry the whole design, and each of them is the opposite
 * of the obvious implementation.
 *
 *   REDACT BEFORE FITTING, NOT AFTER. Serializing, cutting to the payload
 *   cap and then running patterns over the result is the natural order and
 *   it leaks. A forty character key that straddles the cap arrives at the
 *   detector as a twenty three character prefix, matches nothing, and ships
 *   to the collector intact. The redactor reports no findings, which reads
 *   as "clean" rather than "I destroyed the evidence before looking".
 *
 *   REDACT THE TREE, NOT THE SERIALIZED TEXT. Patterns run over
 *   JSON.stringify output match across escape sequences and across the
 *   quotes and colons that separate fields. Rewriting there produces a
 *   document that fails to parse, or one that parses into a different shape:
 *   two id shaped keys replaced by the same constant become one key, the
 *   later value wins, and untrusted tool output ends up stored under the
 *   label of a trusted field with nothing in the logs to say so.
 *
 *   HASH AFTER REDACTION, NOT BEFORE. A hash taken over the raw payload
 *   fails at both jobs it was hired for. Two spans whose redacted forms are
 *   byte identical get different hashes, so deduplication never fires. And
 *   the stored hash is a verification oracle for the secret: anyone holding
 *   it can confirm a guess offline, which is exactly the capability
 *   redaction was supposed to remove. The hash here is taken over the bytes
 *   that actually ship, so `sha256(result.payload)` reproduces it.
 */

import {
  DEFAULT_DETECTORS,
  assertDetectorsUsable,
  scanString,
  type Detector,
} from './detectors.js';
import { RedactionError, formatPath, type JsonValue, type RedactionErrorCode } from './errors.js';
import {
  MARKER_PATTERN,
  MIN_PSEUDONYM_KEY_BYTES,
  TRUNCATION_MARKER,
  createMinter,
  normalizePseudonymKey,
} from './pseudonym.js';
import { byteLength, canonicalJson, fitToBudget, safeTruncate, safeCutIndex } from './budget.js';
import {
  DEFAULT_REDACT_KEYS,
  keySkeleton,
  normalizeKeyName,
  redactTree,
  type Finding,
} from './walk.js';
import { createHash } from 'node:crypto';

export { RedactionError, formatPath, DEFAULT_DETECTORS, DEFAULT_REDACT_KEYS };
export { MARKER_PATTERN, TRUNCATION_MARKER, MIN_PSEUDONYM_KEY_BYTES };
export { scanString, shannonEntropy, luhn, tokenRuns } from './detectors.js';
export { keySkeleton, normalizeKeyName };
export { canonicalJson, byteLength, safeTruncate, safeCutIndex };
export type { Detector, DetectorMatch } from './detectors.js';
export type { JsonValue, RedactionErrorCode };
export type { Finding };

/** Smallest cap that can still hold the omission marker plus one short field. */
export const MIN_PAYLOAD_BYTES = 256;
/** Smallest per string floor. The truncation marker alone is 11 bytes. */
export const MIN_STRING_FLOOR_BYTES = 24;

export interface RedactOptions {
  /**
   * HMAC key for pseudonyms. At least 16 bytes, and secret. There is no
   * default, because a default shipped in this package would make every
   * pseudonym in every installation reversible.
   */
  readonly pseudonymKey: string | Uint8Array;
  /** Hard cap on the serialized payload, in UTF-8 bytes. */
  readonly maxPayloadBytes: number;
  /** Floor below which a string value is not shortened further. Defaults to 64. */
  readonly minStringBytes?: number;
  /** Refuse payloads nested deeper than this. Defaults to 32. */
  readonly maxDepth?: number;
  /** Overrides `DEFAULT_DETECTORS` entirely rather than adding to it. */
  readonly detectors?: readonly Detector[];
  /** Overrides `DEFAULT_REDACT_KEYS` entirely rather than adding to it. */
  readonly redactKeys?: readonly string[];
}

export interface RedactResult {
  /** The bytes to export. Canonical JSON, keys sorted, within the cap. */
  readonly payload: string;
  /** `sha256:` followed by the hex digest of `payload`. */
  readonly contentHash: string;
  /** Size of `payload` in UTF-8 bytes. */
  readonly bytes: number;
  /** True if any value was shortened or any array elided. */
  readonly truncated: boolean;
  /** True if the payload could not be represented at all and a marker shipped instead. */
  readonly omitted: boolean;
  /** What was replaced and where. Never the replaced text itself. */
  readonly findings: readonly Finding[];
}

interface ResolvedOptions {
  readonly detectors: readonly Detector[];
  readonly redactKeys: readonly string[];
  readonly maxDepth: number;
  readonly maxPayloadBytes: number;
  readonly minStringBytes: number;
  readonly key: Uint8Array;
}

function requireInteger(value: unknown, name: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new RedactionError(
      `${name} must be an integer, but ${JSON.stringify(value) ?? String(value)} was given. Byte and depth limits are compared exactly, and a fractional limit would make the boundary behaviour depend on floating point rounding.`,
      'badOptions',
    );
  }
  return value;
}

function resolveOptions(options: RedactOptions): ResolvedOptions {
  if (options === null || typeof options !== 'object') {
    throw new RedactionError(
      'redactSpanPayload requires an options object containing at least pseudonymKey and maxPayloadBytes. There are no safe defaults for either, so neither can be filled in for you.',
      'badOptions',
    );
  }

  const key = normalizePseudonymKey(options.pseudonymKey);

  const maxPayloadBytes = requireInteger(options.maxPayloadBytes, 'maxPayloadBytes');
  if (maxPayloadBytes < MIN_PAYLOAD_BYTES) {
    throw new RedactionError(
      `maxPayloadBytes is ${maxPayloadBytes}, but the minimum is ${MIN_PAYLOAD_BYTES}. Below that, the marker this module emits when a payload cannot be represented would itself overflow the cap, and there would be no honest output left to produce. Raise the cap, or stop recording the attribute.`,
      'badOptions',
    );
  }

  const minStringBytes =
    options.minStringBytes === undefined
      ? 64
      : requireInteger(options.minStringBytes, 'minStringBytes');
  if (minStringBytes < MIN_STRING_FLOOR_BYTES) {
    throw new RedactionError(
      `minStringBytes is ${minStringBytes}, but the minimum is ${MIN_STRING_FLOOR_BYTES}. The truncation marker alone is ${byteLength(TRUNCATION_MARKER)} bytes, and a floor near that size leaves a value that says nothing except that it was cut.`,
      'badOptions',
    );
  }
  if (minStringBytes * 2 > maxPayloadBytes) {
    throw new RedactionError(
      `minStringBytes (${minStringBytes}) is more than half of maxPayloadBytes (${maxPayloadBytes}), so a payload with two long fields could never be shrunk to fit and every such span would be replaced by the omission marker. Lower the floor or raise the cap.`,
      'badOptions',
    );
  }

  const maxDepth = options.maxDepth === undefined ? 32 : requireInteger(options.maxDepth, 'maxDepth');
  if (maxDepth < 1 || maxDepth > 512) {
    throw new RedactionError(
      `maxDepth is ${maxDepth}, but it must be between 1 and 512. A limit below 1 rejects every payload, and one above 512 risks exhausting the call stack during the walk, which would surface as a RangeError rather than as a clear refusal.`,
      'badOptions',
    );
  }

  const detectors = options.detectors ?? DEFAULT_DETECTORS;
  if (!Array.isArray(detectors)) {
    throw new RedactionError(
      'detectors must be an array of Detector objects. Passing a single detector is a common slip; wrap it in an array. Note that this option replaces the default set rather than adding to it, so include DEFAULT_DETECTORS explicitly if you still want them.',
      'badOptions',
    );
  }
  assertDetectorsUsable(detectors);

  const redactKeys = options.redactKeys ?? DEFAULT_REDACT_KEYS;
  if (!Array.isArray(redactKeys) || redactKeys.some((k) => typeof k !== 'string')) {
    throw new RedactionError(
      'redactKeys must be an array of strings naming the fields whose values are redacted whatever they look like. This option replaces the default list rather than adding to it, so include DEFAULT_REDACT_KEYS explicitly if you still want authorization, password and the rest.',
      'badOptions',
    );
  }

  return { detectors, redactKeys, maxDepth, maxPayloadBytes, minStringBytes, key };
}

/** `sha256:` followed by the hex digest of the given text. */
export function contentHashOf(payload: string): string {
  return `sha256:${createHash('sha256').update(payload, 'utf8').digest('hex')}`;
}

/**
 * Confirms the serialized output still describes the tree it was built from.
 *
 * This is the invariant that a byte level redactor cannot hold. If a
 * replacement had reached into an escape sequence the parse would fail here,
 * and if it had merged two keys the skeletons would differ by a path.
 */
function assertNoStructureDrift(payload: string, tree: JsonValue): JsonValue {
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload);
  } catch (cause) {
    throw new RedactionError(
      `The redacted payload did not parse back as JSON, which means something in this module wrote into the encoding rather than into the data. The span was not exported. Please report this along with the payload shape; the parser said: ${(cause as Error).message}`,
      'structureDrift',
    );
  }
  const before = keySkeleton(tree);
  const after = keySkeleton(parsed as JsonValue);
  if (before.length !== after.length || before.some((entry, index) => entry !== after[index])) {
    throw new RedactionError(
      `The redacted payload parsed back to a different structure than it was built from, which means fields were merged, dropped or relabelled during serialization. The span was not exported because a collector storing it would attribute one field's contents to another field's name. Please report this; the tree carried ${before.length} paths and the parsed payload carried ${after.length}.`,
      'structureDrift',
    );
  }
  return parsed as JsonValue;
}

/**
 * Last gate before export: nothing a detector recognizes may survive.
 *
 * The scan is structural, over decoded strings and keys, for the same reason
 * redaction is. Detecting over the serialized text would report matches that
 * span an escape sequence or a field boundary, and a false alarm here blocks
 * a span that was perfectly fine.
 */
function assertNoResidualSecret(parsed: JsonValue, detectors: readonly Detector[]): void {
  const check = (text: string, path: string): void => {
    const stripped = text.replace(MARKER_PATTERN, '');
    const matches = scanString(stripped, detectors);
    const first = matches[0];
    if (first !== undefined) {
      throw new RedactionError(
        `The payload still matched detector ${JSON.stringify(first.detector.id)} at ${path} after redaction and truncation, so the span was not exported. This is a bug in trace-redact-gate rather than a problem with your payload: every detected region is supposed to be replaced before fitting, and fitting is supposed to be unable to create a new one. Please report the payload shape.`,
        'residualSecret',
        path,
      );
    }
  };

  const visit = (node: JsonValue, segments: (string | number)[]): void => {
    if (typeof node === 'string') {
      check(node, formatPath(segments));
      return;
    }
    if (Array.isArray(node)) {
      for (let index = 0; index < node.length; index++) {
        const element = node[index];
        if (element === undefined) continue;
        segments.push(index);
        visit(element, segments);
        segments.pop();
      }
      return;
    }
    if (node !== null && typeof node === 'object') {
      for (const key of Object.keys(node)) {
        const child = node[key];
        if (child === undefined) continue;
        segments.push(key);
        check(key, formatPath(segments));
        visit(child, segments);
        segments.pop();
      }
    }
  };

  visit(parsed, []);
}

export interface Redactor {
  /** Scrubs one payload. Safe to call concurrently; holds no per call state. */
  redact(value: unknown): RedactResult;
  /** The resolved byte cap, useful when sizing a batch. */
  readonly maxPayloadBytes: number;
}

/**
 * Validates the options once and returns a reusable gate.
 *
 * Worth preferring over `redactSpanPayload` on a hot export path: option
 * validation compiles nothing but does walk the detector list, and a bad
 * configuration should fail at startup rather than on the first span that
 * happens to carry a secret.
 */
export function createRedactor(options: RedactOptions): Redactor {
  const resolved = resolveOptions(options);
  const mint = createMinter(resolved.key);

  return {
    maxPayloadBytes: resolved.maxPayloadBytes,
    redact(value: unknown): RedactResult {
      const walked = redactTree(value, {
        detectors: resolved.detectors,
        redactKeys: resolved.redactKeys,
        maxDepth: resolved.maxDepth,
        mint,
      });

      const fitted = fitToBudget(walked.tree, {
        maxPayloadBytes: resolved.maxPayloadBytes,
        minStringBytes: resolved.minStringBytes,
        detectors: resolved.detectors,
      });

      const parsed = assertNoStructureDrift(fitted.payload, fitted.tree);
      assertNoResidualSecret(parsed, resolved.detectors);

      return {
        payload: fitted.payload,
        contentHash: contentHashOf(fitted.payload),
        bytes: byteLength(fitted.payload),
        truncated: fitted.truncated,
        omitted: fitted.omitted,
        findings: walked.findings,
      };
    },
  };
}

/** One shot form of `createRedactor(options).redact(value)`. */
export function redactSpanPayload(value: unknown, options: RedactOptions): RedactResult {
  return createRedactor(options).redact(value);
}

/**
 * Canonical serialization of an already redacted tree.
 *
 * Exported so a caller can reproduce `contentHash` from a payload they
 * received, without depending on this module's key ordering being an
 * implementation detail they have to guess at.
 */
export function canonicalize(value: JsonValue): string {
  return canonicalJson(value);
}

export { otlpAttributesToRecord, otlpSpanToPayload, otlpValueToJson } from './otlp.js';
export type { OtlpAnyValue, OtlpKeyValue, OtlpSpanLike } from './otlp.js';
