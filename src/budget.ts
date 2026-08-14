/**
 * Fitting a redacted tree into a byte cap without leaking on the way out.
 *
 * The natural pipeline is serialize, truncate to the cap, redact. Every
 * stage of it is cheap and the result is a payload that fits. It is also the
 * bug this module exists to prevent, and it fails in two directions at once.
 *
 *   A KEY CUT IN HALF NO LONGER MATCHES ITS PATTERN. A forty character API
 *   key that straddles the cap becomes a twenty three character prefix. The
 *   detector needs the full length, finds nothing, and the prefix ships to
 *   the collector in the clear. The redactor reports zero findings, which
 *   reads as "there was nothing to redact" rather than "I truncated the
 *   evidence away first".
 *
 *   CUTTING THE SERIALIZED TEXT CUTS THE ENCODING. The cap lands wherever it
 *   lands: inside a string, inside an escape sequence, between a key and its
 *   colon. What comes out is not JSON, so the collector either rejects the
 *   span or applies its own repair heuristics to an attacker influenced
 *   fragment.
 *
 * So the order here is redact, then fit, then serialize, and the fitting
 * stage never touches serialized text. It shortens string values inside the
 * tree, measures by re-serializing, and repeats. Serialization runs once at
 * the end of each round because escaping makes the byte cost of a string
 * non linear: adding one character can add six bytes.
 *
 * Cuts are also constrained. A cut never lands inside a marker this module
 * wrote, inside a region a detector recognizes, or inside a run of token
 * shaped characters. The last rule is the one that matters: it means no
 * output of this module ever contains a proper prefix of an opaque token,
 * whether or not any detector was able to name it.
 */

import { MARKER_PATTERN, TRUNCATION_MARKER } from './pseudonym.js';
import { scanString, tokenRuns, type Detector } from './detectors.js';
import { RedactionError, type JsonValue } from './errors.js';

const encoder = new TextEncoder();

export function byteLength(text: string): number {
  return encoder.encode(text).length;
}

/**
 * Serializes with object keys in sorted order.
 *
 * The exported payload is the canonical form, so the content hash is a hash
 * of exactly the bytes that ship and any consumer can recompute it without
 * knowing anything about this module. Insertion order is lost, which is a
 * real cost, and it buys hashes that match for two spans that recorded the
 * same attributes in a different order.
 */
export function canonicalJson(value: JsonValue): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: JsonValue): JsonValue {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(sortKeys);
  const out: { [key: string]: JsonValue } = {};
  for (const key of Object.keys(value).sort()) {
    const child = value[key];
    if (child === undefined) continue;
    out[key] = sortKeys(child);
  }
  return out;
}

/**
 * The largest index at or below `cut` that is not inside something atomic.
 *
 * Regions considered atomic are markers, detector matches and token runs.
 * The pullback is always toward zero, because keeping less is always safe
 * and keeping more is the failure being avoided.
 */
export function safeCutIndex(text: string, cut: number, detectors: readonly Detector[]): number {
  if (cut <= 0) return 0;
  if (cut >= text.length) return text.length;

  let best = cut;
  const consider = (start: number, end: number): void => {
    if (start < best && best < end) best = start;
  };

  for (const match of text.matchAll(MARKER_PATTERN)) {
    if (match.index === undefined) continue;
    consider(match.index, match.index + match[0].length);
  }
  for (const match of scanString(text, detectors)) {
    consider(match.start, match.end);
  }
  for (const run of tokenRuns(text)) {
    consider(run.start, run.end);
  }
  return best < 0 ? 0 : best;
}

/**
 * Shortens `text` to at most `maxBytes` UTF-8 bytes, marker included.
 *
 * Iteration is by code point rather than by UTF-16 unit so a cut can never
 * split a surrogate pair. A split pair survives JSON.stringify as a lone
 * surrogate escape, which is valid JSON but decodes to a replacement
 * character in most consumers, and the mangling is silent.
 */
export function safeTruncate(
  text: string,
  maxBytes: number,
  detectors: readonly Detector[],
): string {
  if (byteLength(text) <= maxBytes) return text;

  const markerBytes = byteLength(TRUNCATION_MARKER);
  if (maxBytes <= markerBytes) return TRUNCATION_MARKER;

  const budget = maxBytes - markerBytes;
  let used = 0;
  let cut = 0;
  for (const codePoint of text) {
    const size = byteLength(codePoint);
    if (used + size > budget) break;
    used += size;
    cut += codePoint.length;
  }

  cut = safeCutIndex(text, cut, detectors);

  // Shortening a string can create a match that did not exist in the full
  // one, because several detectors are anchored on a word boundary. A run of
  // twenty digits matches no card pattern; the same run cut to sixteen
  // digits might, and a fourteen character label after an at sign is not a
  // domain until the cut turns it into one. The pullback rules above make
  // this rare rather than impossible, so the prefix is rescanned and the cut
  // walked further back until nothing is recognized. Each pass moves the cut
  // strictly toward zero, so this settles.
  for (let guard = 0; guard < 64 && cut > 0; guard++) {
    const residual = scanString(text.slice(0, cut), detectors);
    if (residual.length === 0) break;
    let earliest = cut;
    for (const match of residual) earliest = Math.min(earliest, match.start);
    if (earliest >= cut) break;
    cut = earliest;
  }

  if (cut <= 0) return TRUNCATION_MARKER;
  return text.slice(0, cut) + TRUNCATION_MARKER;
}

interface StringSlot {
  read(): string;
  write(value: string): void;
}

interface ArraySlot {
  readonly array: JsonValue[];
}

interface Holder {
  value: JsonValue;
}

/**
 * Every string in the tree, paired with a way to write a shorter one back.
 *
 * The root is reached through a holder so that a payload which is itself a
 * bare string is shrinkable by the same path as a nested one, rather than
 * being a special case that quietly falls through to the omission stub.
 */
function collectSlots(holder: Holder): { strings: StringSlot[]; arrays: ArraySlot[] } {
  const strings: StringSlot[] = [];
  const arrays: ArraySlot[] = [];

  const visit = (node: JsonValue): void => {
    if (Array.isArray(node)) {
      arrays.push({ array: node });
      for (let index = 0; index < node.length; index++) {
        const element = node[index];
        if (element === undefined) continue;
        if (typeof element === 'string') {
          const position = index;
          strings.push({
            read: () => node[position] as string,
            write: (value) => {
              node[position] = value;
            },
          });
        } else {
          visit(element);
        }
      }
      return;
    }
    if (node !== null && typeof node === 'object') {
      for (const key of Object.keys(node)) {
        const child = node[key];
        if (child === undefined) continue;
        if (typeof child === 'string') {
          strings.push({
            read: () => node[key] as string,
            write: (value) => {
              node[key] = value;
            },
          });
        } else {
          visit(child);
        }
      }
    }
  };

  if (typeof holder.value === 'string') {
    strings.push({
      read: () => holder.value as string,
      write: (value) => {
        holder.value = value;
      },
    });
    return { strings, arrays };
  }
  visit(holder.value);
  return { strings, arrays };
}

/**
 * Emitted when even the smallest representation of the payload does not fit.
 *
 * Shipping the first N bytes of something too large is the failure this
 * module refuses to commit, so the alternative is an honest marker that says
 * how large the payload was. Option validation guarantees the cap is large
 * enough to hold this object, so this branch cannot itself overflow.
 */
function omittedStub(originalBytes: number): JsonValue {
  return { '@redact-gate': 'payload-omitted', bytes: originalBytes };
}

export interface FitOptions {
  readonly maxPayloadBytes: number;
  readonly minStringBytes: number;
  readonly detectors: readonly Detector[];
}

export interface FitResult {
  readonly payload: string;
  readonly tree: JsonValue;
  readonly truncated: boolean;
  readonly omitted: boolean;
}

const MAX_FIT_ROUNDS = 20000;
const ARRAY_ELISION_PREFIX = '[redact-gate: elided ';

/**
 * Shrinks the tree until its canonical serialization fits the cap.
 *
 * Each round halves the largest remaining string, which converges in a
 * logarithmic number of rounds per field rather than crawling one byte at a
 * time. Selection is deterministic (largest first, then insertion order), so
 * the same input always produces the same output and therefore the same
 * content hash.
 *
 * Object keys are never shortened. Truncating two distinct keys can land
 * them on the same name, and a collapsed key is the field relabeling bug
 * arriving through a different door. If keys alone overflow the cap, the
 * stub is emitted instead.
 */
export function fitToBudget(root: JsonValue, options: FitOptions): FitResult {
  let payload = canonicalJson(root);
  const originalBytes = byteLength(payload);
  if (originalBytes <= options.maxPayloadBytes) {
    return { payload, tree: root, truncated: false, omitted: false };
  }

  const holder: Holder = { value: root };
  let truncated = false;
  let slots = collectSlots(holder);

  for (let round = 0; round < MAX_FIT_ROUNDS; round++) {
    payload = canonicalJson(holder.value);
    if (byteLength(payload) <= options.maxPayloadBytes) {
      return { payload, tree: holder.value, truncated, omitted: false };
    }

    let target: StringSlot | undefined;
    let targetBytes = 0;
    for (const slot of slots.strings) {
      const size = byteLength(slot.read());
      if (size > options.minStringBytes && size > targetBytes) {
        target = slot;
        targetBytes = size;
      }
    }

    if (target !== undefined) {
      const current = target.read();
      const goal = Math.max(options.minStringBytes, Math.floor(targetBytes / 2));
      const shortened = safeTruncate(current, goal, options.detectors);
      if (byteLength(shortened) >= targetBytes) {
        throw new RedactionError(
          `Truncating a ${targetBytes} byte value toward ${goal} bytes did not make it smaller, so the fit loop cannot make progress. This is a bug in trace-redact-gate rather than a problem with the payload; please report the payload shape that triggered it.`,
          'internal',
        );
      }
      target.write(shortened);
      truncated = true;
      continue;
    }

    let biggest: ArraySlot | undefined;
    for (const slot of slots.arrays) {
      if (slot.array.length > 1 && (biggest === undefined || slot.array.length > biggest.array.length)) {
        biggest = slot;
      }
    }
    if (biggest === undefined) break;

    // Keeping half the elements plus one marker is strictly fewer entries
    // than before for every length above one, which is what guarantees the
    // loop terminates rather than eliding the same array forever.
    const keep = Math.floor((biggest.array.length - 1) / 2);
    const dropped = biggest.array.length - keep;
    biggest.array.length = keep;
    biggest.array.push(`${ARRAY_ELISION_PREFIX}${dropped} items]`);
    truncated = true;
    // Elision detaches whatever the dropped elements contained, so the string
    // slot list has to be rebuilt or later rounds would shrink strings that
    // are no longer part of the payload and never converge.
    slots = collectSlots(holder);
  }

  const stub = omittedStub(originalBytes);
  const stubPayload = canonicalJson(stub);
  if (byteLength(stubPayload) > options.maxPayloadBytes) {
    throw new RedactionError(
      `The payload does not fit in maxPayloadBytes (${options.maxPayloadBytes}) and neither does the ${byteLength(stubPayload)} byte marker that reports the omission. Option validation should have rejected a cap this small; this is a bug in trace-redact-gate.`,
      'internal',
    );
  }
  return { payload: stubPayload, tree: stub, truncated: true, omitted: true };
}
