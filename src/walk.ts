/**
 * Structural redaction: rewrite the parsed tree, never the serialized text.
 *
 * The tempting implementation is one line long:
 *
 *   JSON.stringify(payload).replace(SECRET_PATTERN, '[REDACTED]')
 *
 * It is wrong in a way that survives testing, because the output usually
 * looks fine. Two concrete failures:
 *
 *   THE ESCAPE SEQUENCES ARE DATA TO THE PATTERN. A string value holding a
 *   control character serializes as a backslash, a u, and four hex digits.
 *   A detector looking for long hex runs sees those four digits as part of
 *   the run, matches across the escape, and replaces the middle of it. The
 *   document now contains a backslash u followed by something that is not
 *   four hex digits, and the collector's parser rejects the whole span.
 *
 *   OBJECT KEYS ARE INSIDE THE TEXT TOO. Span attribute keys are routinely
 *   id shaped. Replace two distinct id shaped keys with the same constant
 *   and the document still parses, but it now has one key where it had two,
 *   and the later value wins. Whatever the second key held, including tool
 *   output that came straight from an untrusted document, is now stored
 *   under the label the first key carried. Nothing errors and nothing looks
 *   unusual in the collector.
 *
 * So redaction happens here, on decoded strings and on keys individually,
 * and serialization happens exactly once afterwards. Distinct keys get
 * distinct pseudonyms, and if a caller's detector configuration would still
 * collapse two keys into one, this module refuses rather than picking a
 * winner.
 */

import { scanString, type Detector } from './detectors.js';
import { RedactionError, formatPath, type JsonValue } from './errors.js';
import { formatMarker, neutralizeMarkers, type Minter } from './pseudonym.js';
import { byteLength, canonicalJson } from './budget.js';

/** What was replaced, and where. Never what it was. */
export interface Finding {
  /** JSON path of the value or key that contained the match. */
  readonly path: string;
  /** Detector id, or `key-policy` or `marker-collision`. */
  readonly rule: string;
  /** Label embedded in the marker. */
  readonly label: string;
  /** The pseudonym that replaced it, so findings can be joined to the payload. */
  readonly pseudonym: string;
  /** Size of the replaced region in UTF-8 bytes. */
  readonly bytes: number;
}

/**
 * Keys whose value is redacted whole, whatever it looks like.
 *
 * Shape based detection cannot see a password. `hunter2` matches nothing,
 * has no entropy and is nine bytes long. The only signal available is the
 * name of the field it arrived under, so that signal is used.
 *
 * Matching is on the normalized name (lowercased, non alphanumerics
 * removed) and is a suffix test, so `x-api-key` and `X_API_KEY` both reach
 * `apikey`, while `tokenCount` does not reach `token`.
 */
export const DEFAULT_REDACT_KEYS: readonly string[] = Object.freeze([
  'authorization',
  'password',
  'passwd',
  'passphrase',
  'secret',
  'secrets',
  'token',
  'tokens',
  'apikey',
  'apisecret',
  'clientsecret',
  'privatekey',
  'cookie',
  'sessionid',
  'credentials',
  'ssn',
  'creditcard',
  'cardnumber',
  'cvv',
]);

const KEY_POLICY_LABEL = 'secret';

export interface WalkOptions {
  readonly detectors: readonly Detector[];
  readonly redactKeys: readonly string[];
  readonly maxDepth: number;
  readonly mint: Minter;
}

interface WalkState {
  readonly options: WalkOptions;
  readonly findings: Finding[];
  readonly ancestors: Set<object>;
  readonly normalizedRedactKeys: readonly string[];
}

export function normalizeKeyName(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function keyIsSensitive(name: string, normalizedPolicy: readonly string[]): boolean {
  const normalized = normalizeKeyName(name);
  if (normalized.length === 0) return false;
  for (const policy of normalizedPolicy) {
    if (normalized === policy || normalized.endsWith(policy)) return true;
  }
  return false;
}

/**
 * Replaces every detected region of one decoded string with a marker.
 *
 * Matches arrive already merged and sorted by `scanString`, so the rebuild
 * is a single left to right pass and the output cannot contain a partially
 * replaced region.
 */
export function redactString(
  raw: string,
  path: string,
  state: WalkState,
): string {
  const neutralized = neutralizeMarkers(raw);
  if (neutralized.collisions > 0) {
    state.findings.push({
      path,
      rule: 'marker-collision',
      label: 'marker',
      pseudonym: '',
      bytes: byteLength('[redacted:') * neutralized.collisions,
    });
  }

  const text = neutralized.text;
  const matches = scanString(text, state.options.detectors);
  if (matches.length === 0) return text;

  let out = '';
  let cursor = 0;
  for (const match of matches) {
    out += text.slice(cursor, match.start);
    const canonical = match.detector.normalize ? match.detector.normalize(match.text) : match.text;
    const pseudonym = state.options.mint(match.detector.label, canonical);
    out += formatMarker(match.detector.label, pseudonym);
    state.findings.push({
      path,
      rule: match.detector.id,
      label: match.detector.label,
      pseudonym,
      // The byte count is metadata about the original, and a determined
      // reader learns the length of what was there. That is a real if small
      // disclosure, kept because "we dropped 4 KB here" is the difference
      // between a trace you can reason about and one you cannot.
      bytes: byteLength(match.text),
    });
    cursor = match.end;
  }
  out += text.slice(cursor);
  return out;
}

function describeUnsupported(value: unknown): string {
  if (typeof value === 'function') return 'a function';
  if (typeof value === 'symbol') return 'a symbol';
  if (typeof value === 'bigint') return 'a bigint';
  if (value === undefined) return 'undefined';
  if (value instanceof Map) return 'a Map';
  if (value instanceof Set) return 'a Set';
  return `a value of type ${typeof value}`;
}

function refuseUnsupported(value: unknown, path: string): never {
  const what = describeUnsupported(value);
  if (value instanceof Map || value instanceof Set) {
    throw new RedactionError(
      `The value at ${path} is ${what}, which JSON.stringify serializes as an empty object, silently discarding every entry it holds. Convert it with Object.fromEntries or Array.from before handing the payload to this module.`,
      'unsupportedValue',
      path,
    );
  }
  if (typeof value === 'bigint') {
    throw new RedactionError(
      `The value at ${path} is ${what}, which JSON.stringify throws on. Convert it to a string or a number first, and decide deliberately which one, because a bigint outside the safe integer range cannot survive as a number.`,
      'unsupportedValue',
      path,
    );
  }
  throw new RedactionError(
    `The value at ${path} is ${what}, which has no JSON representation. Inside an object JSON.stringify drops the key entirely and inside an array it substitutes null, so either way the exported span would differ from the one you built without saying so. Remove the field or convert it to a string.`,
    'unsupportedValue',
    path,
  );
}

function redactValue(
  value: unknown,
  segments: (string | number)[],
  depth: number,
  state: WalkState,
  allowToJson: boolean,
): JsonValue {
  const path = formatPath(segments);

  if (depth > state.options.maxDepth) {
    throw new RedactionError(
      `The payload nests deeper than maxDepth (${state.options.maxDepth}) at ${path}. Silently cutting the tree here would export a span that looks complete but is not, so this is refused instead. Raise maxDepth if the shape is genuinely that deep, or flatten the attribute before recording it.`,
      'depthExceeded',
      path,
    );
  }

  if (value === null) return null;

  const kind = typeof value;
  if (kind === 'string') return redactString(value as string, path, state);
  if (kind === 'boolean') return value as boolean;
  if (kind === 'number') {
    const numeric = value as number;
    if (!Number.isFinite(numeric)) {
      throw new RedactionError(
        `The number at ${path} is ${String(numeric)}, which JSON.stringify writes as null. A metric that quietly becomes null is worse than one that is missing, because a dashboard will average it. Replace it with a string, or drop the field.`,
        'unsupportedValue',
        path,
      );
    }
    return numeric;
  }
  if (kind !== 'object') refuseUnsupported(value, path);

  const object = value as object;

  if (state.ancestors.has(object)) {
    throw new RedactionError(
      `The value at ${path} refers back to an object that already contains it, so the payload is a cycle rather than a tree. JSON.stringify throws on this and there is no safe place to break the loop without changing what the span says. Break the reference before recording the attribute.`,
      'circular',
      path,
    );
  }

  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RedactionError(
        `The Date at ${path} is invalid, and JSON.stringify writes an invalid Date as null. Fix the timestamp upstream or record it as a string so the failure is visible in the span.`,
        'unsupportedValue',
        path,
      );
    }
    return value.toISOString();
  }

  if (value instanceof Map || value instanceof Set) refuseUnsupported(value, path);

  const maybeToJson = (object as { toJSON?: unknown }).toJSON;
  if (allowToJson && typeof maybeToJson === 'function') {
    const replaced: unknown = (maybeToJson as (key?: string) => unknown).call(object);
    if (replaced === object) {
      throw new RedactionError(
        `The object at ${path} has a toJSON method that returns the object itself, which would loop forever. Return a plain value from toJSON instead.`,
        'unsupportedValue',
        path,
      );
    }
    // Only one hop. A toJSON chain is a rabbit hole, and one level covers
    // Date, Buffer and every ORM row object anyone actually puts in a span.
    return redactValue(replaced, segments, depth, state, false);
  }

  state.ancestors.add(object);
  try {
    if (Array.isArray(value)) {
      const out: JsonValue[] = [];
      for (let index = 0; index < value.length; index++) {
        if (!(index in value)) {
          throw new RedactionError(
            `The array at ${path} has a hole at index ${index}, which JSON.stringify fills with null. That turns a missing element into a present one whose value happens to be null, and the two mean different things. Fill the array before recording it.`,
            'unsupportedValue',
            formatPath([...segments, index]),
          );
        }
        segments.push(index);
        out.push(redactValue(value[index], segments, depth + 1, state, true));
        segments.pop();
      }
      return out;
    }

    const out: { [key: string]: JsonValue } = {};
    const claimedBy = new Map<string, string>();
    for (const key of Object.keys(object)) {
      segments.push(key);
      const childPath = formatPath(segments);
      const redactedKey = redactString(key, childPath, state);

      // Two distinct keys landing on one name is the field relabeling bug in
      // its purest form: the second value would overwrite the first and the
      // surviving label would describe data it never held. Distinct secrets
      // get distinct pseudonyms, so reaching this branch means a custom
      // detector is collapsing values, and guessing which one to keep is
      // exactly the guess this module will not make.
      const previous = claimedBy.get(redactedKey);
      if (previous !== undefined) {
        throw new RedactionError(
          `Redacting the keys ${JSON.stringify(previous)} and ${JSON.stringify(key)} at ${formatPath(segments.slice(0, -1))} produced the same name ${JSON.stringify(redactedKey)}, so one field would silently overwrite the other and the surviving label would describe a value it never held. Adjust the detector that is collapsing these keys, or rename the fields before recording them.`,
          'keyCollision',
          childPath,
        );
      }
      claimedBy.set(redactedKey, key);

      const child = (object as Record<string, unknown>)[key];
      if (keyIsSensitive(key, state.normalizedRedactKeys)) {
        out[redactedKey] = redactSubtreeWhole(child, segments, depth + 1, state, childPath);
      } else {
        out[redactedKey] = redactValue(child, segments, depth + 1, state, true);
      }
      segments.pop();
    }
    return out;
  } finally {
    state.ancestors.delete(object);
  }
}

/**
 * Collapses everything under a sensitive key to a single pseudonym.
 *
 * The subtree is walked first rather than pseudonymized from the raw input,
 * for two reasons. The walk is where cycles, holes and non JSON values are
 * caught, and skipping it would let a malformed subtree through unexamined.
 * And pseudonymizing the already redacted form keeps the pseudonym stable
 * when the subtree contains its own detectable secrets, since those are
 * deterministic markers by then.
 */
function redactSubtreeWhole(
  child: unknown,
  segments: (string | number)[],
  depth: number,
  state: WalkState,
  path: string,
): JsonValue {
  const walked = redactValue(child, segments, depth, state, true);
  const canonical = canonicalJson(walked);
  const pseudonym = state.options.mint(KEY_POLICY_LABEL, canonical);
  state.findings.push({
    path,
    rule: 'key-policy',
    label: KEY_POLICY_LABEL,
    pseudonym,
    bytes: byteLength(canonical),
  });
  return formatMarker(KEY_POLICY_LABEL, pseudonym);
}

export interface WalkResult {
  readonly tree: JsonValue;
  readonly findings: Finding[];
}

export function redactTree(value: unknown, options: WalkOptions): WalkResult {
  const state: WalkState = {
    options,
    findings: [],
    ancestors: new Set<object>(),
    normalizedRedactKeys: options.redactKeys.map(normalizeKeyName).filter((k) => k.length > 0),
  };
  const tree = redactValue(value, [], 0, state, true);
  return { tree, findings: state.findings };
}

/**
 * The shape of a document, independent of its values.
 *
 * Used as a before and after invariant around serialization. If redaction
 * ever reached into the encoding rather than the data, the parsed output
 * would carry a different set of paths than the tree it was built from, and
 * that difference is what this catches.
 */
export function keySkeleton(value: JsonValue): string[] {
  const out: string[] = [];
  const visit = (node: JsonValue, segments: (string | number)[]): void => {
    const path = formatPath(segments);
    if (node === null) {
      out.push(`${path}:null`);
      return;
    }
    if (Array.isArray(node)) {
      out.push(`${path}:array(${node.length})`);
      for (let index = 0; index < node.length; index++) {
        const element = node[index];
        if (element === undefined) continue;
        segments.push(index);
        visit(element, segments);
        segments.pop();
      }
      return;
    }
    if (typeof node === 'object') {
      const keys = Object.keys(node).sort();
      out.push(`${path}:object(${keys.length})`);
      for (const key of keys) {
        const child = node[key];
        if (child === undefined) continue;
        segments.push(key);
        visit(child, segments);
        segments.pop();
      }
      return;
    }
    out.push(`${path}:${typeof node}`);
  };
  visit(value, []);
  return out.sort();
}
