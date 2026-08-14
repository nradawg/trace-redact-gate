/**
 * One error type for the whole module.
 *
 * Every failure here is either a caller mistake (bad options, a value that
 * cannot survive JSON, a cycle) or a violated internal invariant. Both are
 * worth stopping for. A redactor that recovers quietly from "I could not
 * represent this value" ships a payload the caller believes is complete,
 * and the caller finds out months later when the field they were counting
 * on is missing from every span.
 */
export type RedactionErrorCode =
  /** The options object cannot be used as given. */
  | 'badOptions'
  /** A value in the payload has no JSON representation. */
  | 'unsupportedValue'
  /** The payload contains a reference back into itself. */
  | 'circular'
  /** The payload nests deeper than the configured limit. */
  | 'depthExceeded'
  /** Two distinct keys in one object redacted to the same name. */
  | 'keyCollision'
  /** The serialized output did not parse back to the structure it was built from. */
  | 'structureDrift'
  /** The final output still contained something a detector recognizes. */
  | 'residualSecret'
  /** A bug in this module. */
  | 'internal';

export class RedactionError extends Error {
  readonly code: RedactionErrorCode;
  /** JSON path of the offending value, when the failure has a location. */
  readonly path: string | undefined;

  constructor(message: string, code: RedactionErrorCode, path?: string) {
    super(message);
    this.name = 'RedactionError';
    this.code = code;
    this.path = path;
  }
}

/** A JSON value, which is the only thing this module will emit. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** Renders a path segment list as `$.a.b[0].c` for error messages and findings. */
export function formatPath(segments: readonly (string | number)[]): string {
  let out = '$';
  for (const segment of segments) {
    if (typeof segment === 'number') {
      out += `[${segment}]`;
    } else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(segment)) {
      out += `.${segment}`;
    } else {
      // Keys can be arbitrary strings, including ones with dots and brackets.
      // Quoting them keeps a path unambiguous when it lands in a log line.
      out += `[${JSON.stringify(segment)}]`;
    }
  }
  return out;
}
