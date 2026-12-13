/**
 * Adapter for OTLP/JSON spans.
 *
 * OTLP encodes attributes as a list of `{ key, value: { stringValue } }`
 * pairs. Fed to the redactor as is, the attribute name sits in a *value*
 * position and the object key is always `stringValue`, so key name rules
 * (`authorization`, `password`, ...) never fire. These helpers turn the
 * list into the plain `{ name: value }` record the redactor expects.
 */

import type { JsonValue } from './errors.js';

export interface OtlpAnyValue {
  stringValue?: string;
  boolValue?: boolean;
  intValue?: string | number;
  doubleValue?: number;
  bytesValue?: string;
  arrayValue?: { values?: OtlpAnyValue[] };
  kvlistValue?: { values?: OtlpKeyValue[] };
}

export interface OtlpKeyValue {
  key: string;
  value?: OtlpAnyValue;
}

export interface OtlpSpanLike {
  traceId?: string;
  spanId?: string;
  parentSpanId?: string;
  name?: string;
  attributes?: OtlpKeyValue[];
  events?: Array<{ name?: string; timeUnixNano?: string | number; attributes?: OtlpKeyValue[] }>;
  status?: { code?: number | string; message?: string };
}

/** Decode one OTLP AnyValue. `intValue` is kept as given: int64 does not fit a JS number. */
export function otlpValueToJson(value: OtlpAnyValue | undefined | null): JsonValue {
  if (value === undefined || value === null || typeof value !== 'object') return null;
  if (typeof value.stringValue === 'string') return value.stringValue;
  if (typeof value.boolValue === 'boolean') return value.boolValue;
  if (value.intValue !== undefined) return value.intValue;
  if (typeof value.doubleValue === 'number') return value.doubleValue;
  if (typeof value.bytesValue === 'string') return value.bytesValue;
  if (value.arrayValue) return (value.arrayValue.values ?? []).map(otlpValueToJson);
  if (value.kvlistValue) return otlpAttributesToRecord(value.kvlistValue.values ?? []);
  return null;
}

/**
 * Turn an OTLP attribute list into a plain record. A repeated key throws
 * rather than letting the later value win: silently relabelling a field is
 * the failure this library exists to prevent.
 */
export function otlpAttributesToRecord(
  attributes: readonly OtlpKeyValue[] | undefined | null,
): Record<string, JsonValue> {
  const entries = new Map<string, JsonValue>();
  for (const attribute of attributes ?? []) {
    if (attribute === null || typeof attribute !== 'object' || typeof attribute.key !== 'string') {
      throw new TypeError('OTLP attribute is missing a string "key".');
    }
    if (entries.has(attribute.key)) {
      throw new TypeError(
        `OTLP attribute key ${JSON.stringify(attribute.key)} appears more than once; refusing to pick a winner.`,
      );
    }
    entries.set(attribute.key, otlpValueToJson(attribute.value));
  }
  return Object.fromEntries(entries);
}

/**
 * Flatten one OTLP/JSON span into a plain payload for `redact`.
 *
 * Trace and span ids are left out on purpose: they are the envelope, not the
 * payload, and the default hex-token detector would pseudonymize them, which
 * breaks the join against the collector. Carry them alongside the result.
 */
export function otlpSpanToPayload(span: OtlpSpanLike): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {};
  if (span.name !== undefined) out.name = span.name;
  out.attributes = otlpAttributesToRecord(span.attributes);
  if (span.events && span.events.length > 0) {
    out.events = span.events.map((event) => {
      const e: Record<string, JsonValue> = { attributes: otlpAttributesToRecord(event.attributes) };
      if (event.name !== undefined) e.name = event.name;
      if (event.timeUnixNano !== undefined) e.timeUnixNano = event.timeUnixNano;
      return e;
    });
  }
  if (span.status?.message !== undefined) out.statusMessage = span.status.message;
  return out;
}
