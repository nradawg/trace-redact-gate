import { describe, expect, it } from 'vitest';
import {
  createRedactor,
  otlpAttributesToRecord,
  otlpSpanToPayload,
  otlpValueToJson,
  type JsonValue,
} from '../src/index.js';

const gate = createRedactor({
  pseudonymKey: 'pseudonym-key-for-unit-tests-0123456789',
  maxPayloadBytes: 65536,
});

// Not shaped like any detector pattern: only the key name gives it away.
const PLAIN_SECRET = 'hunter2 swordfish';

const span = {
  traceId: '5b8efff798038103d269b633813fc60c',
  spanId: 'eee19b7ec3c1b174',
  name: 'chat claude',
  attributes: [
    { key: 'gen_ai.system', value: { stringValue: 'anthropic' } },
    { key: 'server.port', value: { intValue: '443' } },
    { key: 'http.request.header.authorization', value: { stringValue: PLAIN_SECRET } },
    { key: 'gen_ai.prompt', value: { stringValue: 'mail alice@example.com please' } },
  ],
  events: [
    {
      name: 'gen_ai.tool.message',
      timeUnixNano: '1700000000000000000',
      attributes: [{ key: 'db.password', value: { stringValue: PLAIN_SECRET } }],
    },
  ],
};

describe('otlp adapter', () => {
  it('shows the gap: raw OTLP attribute lists dodge key name rules', () => {
    const raw = gate.redact(span);
    expect(raw.payload).toContain(PLAIN_SECRET);
  });

  it('redacts by attribute name once the span is flattened', () => {
    const result = gate.redact(otlpSpanToPayload(span));
    expect(result.payload).not.toContain(PLAIN_SECRET);
    expect(result.payload).not.toContain('alice@example.com');
    const parsed = JSON.parse(result.payload) as Record<string, JsonValue>;
    const attrs = parsed.attributes as Record<string, JsonValue>;
    expect(attrs['gen_ai.system']).toBe('anthropic');
    expect(attrs['server.port']).toBe('443');
    expect(attrs['http.request.header.authorization']).toMatch(/^\[redacted:secret:/);
    expect(parsed.name).toBe('chat claude');
    expect(parsed).not.toHaveProperty('traceId');
    expect(parsed).not.toHaveProperty('spanId');
    expect(result.findings.map((f) => f.rule)).toContain('email');
  });

  it('decodes every AnyValue variant', () => {
    expect(otlpValueToJson({ boolValue: false })).toBe(false);
    expect(otlpValueToJson({ doubleValue: 0.5 })).toBe(0.5);
    expect(otlpValueToJson({ intValue: 7 })).toBe(7);
    expect(otlpValueToJson({})).toBeNull();
    expect(otlpValueToJson(undefined)).toBeNull();
    expect(
      otlpValueToJson({ arrayValue: { values: [{ stringValue: 'a' }, { intValue: '2' }] } }),
    ).toEqual(['a', '2']);
    expect(
      otlpValueToJson({ kvlistValue: { values: [{ key: 'k', value: { stringValue: 'v' } }] } }),
    ).toEqual({ k: 'v' });
  });

  it('handles missing attribute lists', () => {
    expect(otlpAttributesToRecord(undefined)).toEqual({});
    expect(otlpSpanToPayload({ name: 'x' })).toEqual({ name: 'x', attributes: {} });
  });

  it('refuses duplicate keys and malformed attributes', () => {
    const dup = [
      { key: 'a', value: { stringValue: '1' } },
      { key: 'a', value: { stringValue: '2' } },
    ];
    expect(() => otlpAttributesToRecord(dup)).toThrow(/more than once/);
    expect(() => otlpAttributesToRecord([{ value: {} } as never])).toThrow(/key/);
  });
});
