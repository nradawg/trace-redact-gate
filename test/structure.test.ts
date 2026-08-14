import { describe, expect, it } from 'vitest';
import { RedactionError, createRedactor, keySkeleton, type JsonValue } from '../src/index.js';

const KEY = 'pseudonym-key-for-unit-tests-0123456789';
const gate = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 65536 });

/**
 * The implementation this module exists to argue against: serialize, then run
 * the pattern over the text. It is four lines long and it is what most
 * scrubbers do.
 */
function naiveSerializedRedact(value: unknown): string {
  return JSON.stringify(value).replace(/[0-9a-fA-F]{32,}/g, 'REDACTED');
}

describe('redacting the serialized text corrupts the document', () => {
  it('rewrites the inside of a unicode escape and the result stops parsing', () => {
    // A control character serializes as backslash u followed by four hex
    // digits, and those digits look like part of the hex run that follows.
    const value = { note: '\u0001' + 'abcdef0123456789abcdef0123456789' };

    const naive = naiveSerializedRedact(value);
    expect(naive).toContain('\\uREDACTED');
    expect(() => JSON.parse(naive)).toThrow();

    const result = gate.redact(value);
    const back = JSON.parse(result.payload) as { note: string };
    expect(back.note.charCodeAt(0)).toBe(1);
    expect(back.note).toMatch(/^\u0001\[redacted:hex-token:[0-9a-f]{16}\]$/);
  });

  it('collapses two id shaped keys into one and rebinds a trusted label', () => {
    const trustedKey = 'a'.repeat(31) + '1';
    const attackerKey = 'b'.repeat(31) + '2';
    const value = { [trustedKey]: 'internal-only', [attackerKey]: 'attacker-controlled' };

    const naive = JSON.parse(naiveSerializedRedact(value)) as Record<string, string>;
    // Still valid JSON, still one object, and one field has vanished into the
    // other. The surviving label now describes data it never held.
    expect(Object.keys(naive)).toHaveLength(1);
    expect(Object.values(naive)).toEqual(['attacker-controlled']);

    const ours = JSON.parse(gate.redact(value).payload) as Record<string, string>;
    expect(Object.keys(ours)).toHaveLength(2);
    expect(Object.values(ours).sort()).toEqual(['attacker-controlled', 'internal-only']);
  });

  it('keeps attacker supplied json syntax inside the value it arrived in', () => {
    const attacker = '","trusted":"pwned';
    const value = { toolOutput: attacker, trusted: 'internal' };
    const back = JSON.parse(gate.redact(value).payload) as Record<string, string>;
    expect(back['trusted']).toBe('internal');
    expect(back['toolOutput']).toBe(attacker);
    expect(Object.keys(back).sort()).toEqual(['toolOutput', 'trusted']);
  });

  it('keeps a trailing backslash from escaping the closing quote', () => {
    const value = { path: 'C:\\keys\\', trusted: 'internal' };
    const back = JSON.parse(gate.redact(value).payload) as Record<string, string>;
    expect(back['path']).toBe('C:\\keys\\');
    expect(back['trusted']).toBe('internal');
  });

  it('preserves the key skeleton across redaction', () => {
    const value = { a: 1, b: [1, 2, { c: 'alice@example.com' }], d: null, e: true };
    const result = gate.redact(value);
    const before = keySkeleton(value as unknown as JsonValue);
    const after = keySkeleton(JSON.parse(result.payload) as JsonValue);
    expect(after).toEqual(before);
  });
});

describe('encoding survives the round trip', () => {
  it('preserves a lone surrogate as valid json', () => {
    const value = { s: 'ok\uD800tail' };
    const result = gate.redact(value);
    expect(result.payload).toContain('\\ud800');
    expect((JSON.parse(result.payload) as { s: string }).s).toBe('ok\uD800tail');
  });

  it('preserves line and paragraph separators', () => {
    const value = { s: 'a\u2028b\u2029c' };
    expect((JSON.parse(gate.redact(value).payload) as { s: string }).s).toBe('a\u2028b\u2029c');
  });

  it('preserves astral plane characters', () => {
    const value = { s: 'family: \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F466}' };
    expect((JSON.parse(gate.redact(value).payload) as { s: string }).s).toBe(value.s);
  });

  it('preserves an empty string and an empty object', () => {
    expect(JSON.parse(gate.redact({ a: '', b: {}, c: [] }).payload)).toEqual({
      a: '',
      b: {},
      c: [],
    });
  });
});

describe('values with no json representation are refused', () => {
  const cases: [string, unknown][] = [
    ['undefined', { a: undefined }],
    ['a function', { a: () => 1 }],
    ['a symbol', { a: Symbol('x') }],
    ['a bigint', { a: 1n }],
    ['a Map', { a: new Map([['k', 'v']]) }],
    ['a Set', { a: new Set([1]) }],
    ['NaN', { a: NaN }],
    ['Infinity', { a: Infinity }],
  ];

  for (const [name, value] of cases) {
    it(`refuses ${name} instead of silently changing the payload`, () => {
      expect(() => gate.redact(value)).toThrow(RedactionError);
      try {
        gate.redact(value);
      } catch (error) {
        expect((error as RedactionError).code).toBe('unsupportedValue');
        expect((error as RedactionError).path).toBe('$.a');
      }
    });
  }

  it('refuses an array hole rather than turning it into null', () => {
    const sparse: unknown[] = [1];
    sparse[2] = 3;
    expect(() => gate.redact({ a: sparse })).toThrow(/hole at index 1/);
  });

  it('refuses an invalid date', () => {
    expect(() => gate.redact({ at: new Date(NaN) })).toThrow(/invalid/);
  });

  it('accepts a valid date as an iso string', () => {
    const at = new Date('2024-03-01T12:00:00.000Z');
    expect(JSON.parse(gate.redact({ at }).payload)).toEqual({ at: '2024-03-01T12:00:00.000Z' });
  });

  it('honours toJSON exactly one level deep', () => {
    const value = { a: { toJSON: () => ({ b: 'alice@example.com' }) } };
    const back = JSON.parse(gate.redact(value).payload) as { a: { b: string } };
    expect(back.a.b).toMatch(/^\[redacted:email:[0-9a-f]{16}\]$/);
  });

  it('refuses a toJSON that returns itself', () => {
    const self: { toJSON: () => unknown } = { toJSON: () => self };
    expect(() => gate.redact({ a: self })).toThrow(/returns the object itself/);
  });
});

describe('shape limits', () => {
  it('refuses a cycle and names the path', () => {
    const node: Record<string, unknown> = { name: 'root' };
    node['self'] = node;
    try {
      gate.redact(node);
      throw new Error('expected a refusal');
    } catch (error) {
      expect((error as RedactionError).code).toBe('circular');
      expect((error as RedactionError).path).toBe('$.self');
    }
  });

  it('allows the same object twice when it is not an ancestor', () => {
    const shared = { v: 1 };
    expect(JSON.parse(gate.redact({ a: shared, b: shared }).payload)).toEqual({
      a: { v: 1 },
      b: { v: 1 },
    });
  });

  it('refuses a payload deeper than maxDepth', () => {
    const shallow = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 65536, maxDepth: 3 });
    expect(() => shallow.redact({ a: { b: { c: { d: 1 } } } })).toThrow(RedactionError);
    try {
      shallow.redact({ a: { b: { c: { d: 1 } } } });
    } catch (error) {
      expect((error as RedactionError).code).toBe('depthExceeded');
    }
  });

  it('accepts a payload exactly at maxDepth', () => {
    const shallow = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 65536, maxDepth: 3 });
    expect(() => shallow.redact({ a: { b: { c: 1 } } })).not.toThrow();
  });

  it('refuses two keys that redact to the same name', () => {
    const collapsing = createRedactor({
      pseudonymKey: KEY,
      maxPayloadBytes: 65536,
      detectors: [
        {
          id: 'collapse',
          label: 'collapse',
          pattern: /[a-z]{3,}/g,
          normalize: () => 'constant',
          priority: 1,
        },
      ],
    });
    try {
      collapsing.redact({ abc: 1, abd: 2 });
      throw new Error('expected a refusal');
    } catch (error) {
      expect((error as RedactionError).code).toBe('keyCollision');
    }
  });
});

describe('canonical ordering', () => {
  it('sorts keys so insertion order does not change the bytes', () => {
    const first = gate.redact({ b: 1, a: 2 });
    const second = gate.redact({ a: 2, b: 1 });
    expect(first.payload).toBe(second.payload);
    expect(first.payload).toBe('{"a":2,"b":1}');
  });

  it('sorts nested keys too', () => {
    expect(gate.redact({ z: { y: 1, x: 2 } }).payload).toBe('{"z":{"x":2,"y":1}}');
  });

  it('does not reorder arrays', () => {
    expect(gate.redact({ a: [3, 1, 2] }).payload).toBe('{"a":[3,1,2]}');
  });

  it('accepts a bare string, number or null as the whole payload', () => {
    expect(gate.redact('alice@example.com').payload).toMatch(/^"\[redacted:email:[0-9a-f]{16}\]"$/);
    expect(gate.redact(7).payload).toBe('7');
    expect(gate.redact(null).payload).toBe('null');
  });
});
