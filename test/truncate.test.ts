import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DETECTORS,
  byteLength,
  createRedactor,
  safeCutIndex,
  safeTruncate,
} from '../src/index.js';

const KEY = 'pseudonym-key-for-unit-tests-0123456789';
const roomy = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 65536 });
const tight = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 256 });

const GITHUB_TOKEN = ['gh', 'p', '_'].join('') + 'Z'.repeat(36);
const GITHUB_PATTERN = /\bgh[pousr]_[A-Za-z0-9]{20,255}\b/g;

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (Number.isNaN(next) || next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

describe('the truncate then redact order leaks', () => {
  const FILLER = 'the request was retried. '.repeat(20);

  it('leaves a credential prefix in the clear when the cap lands inside it', () => {
    const value = { note: FILLER + GITHUB_TOKEN };
    const serialized = JSON.stringify(value);

    // Cut twenty two characters off the end, which is exactly the situation a
    // payload cap creates, then redact what survived. The token needs twenty
    // characters after its prefix to match, and only sixteen are left.
    const naive = serialized.slice(0, serialized.length - 22).replace(GITHUB_PATTERN, 'REDACTED');
    expect(naive).not.toContain('REDACTED');
    expect(naive).toContain(['gh', 'p', '_'].join('') + 'Z'.repeat(16));

    const ours = tight.redact(value);
    expect(ours.payload).not.toContain(['gh', 'p', '_'].join(''));
    expect(ours.payload).not.toContain('ZZZZ');
    expect(ours.truncated).toBe(true);
  });

  it('reports the finding even though the value was later shortened', () => {
    const result = tight.redact({ note: FILLER + GITHUB_TOKEN });
    expect(result.findings.map((f) => f.rule)).toContain('github-token');
  });

  it('replaces a secret larger than the whole payload cap', () => {
    const jwt =
      'eyJ' + 'A1b2C3d4E5f6G7h8'.repeat(20) + '.' + 'Z9y8X7w6V5u4T3s2'.repeat(20) + '.' + 'Q1w2E3r4T5y6U7i8'.repeat(20);
    const result = tight.redact({ auth: jwt });
    expect(result.payload).not.toContain('eyJ');
    expect(result.payload).toMatch(/\[redacted:jwt:[0-9a-f]{16}\]/);
    expect(result.omitted).toBe(false);
  });
});

describe('the cap is respected', () => {
  const payloads: [string, unknown][] = [
    ['long prose', { note: 'the handler retried and then gave up. '.repeat(80) }],
    ['many fields', Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`f${i}`, 'v'.repeat(40)]))],
    ['deep nesting', { a: { b: { c: { d: 'q'.repeat(900) } } } }],
    ['long array', { items: Array.from({ length: 300 }, (_, i) => `item-${i}`) }],
    ['mixed', { a: 'x'.repeat(500), b: [1, 2, 3], c: { d: 'y'.repeat(500) } }],
  ];

  for (const [name, value] of payloads) {
    it(`stays within the cap for ${name}`, () => {
      const result = tight.redact(value);
      expect(result.bytes).toBeLessThanOrEqual(256);
      expect(byteLength(result.payload)).toBe(result.bytes);
      expect(() => JSON.parse(result.payload)).not.toThrow();
    });
  }

  it('leaves a payload that already fits completely alone', () => {
    const result = tight.redact({ a: 'short' });
    expect(result.truncated).toBe(false);
    expect(result.payload).toBe('{"a":"short"}');
  });
});

describe('cuts never land in the middle of something', () => {
  it('never bisects a run of token characters', () => {
    const run = 'B'.repeat(40);
    const value = { note: 'word '.repeat(30) + run + ' tail' };
    const result = tight.redact(value);
    const back = (JSON.parse(result.payload) as { note: string }).note;
    // Either the whole run survived or none of it did. A partial run is the
    // failure mode this rule exists to prevent.
    const kept = back.match(/B+/g) ?? [];
    for (const fragment of kept) expect(fragment).toHaveLength(40);
  });

  it('never splits a surrogate pair', () => {
    const result = tight.redact({ note: '\u{1F600}'.repeat(200) });
    expect(hasLoneSurrogate(result.payload)).toBe(false);
    expect(hasLoneSurrogate((JSON.parse(result.payload) as { note: string }).note)).toBe(false);
  });

  it('never splits a multibyte code point', () => {
    const result = tight.redact({ note: 'é'.repeat(400) });
    const back = (JSON.parse(result.payload) as { note: string }).note;
    expect(back.replace(/\[truncated\]$/, '')).toMatch(/^é*$/);
  });

  it('never leaves half a marker in the payload', () => {
    const value = { note: 'la '.repeat(100) + 'alice@example.com' + ' tail' };
    const result = tight.redact(value);
    expect(result.truncated).toBe(true);
    const opened = result.payload.split('[redacted:').length - 1;
    const complete = (result.payload.match(/\[redacted:[a-z][a-z0-9-]*:[0-9a-f]{16}\]/g) ?? []).length;
    expect(opened).toBe(complete);
  });

  it('drops the whole value when the whole value is one opaque run', () => {
    const run = 'q'.repeat(2000);
    const result = tight.redact({ note: run });
    const back = (JSON.parse(result.payload) as { note: string }).note;
    expect(back).toBe('[truncated]');
  });
});

describe('arrays and the omission stub', () => {
  it('elides array elements once every string is at the floor', () => {
    const result = tight.redact({ items: Array.from({ length: 300 }, (_, i) => `item-${i}`) });
    expect(result.payload).toContain('elided');
    expect(result.truncated).toBe(true);
    expect(result.omitted).toBe(false);
  });

  it('emits an honest stub when nothing can be made to fit', () => {
    const wide = Object.fromEntries(
      Array.from({ length: 40 }, (_, i) => [`key-${'z'.repeat(40)}-${i}`, 1]),
    );
    const result = tight.redact(wide);
    expect(result.omitted).toBe(true);
    expect(JSON.parse(result.payload)).toEqual({
      '@redact-gate': 'payload-omitted',
      bytes: expect.any(Number),
    });
    expect(result.bytes).toBeLessThanOrEqual(256);
  });

  it('still hashes the stub', () => {
    const wide = Object.fromEntries(
      Array.from({ length: 40 }, (_, i) => [`key-${'z'.repeat(40)}-${i}`, 1]),
    );
    const result = tight.redact(wide);
    expect(result.contentHash).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
});

describe('determinism', () => {
  it('produces identical bytes for identical input', () => {
    const value = { a: 'x'.repeat(400), b: ['alice@example.com', 'y'.repeat(400)] };
    expect(tight.redact(value).payload).toBe(tight.redact(value).payload);
  });

  it('produces identical bytes across separate redactor instances', () => {
    const other = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 256 });
    const value = { a: 'x'.repeat(400), b: 'alice@example.com' };
    expect(tight.redact(value).payload).toBe(other.redact(value).payload);
  });
});

describe('safeTruncate in isolation', () => {
  it('returns the input when it already fits', () => {
    expect(safeTruncate('short', 100, DEFAULT_DETECTORS)).toBe('short');
  });

  it('never exceeds the byte limit', () => {
    for (const limit of [12, 20, 40, 100]) {
      const out = safeTruncate('word '.repeat(60), limit, DEFAULT_DETECTORS);
      expect(byteLength(out)).toBeLessThanOrEqual(limit);
    }
  });

  it('falls back to the marker alone when the limit is tiny', () => {
    expect(safeTruncate('anything at all here', 5, DEFAULT_DETECTORS)).toBe('[truncated]');
  });

  it('pulls the cut back to the start of a token run', () => {
    const text = 'ok ' + 'A1b2C3d4E5f6G7h8I9j0'.repeat(3);
    const out = safeTruncate(text, 30, DEFAULT_DETECTORS);
    expect(out).toBe('ok [truncated]');
  });

  it('pulls the cut out of a marker rather than leaving a fragment', () => {
    const text = 'note [redacted:email:0123456789abcdef] tail';
    expect(safeTruncate(text, 25, DEFAULT_DETECTORS)).toBe('note [truncated]');
  });

  it('counts bytes rather than code units', () => {
    const out = safeTruncate('é'.repeat(100), 21, DEFAULT_DETECTORS);
    expect(byteLength(out)).toBeLessThanOrEqual(21);
    expect(out.endsWith('[truncated]')).toBe(true);
  });
});

describe('safeCutIndex in isolation', () => {
  it('leaves a cut in ordinary text where it is', () => {
    expect(safeCutIndex('hello there friend', 6, DEFAULT_DETECTORS)).toBe(6);
  });

  it('pulls back out of a token run', () => {
    const text = 'note ' + 'A1b2C3d4E5f6G7h8I9j0';
    expect(safeCutIndex(text, 12, DEFAULT_DETECTORS)).toBe(5);
  });

  it('clamps at the ends', () => {
    expect(safeCutIndex('abc', 0, DEFAULT_DETECTORS)).toBe(0);
    expect(safeCutIndex('abc', 99, DEFAULT_DETECTORS)).toBe(3);
  });

  it('pulls back out of a marker', () => {
    const marker = '[redacted:email:0123456789abcdef]';
    const text = 'a ' + marker + ' b';
    expect(safeCutIndex(text, 10, DEFAULT_DETECTORS)).toBe(2);
  });
});
