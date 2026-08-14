import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DETECTORS,
  MIN_PAYLOAD_BYTES,
  MIN_PSEUDONYM_KEY_BYTES,
  RedactionError,
  createRedactor,
  type Detector,
  type RedactOptions,
} from '../src/index.js';

const KEY = 'pseudonym-key-for-unit-tests-0123456789';

function build(overrides: Partial<RedactOptions>): () => void {
  return () =>
    createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 4096, ...overrides } as RedactOptions);
}

function codeOf(run: () => void): string {
  try {
    run();
  } catch (error) {
    return (error as RedactionError).code;
  }
  throw new Error('expected a refusal');
}

function messageOf(run: () => void): string {
  try {
    run();
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error('expected a refusal');
}

describe('the pseudonym key', () => {
  it('is required', () => {
    expect(codeOf(build({ pseudonymKey: undefined as unknown as string }))).toBe('badOptions');
    expect(messageOf(build({ pseudonymKey: undefined as unknown as string }))).toMatch(
      /dictionary search/,
    );
  });

  it('must be long enough to resist an offline search', () => {
    expect(codeOf(build({ pseudonymKey: 'short' }))).toBe('badOptions');
    expect(messageOf(build({ pseudonymKey: 'short' }))).toContain(String(MIN_PSEUDONYM_KEY_BYTES));
  });

  it('accepts raw bytes', () => {
    expect(build({ pseudonymKey: new Uint8Array(16).fill(7) })).not.toThrow();
  });

  it('counts bytes rather than characters', () => {
    // Fifteen astral characters are sixty bytes, so this passes, while
    // fifteen ascii characters would not.
    expect(build({ pseudonymKey: '\u{1F600}'.repeat(4) })).not.toThrow();
    expect(codeOf(build({ pseudonymKey: 'abcdefghijklmno' }))).toBe('badOptions');
  });

  it('rejects a value that is neither string nor bytes', () => {
    expect(codeOf(build({ pseudonymKey: { key: 'x' } as unknown as string }))).toBe('badOptions');
  });
});

describe('the payload cap', () => {
  it('must be an integer', () => {
    expect(codeOf(build({ maxPayloadBytes: 1024.5 }))).toBe('badOptions');
  });

  it('must leave room for the omission marker', () => {
    expect(codeOf(build({ maxPayloadBytes: MIN_PAYLOAD_BYTES - 1 }))).toBe('badOptions');
    expect(messageOf(build({ maxPayloadBytes: 10 }))).toMatch(/overflow the cap/);
  });

  it('must be at least twice the string floor', () => {
    expect(codeOf(build({ maxPayloadBytes: 300, minStringBytes: 200 }))).toBe('badOptions');
  });
});

describe('the string floor', () => {
  it('must leave more than the truncation marker', () => {
    expect(codeOf(build({ minStringBytes: 12 }))).toBe('badOptions');
  });

  it('must be an integer', () => {
    expect(codeOf(build({ minStringBytes: 64.5 }))).toBe('badOptions');
  });

  it('accepts the documented floor', () => {
    expect(build({ minStringBytes: 24 })).not.toThrow();
  });
});

describe('the depth limit', () => {
  it('rejects zero', () => {
    expect(codeOf(build({ maxDepth: 0 }))).toBe('badOptions');
  });

  it('rejects a limit that would blow the stack', () => {
    expect(codeOf(build({ maxDepth: 10_000 }))).toBe('badOptions');
  });
});

describe('custom detectors', () => {
  const base: Detector = { id: 'x', label: 'x', pattern: /abc/g, priority: 1 };

  it('rejects an empty list', () => {
    expect(codeOf(build({ detectors: [] }))).toBe('badOptions');
    expect(messageOf(build({ detectors: [] }))).toMatch(/nothing would ever be redacted/);
  });

  it('rejects a duplicate id', () => {
    expect(codeOf(build({ detectors: [base, { ...base, label: 'y' }] }))).toBe('badOptions');
  });

  it('rejects a label that could forge a differently shaped marker', () => {
    expect(codeOf(build({ detectors: [{ ...base, label: 'Bad:Label' }] }))).toBe('badOptions');
  });

  it('rejects a pattern without the global flag', () => {
    expect(codeOf(build({ detectors: [{ ...base, pattern: /abc/ }] }))).toBe('badOptions');
    expect(messageOf(build({ detectors: [{ ...base, pattern: /abc/ }] }))).toMatch(
      /ship in the clear/,
    );
  });

  it('rejects a sticky pattern', () => {
    expect(codeOf(build({ detectors: [{ ...base, pattern: /abc/gy }] }))).toBe('badOptions');
  });

  it('rejects a pattern that matches the empty string', () => {
    expect(codeOf(build({ detectors: [{ ...base, pattern: /a*/g }] }))).toBe('badOptions');
  });

  it('rejects a single detector passed unwrapped', () => {
    expect(codeOf(build({ detectors: base as unknown as Detector[] }))).toBe('badOptions');
  });

  it('accepts a custom detector alongside the defaults', () => {
    const gate = createRedactor({
      pseudonymKey: KEY,
      maxPayloadBytes: 4096,
      detectors: [...DEFAULT_DETECTORS, { id: 'emp', label: 'emp', pattern: /EMP-\d{6}/g, priority: 50 }],
    });
    const result = gate.redact({ who: 'EMP-123456' });
    expect(result.payload).not.toContain('EMP-123456');
    expect(result.payload).toMatch(/\[redacted:emp:[0-9a-f]{16}\]/);
  });
});

describe('custom key policy', () => {
  it('rejects a list containing a non string', () => {
    expect(codeOf(build({ redactKeys: [1 as unknown as string] }))).toBe('badOptions');
  });

  it('replaces the default list rather than extending it', () => {
    const gate = createRedactor({
      pseudonymKey: KEY,
      maxPayloadBytes: 4096,
      redactKeys: ['nickname'],
    });
    const out = JSON.parse(gate.redact({ nickname: 'bo', password: 'hunter2' }).payload) as Record<
      string,
      string
    >;
    expect(out['nickname']).toMatch(/^\[redacted:secret:/);
    expect(out['password']).toBe('hunter2');
  });

  it('ignores an empty entry rather than matching every key', () => {
    const gate = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 4096, redactKeys: ['', '!!'] });
    expect(JSON.parse(gate.redact({ a: 'plain' }).payload)).toEqual({ a: 'plain' });
  });
});

describe('error messages explain themselves', () => {
  const failures: [string, () => void][] = [
    ['missing key', build({ pseudonymKey: undefined as unknown as string })],
    ['short key', build({ pseudonymKey: 'short' })],
    ['tiny cap', build({ maxPayloadBytes: 10 })],
    ['tiny floor', build({ minStringBytes: 12 })],
    ['bad depth', build({ maxDepth: 0 })],
    ['no detectors', build({ detectors: [] })],
  ];

  for (const [name, run] of failures) {
    it(`says what went wrong and what to do for ${name}`, () => {
      const message = messageOf(run);
      expect(message.length).toBeGreaterThan(120);
      expect(message.trimEnd().endsWith('.')).toBe(true);
      expect(message.split('. ').length).toBeGreaterThan(1);
      expect(message).not.toMatch(/[–—]/);
    });
  }

  it('rejects a missing options object outright', () => {
    expect(() => createRedactor(null as unknown as RedactOptions)).toThrow(RedactionError);
  });
});
