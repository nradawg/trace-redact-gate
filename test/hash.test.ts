import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { contentHashOf, createRedactor } from '../src/index.js';

const KEY = 'pseudonym-key-for-unit-tests-0123456789';
const gate = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 65536 });

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

describe('the hash describes what actually ships', () => {
  it('is the digest of the payload bytes', () => {
    const result = gate.redact({ a: 'alice@example.com', b: 1 });
    expect(result.contentHash).toBe(`sha256:${sha256(result.payload)}`);
    expect(result.contentHash).toBe(contentHashOf(result.payload));
  });

  it('is reproducible by a consumer holding only the payload', () => {
    const result = gate.redact({ nested: { x: [1, 2, 'alice@example.com'] } });
    expect(contentHashOf(result.payload)).toBe(result.contentHash);
  });

  it('does not depend on key insertion order', () => {
    expect(gate.redact({ a: 1, b: 2 }).contentHash).toBe(gate.redact({ b: 2, a: 1 }).contentHash);
  });

  it('changes when an ordinary field changes', () => {
    expect(gate.redact({ a: 1 }).contentHash).not.toBe(gate.redact({ a: 2 }).contentHash);
  });
});

describe('hashing before redaction breaks deduplication', () => {
  it('gives one hash to two spans whose redacted forms are identical', () => {
    const first = { actor: 'alice@example.com', action: 'checkout' };
    const second = { actor: 'Alice@Example.COM', action: 'checkout' };

    // The naive order hashes the raw payload, so these two never dedupe.
    expect(sha256(JSON.stringify(first))).not.toBe(sha256(JSON.stringify(second)));

    const a = gate.redact(first);
    const b = gate.redact(second);
    expect(a.payload).toBe(b.payload);
    expect(a.contentHash).toBe(b.contentHash);
  });

  it('still separates spans that differ outside the secret', () => {
    const a = gate.redact({ actor: 'alice@example.com', action: 'checkout' });
    const b = gate.redact({ actor: 'alice@example.com', action: 'refund' });
    expect(a.contentHash).not.toBe(b.contentHash);
  });
});

describe('hashing before redaction turns the hash into an oracle', () => {
  const candidates = Array.from({ length: 200 }, (_, i) => `user${i}@example.com`);
  const secret = candidates[137] as string;
  const raw = { actor: secret, action: 'checkout' };

  it('lets anyone holding the raw hash confirm a guess offline', () => {
    const stored = sha256(JSON.stringify(raw));
    const recovered = candidates.filter(
      (candidate) => sha256(JSON.stringify({ actor: candidate, action: 'checkout' })) === stored,
    );
    expect(recovered).toEqual([secret]);
  });

  it('does not let a reader without the pseudonym key confirm anything', () => {
    const stored = gate.redact(raw).contentHash;
    const attacker = createRedactor({
      pseudonymKey: 'an-entirely-different-guessed-key-0000',
      maxPayloadBytes: 65536,
    });
    const recovered = candidates.filter(
      (candidate) => attacker.redact({ actor: candidate, action: 'checkout' }).contentHash === stored,
    );
    expect(recovered).toEqual([]);
  });

  it('is still confirmable by whoever holds the key, which is why the key stays out of the backend', () => {
    const stored = gate.redact(raw).contentHash;
    const recovered = candidates.filter(
      (candidate) => gate.redact({ actor: candidate, action: 'checkout' }).contentHash === stored,
    );
    expect(recovered).toEqual([secret]);
  });
});
