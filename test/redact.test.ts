import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DETECTORS,
  DEFAULT_REDACT_KEYS,
  MARKER_PATTERN,
  createRedactor,
  redactSpanPayload,
  type JsonValue,
} from '../src/index.js';

const KEY = 'pseudonym-key-for-unit-tests-0123456789';
const gate = createRedactor({ pseudonymKey: KEY, maxPayloadBytes: 65536 });

function parsed(value: unknown): Record<string, JsonValue> {
  return JSON.parse(gate.redact(value).payload) as Record<string, JsonValue>;
}

function markers(payload: string): string[] {
  return payload.match(MARKER_PATTERN) ?? [];
}

// Credential shaped fixtures are assembled at runtime. A literal token
// prefix sitting in a checked in file is enough to trip secret scanning.
const GITHUB_TOKEN = ['gh', 'p', '_'].join('') + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
const STRIPE_KEY = ['s', 'k', '_', 'live', '_'].join('') + 'A1b2C3d4E5f6G7h8I9j0';
const SLACK_TOKEN = ['xox', 'b', '-'].join('') + '123456789012-AbCdEfGhIjKlMnOp';
const AWS_KEY_ID = 'AKIA' + 'IOSFODNN7EXAMPLE';
const JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk';

describe('detector coverage', () => {
  it('replaces a github token with a labelled marker', () => {
    const result = gate.redact({ note: `deploying with ${GITHUB_TOKEN} today` });
    expect(result.payload).not.toContain(GITHUB_TOKEN);
    expect(result.payload).toMatch(/\[redacted:github-token:[0-9a-f]{16}\]/);
    expect(result.findings.map((f) => f.rule)).toContain('github-token');
  });

  it('replaces a stripe secret key', () => {
    const result = gate.redact({ key: STRIPE_KEY });
    expect(result.payload).not.toContain(STRIPE_KEY);
    expect(result.findings.map((f) => f.rule)).toContain('stripe-key');
  });

  it('replaces a slack bot token', () => {
    const result = gate.redact({ key: SLACK_TOKEN });
    expect(result.payload).not.toContain(SLACK_TOKEN);
    expect(result.findings.map((f) => f.rule)).toContain('slack-token');
  });

  it('replaces an aws access key id', () => {
    const result = gate.redact({ id: AWS_KEY_ID });
    expect(result.payload).not.toContain(AWS_KEY_ID);
    expect(result.findings.map((f) => f.rule)).toContain('aws-access-key-id');
  });

  it('replaces a jwt as one region rather than three', () => {
    const result = gate.redact({ auth: JWT });
    expect(result.payload).not.toContain('eyJhbGciOiJIUzI1NiIs');
    expect(markers(result.payload)).toHaveLength(1);
  });

  it('replaces a private key block including the armour', () => {
    const block = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    const result = gate.redact({ pem: block });
    expect(result.payload).not.toContain('MIIBOgIBAAJBAKj34');
    expect(result.payload).not.toContain('BEGIN RSA PRIVATE KEY');
    expect(result.findings.map((f) => f.rule)).toContain('private-key-block');
  });

  it('keeps the bearer scheme word and drops only the credential', () => {
    const credential = 'A1b2C3d4E5f6G7h8I9j0K1l2';
    const result = gate.redact({ header: `Bearer ${credential}` });
    expect(result.payload).toContain('Bearer ');
    expect(result.payload).not.toContain(credential);
  });

  it('pseudonymizes an email address', () => {
    const result = gate.redact({ actor: 'alice@example.com' });
    expect(result.payload).not.toContain('alice@example.com');
    expect(result.payload).toMatch(/\[redacted:email:[0-9a-f]{16}\]/);
  });

  it('redacts a card number that passes the luhn check', () => {
    const result = gate.redact({ card: '4111111111111111' });
    expect(result.payload).not.toContain('4111111111111111');
    expect(result.findings.map((f) => f.rule)).toContain('credit-card');
  });

  it('leaves a sixteen digit number that fails the luhn check alone', () => {
    const result = gate.redact({ ref: '4111111111111112' });
    expect(result.payload).toContain('4111111111111112');
    expect(result.findings).toHaveLength(0);
  });

  it('redacts an ipv4 address', () => {
    const result = gate.redact({ peer: '203.0.113.42' });
    expect(result.payload).not.toContain('203.0.113.42');
  });

  it('redacts a high entropy opaque token', () => {
    const blob = 'Kd8Qz3Xr7Lp2Vn6Bw9Tc4Hy1Sm5Ja0Ge';
    expect(blob).toHaveLength(32);
    const result = gate.redact({ blob });
    expect(result.payload).not.toContain(blob);
    expect(result.findings.map((f) => f.label)).toContain('opaque-token');
  });

  it('leaves a long single character run alone', () => {
    // Not 'a', which is a hex digit and would legitimately trip hex-token.
    const run = 'z'.repeat(80);
    const result = gate.redact({ run });
    expect(result.payload).toContain(run);
    expect(result.findings).toHaveLength(0);
  });

  it('leaves ordinary prose untouched', () => {
    const prose = 'the checkout handler retried twice and then gave up';
    expect(parsed({ prose })['prose']).toBe(prose);
  });

  it('replaces every occurrence in one string, not just the first', () => {
    const result = gate.redact({ note: `${AWS_KEY_ID} and again ${AWS_KEY_ID}` });
    expect(markers(result.payload)).toHaveLength(2);
    expect(result.payload).not.toContain(AWS_KEY_ID);
  });

  it('reaches into nested objects and arrays', () => {
    const result = gate.redact({ a: { b: [{ c: 'alice@example.com' }] } });
    expect(result.payload).not.toContain('alice@example.com');
    expect(result.findings[0]?.path).toBe('$.a.b[0].c');
  });
});

describe('pseudonym stability', () => {
  it('maps the same secret to the same pseudonym across payloads', () => {
    const first = gate.redact({ x: AWS_KEY_ID });
    const second = gate.redact({ y: `prefix ${AWS_KEY_ID}` });
    expect(markers(first.payload)[0]).toBe(markers(second.payload)[0]);
  });

  it('maps distinct secrets to distinct pseudonyms', () => {
    const first = gate.redact({ x: 'alice@example.com' });
    const second = gate.redact({ x: 'bob@example.com' });
    expect(markers(first.payload)[0]).not.toBe(markers(second.payload)[0]);
  });

  it('produces different pseudonyms under a different key', () => {
    const other = createRedactor({
      pseudonymKey: 'a-completely-different-key-for-tests',
      maxPayloadBytes: 65536,
    });
    const mine = markers(gate.redact({ x: AWS_KEY_ID }).payload)[0];
    const theirs = markers(other.redact({ x: AWS_KEY_ID }).payload)[0];
    expect(mine).not.toBe(theirs);
  });

  it('normalizes email case so one mailbox is one subject', () => {
    const lower = markers(gate.redact({ x: 'alice@example.com' }).payload)[0];
    const mixed = markers(gate.redact({ x: 'Alice@Example.COM' }).payload)[0];
    expect(lower).toBe(mixed);
  });

  it('normalizes card separators so one card is one subject', () => {
    const plain = markers(gate.redact({ x: '4111111111111111' }).payload)[0];
    const spaced = markers(gate.redact({ x: '4111 1111 1111 1111' }).payload)[0];
    expect(plain).toBe(spaced);
  });
});

describe('key name policy', () => {
  it('redacts a password that matches no detector at all', () => {
    const result = gate.redact({ password: 'hunter2' });
    expect(result.payload).not.toContain('hunter2');
    expect(result.findings.map((f) => f.rule)).toContain('key-policy');
  });

  it('collapses an entire subtree under a sensitive key', () => {
    const result = gate.redact({ credentials: { user: 'root', pass: 'letmein', tries: 3 } });
    expect(result.payload).not.toContain('letmein');
    expect(result.payload).not.toContain('root');
    expect(JSON.parse(result.payload)).toEqual({
      credentials: expect.stringMatching(/^\[redacted:secret:[0-9a-f]{16}\]$/),
    });
  });

  it('matches a normalized suffix so x-api-key is caught', () => {
    const result = gate.redact({ 'x-api-key': 'plainvalue' });
    expect(result.payload).not.toContain('plainvalue');
  });

  it('does not treat tokenCount as a token', () => {
    expect(parsed({ tokenCount: 12 })['tokenCount']).toBe(12);
  });

  it('gives the same pseudonym to the same sensitive value twice', () => {
    const first = markers(gate.redact({ password: 'hunter2' }).payload)[0];
    const second = markers(gate.redact({ passwd: 'hunter2' }).payload)[0];
    expect(first).toBe(second);
  });

  it('exposes the default key list for callers who want to extend it', () => {
    expect(DEFAULT_REDACT_KEYS).toContain('authorization');
    expect(DEFAULT_DETECTORS.length).toBeGreaterThan(5);
  });
});

describe('keys are data too', () => {
  it('pseudonymizes a key that is itself secret shaped', () => {
    const hexKey = 'a'.repeat(31) + '7';
    const result = gate.redact({ [hexKey]: 'value' });
    expect(result.payload).not.toContain(hexKey);
    expect(Object.keys(JSON.parse(result.payload) as object)[0]).toMatch(
      /^\[redacted:hex-token:[0-9a-f]{16}\]$/,
    );
  });

  it('keeps two secret shaped keys distinct', () => {
    const keyA = 'a'.repeat(31) + '1';
    const keyB = 'b'.repeat(31) + '2';
    const out = JSON.parse(gate.redact({ [keyA]: 'trusted', [keyB]: 'untrusted' }).payload) as Record<
      string,
      string
    >;
    expect(Object.keys(out)).toHaveLength(2);
    expect(Object.values(out).sort()).toEqual(['trusted', 'untrusted']);
  });
});

describe('marker forgery', () => {
  it('neutralizes marker shaped text that arrived in the input', () => {
    const forged = '[redacted:email:0123456789abcdef]';
    const result = gate.redact({ note: forged });
    expect(result.payload).not.toContain(forged);
    expect(result.payload).toContain('[quoted-redacted:');
    expect(result.findings.map((f) => f.rule)).toContain('marker-collision');
  });

  it('neutralizes forged markers in keys as well as values', () => {
    const result = gate.redact({ '[redacted:secret:0000000000000000]': 1 });
    expect(Object.keys(JSON.parse(result.payload) as object)[0]).toContain('[quoted-redacted:');
  });

  it('does not let a forged marker impersonate a real subject', () => {
    const real = markers(gate.redact({ x: 'alice@example.com' }).payload)[0] ?? '';
    const impersonation = gate.redact({ x: real });
    expect(impersonation.payload).not.toContain(real);
  });
});

describe('findings', () => {
  it('never contains the replaced text', () => {
    const result = gate.redact({ a: GITHUB_TOKEN, b: 'alice@example.com', password: 'hunter2' });
    const serialized = JSON.stringify(result.findings);
    expect(serialized).not.toContain(GITHUB_TOKEN);
    expect(serialized).not.toContain('alice@example.com');
    expect(serialized).not.toContain('hunter2');
  });

  it('records a path that locates the field', () => {
    const result = gate.redact({ outer: { inner: [AWS_KEY_ID] } });
    expect(result.findings[0]?.path).toBe('$.outer.inner[0]');
  });

  it('joins to the payload through the pseudonym', () => {
    const result = gate.redact({ a: AWS_KEY_ID });
    const pseudonym = result.findings[0]?.pseudonym ?? '';
    expect(pseudonym).toHaveLength(16);
    expect(result.payload).toContain(pseudonym);
  });
});

describe('one shot form', () => {
  it('matches the reusable redactor byte for byte', () => {
    const once = redactSpanPayload({ a: AWS_KEY_ID }, { pseudonymKey: KEY, maxPayloadBytes: 65536 });
    const reused = gate.redact({ a: AWS_KEY_ID });
    expect(once.payload).toBe(reused.payload);
    expect(once.contentHash).toBe(reused.contentHash);
  });
});
