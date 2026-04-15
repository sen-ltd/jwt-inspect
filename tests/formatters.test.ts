import { describe, it, expect } from 'vitest';
import { decode } from '../src/decoder.js';
import { colorizeJson, formatJson, formatText } from '../src/formatters.js';

const TOKEN =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjk5OTk5OTk5OTl9.' +
  'AAAA';

describe('formatters', () => {
  const jwt = decode(TOKEN);
  const now = 1_700_000_000;

  it('formatText prints header and payload', () => {
    const out = formatText(jwt, { color: false, nowSeconds: now, verified: null });
    expect(out).toContain('Header');
    expect(out).toContain('Payload');
    expect(out).toContain('"alg": "HS256"');
    expect(out).toContain('"sub": "1234567890"');
  });

  it('formatText includes exp/iat fields and human durations', () => {
    const out = formatText(jwt, { color: false, nowSeconds: now, verified: null });
    expect(out).toContain('exp  9999999999');
    expect(out).toContain('expires in');
    expect(out).toContain('iat  1516239022');
    expect(out).toContain('issued');
  });

  it('formatText marks expired tokens', () => {
    const tokExpired =
      'eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMH0.AAAA'; // exp=100
    const j = decode(tokExpired);
    const out = formatText(j, { color: false, nowSeconds: now, verified: null });
    expect(out).toMatch(/EXPIRED/);
  });

  it('formatJson produces valid JSON with computed fields', () => {
    const out = formatJson(jwt, { color: false, nowSeconds: now, verified: null });
    const parsed = JSON.parse(out) as {
      header: { alg: string };
      payload: { sub: string };
      signature: { b64url: string; bytes: number };
      expires_in: number | null;
      expired: boolean | null;
      verified: null | { ok: boolean };
    };
    expect(parsed.header.alg).toBe('HS256');
    expect(parsed.payload.sub).toBe('1234567890');
    expect(parsed.signature.bytes).toBe(3);
    expect(parsed.expires_in).not.toBeNull();
    expect(parsed.expired).toBe(false);
    expect(parsed.verified).toBeNull();
  });

  it('formatJson reflects a verify result', () => {
    const out = formatJson(jwt, {
      color: false,
      nowSeconds: now,
      verified: { ok: true, message: 'signature valid (alg=HS256)' },
    });
    const parsed = JSON.parse(out) as { verified: { ok: boolean; message: string } | null };
    expect(parsed.verified).not.toBeNull();
    expect(parsed.verified?.ok).toBe(true);
  });

  it('colorizeJson inserts ANSI escapes when color=true', () => {
    const colored = colorizeJson({ a: 1, b: 'x' }, true);
    expect(colored).toContain('\x1b[');
    const plain = colorizeJson({ a: 1, b: 'x' }, false);
    expect(plain).not.toContain('\x1b[');
  });
});
