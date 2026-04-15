import { describe, it, expect } from 'vitest';
import {
  createHmac,
  createSign,
  generateKeyPairSync,
  sign as edSign,
} from 'node:crypto';
import { base64urlEncode } from '../src/base64url.js';
import { decode } from '../src/decoder.js';
import { verify, VerifyError } from '../src/verifier.js';

/** helper: sign a JWT with HMAC and return the compact string. */
function makeHs(
  header: object,
  payload: object,
  secret: string,
  hash: 'sha256' | 'sha384' | 'sha512',
): string {
  const h = base64urlEncode(JSON.stringify(header));
  const p = base64urlEncode(JSON.stringify(payload));
  const signingInput = `${h}.${p}`;
  const mac = createHmac(hash, secret).update(signingInput).digest();
  return `${signingInput}.${base64urlEncode(mac)}`;
}

describe('verifier — HMAC', () => {
  it('verifies HS256 with the right secret', () => {
    const token = makeHs({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1' }, 'topsecret', 'sha256');
    const ok = verify(decode(token), { secret: 'topsecret' });
    expect(ok).toBe(true);
  });

  it('rejects HS256 with the wrong secret', () => {
    const token = makeHs({ alg: 'HS256' }, { sub: 'u1' }, 'topsecret', 'sha256');
    expect(verify(decode(token), { secret: 'wrong' })).toBe(false);
  });

  it('verifies HS384 and HS512', () => {
    const t384 = makeHs({ alg: 'HS384' }, { sub: 'u1' }, 'topsecret', 'sha384');
    const t512 = makeHs({ alg: 'HS512' }, { sub: 'u1' }, 'topsecret', 'sha512');
    expect(verify(decode(t384), { secret: 'topsecret' })).toBe(true);
    expect(verify(decode(t512), { secret: 'topsecret' })).toBe(true);
  });

  it('refuses alg:none even when the signature is empty', () => {
    const h = base64urlEncode(JSON.stringify({ alg: 'none', typ: 'JWT' }));
    const p = base64urlEncode(JSON.stringify({ sub: 'u1' }));
    const token = `${h}.${p}.`;
    expect(() => verify(decode(token), { secret: 'x' })).toThrow(VerifyError);
    try {
      verify(decode(token), { secret: 'x' });
    } catch (e) {
      expect((e as VerifyError).code).toBe('alg_none');
    }
  });

  it('rejects the classic alg-confusion attack via allowedAlgs', () => {
    // token honestly claims HS256, but caller only expects RS256 public-key verify
    const token = makeHs({ alg: 'HS256' }, { sub: 'u1' }, 'topsecret', 'sha256');
    expect(() =>
      verify(decode(token), {
        secret: 'topsecret',
        allowedAlgs: ['RS256'],
      }),
    ).toThrow(/not in the allowed list/);
  });

  it('refuses short secrets in strict mode', () => {
    const token = makeHs({ alg: 'HS256' }, { sub: 'u1' }, 'abc', 'sha256');
    expect(() =>
      verify(decode(token), { secret: 'abc', strict: true }),
    ).toThrow(/HMAC secret/);
  });

  it('rejects unknown algs', () => {
    const h = base64urlEncode(JSON.stringify({ alg: 'FOO42' }));
    const p = base64urlEncode(JSON.stringify({}));
    const token = `${h}.${p}.AAAA`;
    expect(() => verify(decode(token), { secret: 'x' })).toThrow(/unsupported alg/);
  });

  it('demands a key for each family', () => {
    const token = makeHs({ alg: 'HS256' }, {}, 's', 'sha256');
    expect(() => verify(decode(token), {})).toThrow(/--secret/);
  });
});

describe('verifier — RS256 with generated keypair', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });

  function makeRsa(alg: 'RS256' | 'RS384' | 'RS512'): string {
    const header = { alg, typ: 'JWT' };
    const payload = { sub: 'rsa-user', iat: 1_700_000_000 };
    const h = base64urlEncode(JSON.stringify(header));
    const p = base64urlEncode(JSON.stringify(payload));
    const signingInput = `${h}.${p}`;
    const nodeAlg =
      alg === 'RS256' ? 'RSA-SHA256' : alg === 'RS384' ? 'RSA-SHA384' : 'RSA-SHA512';
    const signer = createSign(nodeAlg);
    signer.update(signingInput);
    signer.end();
    const sig = signer.sign(privateKey);
    return `${signingInput}.${base64urlEncode(sig)}`;
  }

  it('verifies an RS256 JWT end-to-end', () => {
    const token = makeRsa('RS256');
    const pem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
    const ok = verify(decode(token), { publicKey: pem });
    expect(ok).toBe(true);
  });

  it('verifies RS384 and RS512', () => {
    for (const alg of ['RS384', 'RS512'] as const) {
      const token = makeRsa(alg);
      expect(verify(decode(token), { publicKey })).toBe(true);
    }
  });

  it('rejects RS256 when the signature is tampered', () => {
    const token = makeRsa('RS256');
    const mangled = token.slice(0, -4) + 'AAAA';
    expect(verify(decode(mangled), { publicKey })).toBe(false);
  });
});

describe('verifier — ES256 with generated keypair', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });

  it('verifies an ES256 JWT signed with ieee-p1363 encoding', () => {
    const header = { alg: 'ES256', typ: 'JWT' };
    const payload = { sub: 'ec-user' };
    const h = base64urlEncode(JSON.stringify(header));
    const p = base64urlEncode(JSON.stringify(payload));
    const signingInput = `${h}.${p}`;
    const signer = createSign('SHA256');
    signer.update(signingInput);
    signer.end();
    const sig = signer.sign({ key: privateKey, dsaEncoding: 'ieee-p1363' });
    const token = `${signingInput}.${base64urlEncode(sig)}`;

    expect(verify(decode(token), { publicKey })).toBe(true);
  });
});

describe('verifier — EdDSA with generated keypair', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');

  it('verifies an EdDSA JWT', () => {
    const header = { alg: 'EdDSA', typ: 'JWT' };
    const payload = { sub: 'ed-user' };
    const h = base64urlEncode(JSON.stringify(header));
    const p = base64urlEncode(JSON.stringify(payload));
    const signingInput = `${h}.${p}`;
    const sig = edSign(null, Buffer.from(signingInput, 'ascii'), privateKey);
    const token = `${signingInput}.${base64urlEncode(sig)}`;

    expect(verify(decode(token), { publicKey })).toBe(true);
  });

  it('rejects EdDSA when the signing input is tweaked', () => {
    const header = { alg: 'EdDSA', typ: 'JWT' };
    const payload = { sub: 'ed-user' };
    const h = base64urlEncode(JSON.stringify(header));
    const p = base64urlEncode(JSON.stringify(payload));
    const signingInput = `${h}.${p}`;
    const sig = edSign(null, Buffer.from(signingInput, 'ascii'), privateKey);
    // flip a payload byte: decode, tamper with sub, re-encode
    const evilPayload = base64urlEncode(JSON.stringify({ sub: 'attacker' }));
    const token = `${h}.${evilPayload}.${base64urlEncode(sig)}`;
    expect(verify(decode(token), { publicKey })).toBe(false);
  });
});
