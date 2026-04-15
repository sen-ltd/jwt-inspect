// Signature verification using only node:crypto. Intentionally small:
// HS256/384/512, RS256/384/512, ES256/384, EdDSA (Ed25519). `none` is
// rejected on verify — an attacker who controls the token can trivially
// flip `alg` to `none` and strip the signature, and the classic mistake
// is to hand that string to a library that then happily accepts it.
//
// DO NOT use this module for production JWT handling. Use `jose`. This
// exists so the article has a real implementation to walk through.

import {
  createHmac,
  createPublicKey,
  createVerify,
  timingSafeEqual,
  verify as edVerify,
  type KeyObject,
} from 'node:crypto';
import type { DecodedJwt } from './decoder.js';

export type VerifyAlg =
  | 'HS256'
  | 'HS384'
  | 'HS512'
  | 'RS256'
  | 'RS384'
  | 'RS512'
  | 'ES256'
  | 'ES384'
  | 'EdDSA';

export const SUPPORTED_ALGS: readonly VerifyAlg[] = [
  'HS256',
  'HS384',
  'HS512',
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES384',
  'EdDSA',
];

export const HMAC_ALGS: readonly VerifyAlg[] = ['HS256', 'HS384', 'HS512'];

export interface VerifyOptions {
  /** shared secret for HMAC algs (HS256/384/512) */
  secret?: string | Buffer;
  /** PEM-encoded public key for RS/ES/EdDSA */
  publicKey?: string | Buffer | KeyObject;
  /**
   * Required allowlist of acceptable algorithms. If provided, the token's
   * declared `alg` must be in this list — this is the standard defense
   * against alg-confusion and `alg:none` attacks.
   */
  allowedAlgs?: readonly VerifyAlg[];
  /** If true, refuse short HMAC secrets and other known-weak choices. */
  strict?: boolean;
}

export class VerifyError extends Error {
  constructor(
    message: string,
    public readonly code:
      | 'alg_none'
      | 'alg_not_allowed'
      | 'alg_unsupported'
      | 'missing_key'
      | 'bad_signature'
      | 'weak_secret'
      | 'es_signature_length',
  ) {
    super(message);
    this.name = 'VerifyError';
  }
}

const HMAC_NAMES: Record<string, string> = {
  HS256: 'sha256',
  HS384: 'sha384',
  HS512: 'sha512',
};

const RSA_NAMES: Record<string, string> = {
  RS256: 'RSA-SHA256',
  RS384: 'RSA-SHA384',
  RS512: 'RSA-SHA512',
};

const ES_NAMES: Record<string, { hash: string; size: number }> = {
  // JOSE ES signatures are r||s concatenated, NOT ASN.1 DER. Node's
  // `createVerify` expects DER for 'sha256', so we translate before
  // handing the bytes over. The r/s size is the curve's coordinate size.
  ES256: { hash: 'SHA256', size: 32 },
  ES384: { hash: 'SHA384', size: 48 },
};

/**
 * Convert a JOSE raw r||s signature to ASN.1 DER, which is what OpenSSL
 * (and therefore node:crypto's non-`ieee-p1363` verify path) expects.
 * We use the `dsaEncoding: 'ieee-p1363'` option so we can skip this,
 * but we still check length up front for a nicer error.
 */
function assertJoseEsLength(sig: Buffer, coordSize: number): void {
  if (sig.length !== coordSize * 2) {
    throw new VerifyError(
      `ES signature length ${sig.length} does not match 2*coord size ${coordSize * 2}`,
      'es_signature_length',
    );
  }
}

export function verify(token: DecodedJwt, options: VerifyOptions): boolean {
  const alg = token.header.alg;

  if (alg === 'none' || alg === 'None' || alg === 'NONE') {
    throw new VerifyError(
      'alg "none" is refused on verify (classic JWT bypass)',
      'alg_none',
    );
  }

  const allowed = options.allowedAlgs;
  if (allowed && allowed.length > 0 && !allowed.includes(alg as VerifyAlg)) {
    throw new VerifyError(
      `alg "${alg}" is not in the allowed list [${allowed.join(', ')}]`,
      'alg_not_allowed',
    );
  }

  if (!SUPPORTED_ALGS.includes(alg as VerifyAlg)) {
    throw new VerifyError(`unsupported alg "${alg}"`, 'alg_unsupported');
  }

  const signingInput = Buffer.from(token.signingInput, 'ascii');

  // HMAC family
  if (alg in HMAC_NAMES) {
    if (options.secret == null) {
      throw new VerifyError(`alg ${alg} needs --secret`, 'missing_key');
    }
    const secret =
      typeof options.secret === 'string'
        ? Buffer.from(options.secret, 'utf8')
        : options.secret;
    if (options.strict && secret.length < 32) {
      throw new VerifyError(
        `--strict: HMAC secret is ${secret.length} bytes, want >= 32`,
        'weak_secret',
      );
    }
    const hashName = HMAC_NAMES[alg];
    if (!hashName) {
      throw new VerifyError(`unsupported hmac alg "${alg}"`, 'alg_unsupported');
    }
    const mac = createHmac(hashName, secret).update(signingInput).digest();
    if (mac.length !== token.signatureBytes.length) return false;
    return timingSafeEqual(mac, token.signatureBytes);
  }

  // everything below needs a public key
  if (options.publicKey == null) {
    throw new VerifyError(`alg ${alg} needs --public-key`, 'missing_key');
  }
  const key =
    options.publicKey instanceof Object &&
    'asymmetricKeyType' in (options.publicKey as object)
      ? (options.publicKey as KeyObject)
      : createPublicKey(options.publicKey as string | Buffer);

  // RSA: PKCS#1 v1.5
  if (alg in RSA_NAMES) {
    const oid = RSA_NAMES[alg];
    if (!oid) {
      throw new VerifyError(`unsupported rsa alg "${alg}"`, 'alg_unsupported');
    }
    const v = createVerify(oid);
    v.update(signingInput);
    v.end();
    return v.verify(key, token.signatureBytes);
  }

  // ECDSA: sig is r||s, use dsaEncoding: 'ieee-p1363'
  if (alg in ES_NAMES) {
    const meta = ES_NAMES[alg];
    if (!meta) {
      throw new VerifyError(`unsupported ec alg "${alg}"`, 'alg_unsupported');
    }
    assertJoseEsLength(token.signatureBytes, meta.size);
    const v = createVerify(meta.hash);
    v.update(signingInput);
    v.end();
    return v.verify(
      { key, dsaEncoding: 'ieee-p1363' },
      token.signatureBytes,
    );
  }

  // EdDSA (Ed25519). Node 20 has a one-shot `verify(null, data, key, sig)`.
  if (alg === 'EdDSA') {
    return edVerify(null, signingInput, key, token.signatureBytes);
  }

  throw new VerifyError(`unsupported alg "${alg}"`, 'alg_unsupported');
}
