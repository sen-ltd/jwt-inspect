# jwt-inspect

A **zero-dependency JWT inspector CLI** for developers who eyeball JWTs all day long. Decode, pretty-print, compute expiry, and verify HS/RS/ES/EdDSA signatures — using **only Node.js's built-in `crypto` module**. No `jsonwebtoken`, no `jose`, no `jwt-decode`.

The point of this project is educational: JWT verification is ~150 lines of real code if you accept a reasonable algorithm allowlist. If you're building a production auth system, use [`jose`](https://github.com/panva/jose). If you just need a shell-friendly tool to inspect a token from an `Authorization` header without pasting it into a web form, this is that tool.

## Run it

```sh
docker build -t jwt-inspect .

# canonical jwt.io demo token (HS256, secret "your-256-bit-secret")
TOKEN="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

docker run --rm jwt-inspect "$TOKEN"
docker run --rm jwt-inspect "$TOKEN" --verify --secret "your-256-bit-secret"
docker run --rm jwt-inspect "$TOKEN" --format json | jq .
```

Or from source (Node.js 20+):

```sh
npm install
npm run build
node dist/main.js "$TOKEN"
npm test              # vitest, 46 cases
```

## Usage

```
jwt-inspect <token>
jwt-inspect -                       read token from stdin
jwt-inspect --clipboard             read token from system clipboard (pbpaste/xclip/wl-paste)
```

| Flag | Meaning |
|---|---|
| `--format text\|json` | text is default and colorized; json is machine-readable |
| `--no-color` | disable ANSI color (also respects `NO_COLOR=1`) |
| `--verify` | verify the signature (exit 1 if invalid) |
| `--secret <str>` | HMAC secret for `HS256` / `HS384` / `HS512` |
| `--public-key <file>` | PEM public key for `RS256/384/512`, `ES256/384`, `EdDSA` |
| `--alg <ALG>` | force-declare the expected alg (allowlist of one — defeats alg-confusion) |
| `--strict` | refuse weak choices (HMAC secret < 32 bytes, etc.) |

**Exit codes**: `0` success, `1` parse error or signature invalid, `2` bad command-line arguments.

## Examples

```sh
# piped from curl
curl -sS https://api.example.com/session \
  | jq -r '.access_token' \
  | jwt-inspect -

# piped from a file
cat token.txt | jwt-inspect -

# copy a token in your browser devtools, then
jwt-inspect --clipboard --verify --secret "$AUTH_SHARED_SECRET"

# RS256 with a downloaded JWKS-style public key
jwt-inspect "$TOKEN" --verify --public-key ./auth0-pub.pem --alg RS256

# defensive verification: allowlist exactly one alg, strict mode on
jwt-inspect "$TOKEN" --verify --public-key ./pub.pem --alg RS256 --strict
```

## Supported algorithms

| Family | Algs | Node primitive |
|---|---|---|
| HMAC | `HS256`, `HS384`, `HS512` | `crypto.createHmac` |
| RSA (PKCS#1 v1.5) | `RS256`, `RS384`, `RS512` | `crypto.createVerify` |
| ECDSA | `ES256`, `ES384` | `crypto.createVerify` with `dsaEncoding: 'ieee-p1363'` |
| EdDSA (Ed25519) | `EdDSA` | `crypto.verify` |

`alg: none` is **refused on verify**. A token header that claims `none` is a well-known attack vector (the server that naively trusts the header's own declaration ends up accepting forged tokens), so `jwt-inspect --verify` raises a `VerifyError` in that case regardless of other flags.

Similarly, `--alg RS256` tells the verifier "only accept RS256 on this token", which defeats the HS/RS alg-confusion attack (attacker flips an RS256 token to HS256 and signs it with the server's public key as the HMAC secret).

## What's missing (by design)

- **JWE** (RFC 7516): encrypted JWTs. Out of scope — inspecting encrypted tokens without the key is impossible anyway.
- **JWK / JWKS rotation**: `jose` has real `createRemoteJWKSet`. This tool takes a single PEM.
- **Clock skew tolerance** on `exp` / `nbf`: this tool reports the raw delta, it does not "accept tokens within 30s of expiry". `jose` does.
- **`alg: none` acceptance**: never, even with flags.

**For production code**, use [`jose`](https://github.com/panva/jose). This CLI is for local inspection.

## Not for production

`jwt-inspect` is a deliberately small educational reimplementation. It exists so you can `alias jwi='docker run --rm jwt-inspect'` in your shell config and stop opening https://jwt.io in a new tab. The verification code is real, tested, and covers the standard JOSE algorithm set, but it has no support for JWE, JWKS rotation, clock skew tolerance, or the dozen other real-world concerns that a production JWT library has to handle.

## Tests

46 vitest cases:

- `base64url` encode/decode round-trip, character replacements, rejection of non-base64url input
- `decoder` parses valid/invalid tokens, rejects non-JSON headers, accepts the `alg:none` shape
- `verifier` HS256/384/512 happy + sad path, alg:none rejection, alg-confusion rejection, short-secret strict rejection
- `verifier` RS256/384/512 with generated 2048-bit RSA keypair + tamper detection
- `verifier` ES256 with generated P-256 keypair (JOSE `r||s` encoding via `ieee-p1363`)
- `verifier` EdDSA with generated Ed25519 keypair + tamper detection
- `formatters` text and json output, exp/iat/nbf rendering
- `main` CLI args parsing, help, version, stdin mode, clipboard shim, exit codes, end-to-end RS256 via file read shim

## License

MIT

<!-- sen-publish:links -->
## Links

- 📝 dev.to: https://dev.to/sendotltd/i-wrote-a-jwt-verifier-in-150-lines-you-probably-shouldnt-but-heres-what-i-learned-m80
<!-- /sen-publish:links -->
