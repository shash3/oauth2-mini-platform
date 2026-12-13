# oauth2-mini-platform

A minimal OAuth 2.0 platform with two Spring Boot services:

| Module | Port | Role |
|---|---|---|
| `auth-server` | 9000 | Issues signed JWT access tokens (RS256) and publishes its public keys as a JWK Set |
| `resource-server` | 8081 | Exposes a protected `GET /hello` endpoint and validates bearer JWTs against the auth server's JWK Set |

The resource server also accepts tokens signed with a **new key** (simulated key rotation) without being restarted or reconfigured.

## Requirements

- JDK 21+
- No Maven install needed: the Maven wrapper (`./mvnw`) downloads Maven 3.9 on first use

## Build and test

```bash
./mvnw verify
```

## Run

```bash
./mvnw -pl auth-server spring-boot:run
./mvnw -pl resource-server spring-boot:run
```

## Demo credentials

Local demo only. The config stores **BCrypt hashes**, never these plain-text values; override them with environment variables (e.g. `AUTH_SECURITY_CLIENTS_0_SECRET`) for anything else.

| Client id | Secret | Role | Can |
|---|---|---|---|
| `demo-client` | `demo-secret` | `CLIENT` | request access tokens |
| `admin` | `admin-secret` | `ADMIN` | rotate signing keys |

## Get a token

```bash
curl -s -u demo-client:demo-secret \
  -H 'Content-Type: application/json' \
  -d '{"subject":"Demo"}' \
  http://localhost:9000/oauth2/token
```

```json
{"access_token":"eyJ...","token_type":"Bearer","expires_in":300,"scope":"hello.read"}
```

## Call the protected endpoint

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8081/hello
```

```json
{"message":"Hello, Demo!"}
```

## Status

- [x] Step 0 – Project setup
- [x] Step 1 – Signing keys (auth server)
- [x] Step 2 – Token endpoint
- [x] Step 3 – JWKS endpoint
- [x] Step 4 – Resource server validation and `/hello`
- [ ] Step 5 – Key rotation
- [ ] Step 6 – Security tests
- [ ] Step 7 – Postman collection and design notes

## Tech stack

- Java 21, Spring Boot 4.1, Spring Security 7
- Token signing: Spring Security `NimbusJwtEncoder` (Nimbus JOSE+JWT)
- Token validation: Spring Security OAuth2 Resource Server (`NimbusJwtDecoder`)
- Keys: JDK `KeyPairGenerator` / `SecureRandom`, no hand-rolled crypto

## Design notes

### Signing keys (step 1)

- Keys are **RSA 2048-bit**, generated with the JDK's `KeyPairGenerator` and `SecureRandom`. Startup fails if `auth.signing-keys.rsa-key-size` is below 2048.
- Each key's `kid` is its **RFC 7638 thumbprint** (a hash of the public key), so ids are unique and can't be chosen.
- Each JWK is restricted to `use=sig`, `alg=RS256`.
- `SigningKeyManager` holds one **active** key (signs new tokens) and a list of **retired** keys (no longer sign, still published so their tokens keep validating). The state is an immutable `KeyRing` swapped atomically, so there is no locking and no half-updated state.
- The `JwtEncoder` is given a key source that only offers the active key, so it can never sign with a retired one.
- The published key set is built with `toPublicJWKSet()`; a test checks the private RSA fields (`d`, `p`, `q`, `dp`, `dq`, `qi`) never appear.
- **Known limitation:** keys live in memory and are regenerated on restart, which invalidates earlier tokens. Production would load them from a keystore, a KMS or an HSM.

### Token endpoint (step 2)

- `POST /oauth2/token` with a JSON body `{"subject": "..."}`. The caller is an **OAuth client authenticated with HTTP Basic**; without that, anyone could mint a token for any subject.
- Client secrets are stored as **BCrypt** hashes (cost 12). Startup fails if a secret is not a `{bcrypt}` hash, so plain text can't slip into the config. Unknown clients go through the same password check as known ones, so response timing doesn't reveal which client ids exist.
- `admin` has only the `ADMIN` role and **cannot** request tokens: least privilege.
- The token follows **RFC 9068** (JWT access tokens): header `typ: at+jwt`, claims `iss`, `sub`, `aud`, `iat`, `nbf`, `exp` (5 min), `jti` (random UUID), `client_id`, `scope`.
- The response follows **RFC 6749 §5.1**, including `Cache-Control: no-store` and `Pragma: no-cache`.
- `subject` must match `^[A-Za-z0-9._@-]{1,64}$`. That blocks CR/LF (log forging), markup and oversized values. Every bad request gets the same `invalid_request` error that echoes nothing back.
- Security filter chain: stateless, no CSRF (no cookies), no form login. **Everything not explicitly allowed is denied.**
- **Not done here:** rate limiting / lockout on the token endpoint (would use Bucket4j or a gateway), and HTTPS. HTTP Basic sends the secret on every call, so production needs TLS.

### JWKS endpoint (step 3)

- `GET /.well-known/jwks.json` (public, no authentication) returns the JWK Set (RFC 7517) as `application/jwk-set+json`: the active key and any retired keys, **public parts only**.
- It's the only way the resource server learns about keys, so a new key reaches it without any config change or restart.
- An OAuth metadata document (RFC 8414 `/.well-known/oauth-authorization-server`) was left out on purpose: the resource server is configured with the JWKS URL and issuer directly, and an authorization-server metadata document without an authorization endpoint would be misleading.

### Resource server (step 4)

`GET /hello` needs a valid access token with the `hello.read` scope. `JwtDecoderConfig` accepts a token only if **all** of these hold:

1. **Signed with RS256.** The algorithm is fixed in config, never taken from the token, which blocks `alg: none` and RS256→HS256 confusion.
2. **The signature verifies with a key from the configured JWKS URL**, picked by `kid`. `jku`/`x5u` headers pointing elsewhere are ignored.
3. **It's an RFC 9068 access token:** `typ: at+jwt`, with `sub`, `iat`, `jti`, `client_id` present (Spring Security's `JwtValidators.createAtJwtValidator()`).
4. **`iss` and `aud` match** this server's config, so tokens meant for another API are refused.
5. **`exp` / `nbf` hold**, with 30 s clock skew (instead of Spring's default 60 s).

Fetching keys (Nimbus `JWKSourceBuilder`):
- Lazy: the auth server doesn't need to be up when the resource server starts.
- Cached for 5 min. A token with an **unknown `kid` triggers one refetch**, which is how a rotated key is picked up.
- Refetches are **rate-limited** (at most one per 10 s), so a flood of tokens with made-up `kid`s can't be turned into a flood of requests to the auth server.
- 2 s timeouts and a 50 KB size limit on the JWKS response.

Error responses:
- No token → `401`, `WWW-Authenticate: Bearer`.
- Bad token → `401`, `WWW-Authenticate: Bearer error="invalid_token"` and **nothing else**. Spring's default would add the reason (`Jwt expired at …`, `no matching key(s) found`), telling an attacker which check a forged token failed. The reason is logged server-side; the token never is.
- Valid token, wrong scope → `403`, `error="insufficient_scope"`.
- Tokens are only read from the `Authorization` header, never the query string (where they'd end up in access logs).
