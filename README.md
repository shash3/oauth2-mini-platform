# oauth2-mini-platform

A minimal OAuth 2.0 platform in **Java 21 / Spring Boot 4.1 / Spring Security 7**, made of two REST APIs:

| Module | Default port | Role |
|---|---|---|
| `auth-server` | 9000 | Issues signed JWT access tokens (RS256, RFC 9068) to authenticated clients and publishes its public keys as a JWK Set |
| `resource-server` | 8081 | Exposes a protected `GET /hello` and validates every bearer token against the auth server's JWK Set |

The resource server also accepts tokens signed with a **brand-new key** after a (simulated) key rotation, without a restart or a config change.

```mermaid
sequenceDiagram
    participant C as Client (Postman / curl)
    participant AS as auth-server :9000
    participant RS as resource-server :8081
    C->>AS: POST /oauth2/token (HTTP Basic client auth) {"subject":"Demo"}
    AS-->>C: access_token (JWT, header kid=K1)
    C->>RS: GET /hello (Authorization: Bearer ...)
    RS->>AS: GET /.well-known/jwks.json (first time, then cached)
    RS-->>C: 200 {"message":"Hello, Demo!"}
    Note over AS: admin: POST /admin/keys/rotate → new key K2, K1 retired but still published
    C->>AS: POST /oauth2/token
    AS-->>C: access_token (kid=K2)
    C->>RS: GET /hello (token signed with K2)
    RS->>AS: unknown kid K2 → refetch JWKS (rate-limited)
    RS-->>C: 200
```

## Quick start

Requirements: **JDK 21+**. No Maven install needed: `./mvnw` downloads Maven 3.9 on first use. `curl` and `jq` for the demo script.

```bash
./mvnw verify                                    # build + all tests
./mvnw -pl auth-server spring-boot:run           # terminal 1
./mvnw -pl resource-server spring-boot:run       # terminal 2
scripts/demo.sh                                  # terminal 3: the whole flow, end to end
```

Ports and URLs come from environment variables, e.g. if 9000/8081 are taken:

```bash
SERVER_PORT=9001 AUTH_ISSUER=http://localhost:9001 ./mvnw -pl auth-server spring-boot:run
SERVER_PORT=8082 AUTH_SERVER_URL=http://localhost:9001 AUTH_ISSUER=http://localhost:9001 ./mvnw -pl resource-server spring-boot:run
AUTH_URL=http://localhost:9001 RS_URL=http://localhost:8082 scripts/demo.sh
```

`AUTH_ISSUER` must be the same on both servers: the auth server writes it into `iss` and the resource server requires it.

### Postman

Import [`postman/oauth2-mini-platform.postman_collection.json`](postman/oauth2-mini-platform.postman_collection.json) and run it in order (the Collection Runner works). Every request has test scripts, and tokens are passed between requests through collection variables. Change `authUrl` / `rsUrl` in the collection variables if you use other ports.

### Demo credentials

Local demo only. The config stores **BCrypt hashes**, never these plain-text values; override them with environment variables (e.g. `AUTH_SECURITY_CLIENTS_0_SECRET`) for anything else.

| Client id | Secret | Role | Can |
|---|---|---|---|
| `demo-client` | `demo-secret` | `CLIENT` | request access tokens |
| `admin` | `admin-secret` | `ADMIN` | rotate signing keys |

## Endpoints

| Server | Method & path | Auth | Purpose |
|---|---|---|---|
| auth | `POST /oauth2/token` | HTTP Basic, role `CLIENT` | Form `subject=Demo` (standard) or JSON `{"subject":"Demo"}` → `{"access_token","token_type":"Bearer","expires_in":300,"scope":"hello.read"}` |
| auth | `GET /.well-known/jwks.json` | public | Public signing keys (JWK Set) |
| auth | `POST /admin/keys/rotate` | HTTP Basic, role `ADMIN` | New active key; previous one retired but still published |
| resource | `GET /hello` | Bearer token with scope `hello.read` | `{"message":"Hello, <sub>!"}` |

Everything else is denied on both servers.

```bash
TOKEN=$(curl -s -u demo-client:demo-secret -d subject=Demo \
  http://localhost:9000/oauth2/token | jq -r .access_token)
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8081/hello        # {"message":"Hello, Demo!"}
curl -s -X POST -u admin:admin-secret http://localhost:9000/admin/keys/rotate | jq
```

## Project layout

```
auth-server/
  keys/      RsaKeyFactory, SigningKeyManager (active + retired keys), KeyRotation
  token/     TokenController, TokenService (RFC 9068 claims), request/response records
  jwks/      JwksController
  admin/     KeyRotationController
  security/  SecurityConfig (HTTP Basic clients, deny by default), ClientProperties
resource-server/
  security/  JwtDecoderConfig (key fetching + validation), SecurityConfig, OpaqueBearerTokenEntryPoint
  hello/     HelloController
  test/…/security/AttackTokensTest, KeyRotationTest, JwksRefetchRateLimitTest
scripts/demo.sh                 end-to-end demo / smoke test
postman/                        Postman collection
PROMPTS.md                      how AI was used: prompts, decisions, what was fixed
```

## Tech choices

- **Spring Security's `NimbusJwtEncoder` / `NimbusJwtDecoder`** (Nimbus JOSE+JWT underneath): no hand-written crypto or JWT parsing.
- **RS256** (asymmetric): the resource server only ever holds public keys and can't mint tokens.
- **JDK `KeyPairGenerator` + `SecureRandom`** for keys.
- **No Spring Authorization Server:** its clients, consent, grant types and OIDC are far more than the brief asks; a small token endpoint on top of `JwtEncoder` keeps every line explainable.
- **Java 21 / Boot 4.1:** Java 8 would force Spring Boot 2.7, which is out of open-source support, a poor fit for a security project.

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

- `POST /oauth2/token` with a form body `subject=...` (`application/x-www-form-urlencoded`, the format RFC 6749 §3.2 specifies for token requests). A JSON body `{"subject": "..."}` is also accepted; any other content type gets `415`. Both formats go through the same validation. The caller is an **OAuth client authenticated with HTTP Basic**; without that, anyone could mint a token for any subject.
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
- Fetches are **rate-limited**: Nimbus allows at most **two fetches per 10 s window** (the one that opens the window plus one more), so a flood of tokens with made-up `kid`s can't be turned into a flood of requests to the auth server.
- 2 s timeouts and a 50 KB size limit on the JWKS response.

Error responses:
- No token → `401`, `WWW-Authenticate: Bearer`.
- Bad token → `401`, `WWW-Authenticate: Bearer error="invalid_token"` and **nothing else**. Spring's default would add the reason (`Jwt expired at …`, `no matching key(s) found`), telling an attacker which check a forged token failed. The reason is logged server-side; the token never is.
- Valid token, wrong scope → `403`, `error="insufficient_scope"`.
- Tokens are only read from the `Authorization` header, never the query string (where they'd end up in access logs).

### Key rotation (step 5)

The brief asks for the resource server to verify tokens signed with a new key, **without** building full rotation into the auth server. So rotation is a manual admin action, not a scheduler:

1. `POST /admin/keys/rotate` (role `ADMIN` only; the `CLIENT` role gets 403) generates a brand-new key and makes it active.
2. The previous key is **retired**: it no longer signs, but stays in the JWKS so tokens it signed keep validating until they expire. `auth.signing-keys.retired-keys-to-keep` (default 1) sets how many stay; `0` drops them at once, which is what you'd do after a key compromise.
3. The rotation is logged with the admin's name and the key ids (audit trail; no key material).
4. On the resource server, the first token with the new `kid` misses the cache and triggers **one** JWKS refetch. After that the key is cached.

`KeyRotationTest` (resource server) walks the whole sequence against a stand-in JWKS and counts the fetches:
- old key only → new-key token refused
- new key published → accepted after exactly one refetch, old tokens still accepted
- old key removed → old tokens refused once the cache refreshes

**Why a new key on demand instead of pre-publishing the next one?** Pre-publishing the next key (so resource servers already have it cached) is the smoother production practice. Here a fresh key is generated on purpose, so the resource server really has to handle a `kid` it has never seen, which is what the brief asks to demonstrate.

**Cache trade-off:** a removed key stays trusted by the resource server until its cache refreshes (at most `jwks-cache-ttl`, 5 min, or sooner when an unknown `kid` forces a refetch). Lower TTL = faster revocation of a compromised key, more calls to the auth server.

### Security tests (step 6)

`AttackTokensTest` sends forged and invalid tokens to `/hello`. Every one must get the **same** bare `401 Bearer error="invalid_token"`:

| Attack | Why it fails |
|---|---|
| `alg: none` (unsigned) | only RS256 is accepted |
| HS256 signed with the public RSA key as HMAC secret (algorithm confusion) | algorithm pinned to RS256, never read from the token |
| Signed by an attacker's key | key not in the trusted JWKS |
| Attacker's key claiming the trusted `kid` | signature doesn't verify with the real key |
| `jku` header pointing to the attacker's JWKS | header ignored; the test checks the attacker's server is **never called** |
| Attacker's key embedded in a `jwk` header | header ignored |
| Payload changed (`sub: admin`), original signature kept | signature no longer matches |
| Right key, but RS512 | only RS256 is accepted |
| Expired / not yet valid (beyond 30 s skew) | timestamp checks |
| Other issuer / other audience | `iss` / `aud` checks |
| Missing `exp`, `sub`, `jti` or `client_id` | RFC 9068 required claims |
| `typ: JWT` (e.g. an ID token) or no `typ` | must be `at+jwt` |

Also tested: a token expired 10 s ago is still accepted (within skew), and a rejected token **never appears in the logs**.

`JwksRefetchRateLimitTest`: 50 tokens with made-up `kid`s cause **at most one** extra JWKS fetch, all get 401, and valid tokens keep working.

**A real bug these tests caught:** when the refetch rate limit was hit, Nimbus threw `RateLimitReachedException`, which Spring treats as a server failure, so the flood of forged tokens got **500** instead of 401. `JwtDecoderConfig.rateLimitMeansNoMatchingKey` now turns it into "no matching key" → 401.

Auth-server side (step 2 tests): no/wrong/unknown client credentials, admin can't get tokens, client can't rotate keys, invalid subjects (CR/LF, markup, too long, malformed JSON), plain-text secrets refused at startup, no private key fields in the JWKS.

## Not production-ready: what would change

| Area | Here | Production |
|---|---|---|
| Transport | plain HTTP | TLS everywhere: HTTP Basic and bearer tokens are only as safe as the connection |
| Signing keys | in memory, lost on restart (earlier tokens become invalid) | keystore, KMS or HSM; private keys never in app memory if possible |
| Rotation | manual admin call | scheduled; next key pre-published before it starts signing |
| Revocation | none: a token is valid until `exp` (5 min) | short TTL plus a `jti` deny-list or token introspection (RFC 7662) |
| Token endpoint abuse | no rate limit or lockout | rate limiting (Bucket4j or a gateway), alerting on failed client auth |
| Client registry | two clients in `application.yml` | a real client store; standard `client_credentials` grant (RFC 6749 §4.4) |
| Audit | rotation logged at INFO | structured, tamper-evident audit log |
