# AI usage log

How AI assistants were used to build this project: the prompts, what was generated,
and what was reviewed or changed by hand.

## Step 0 – Project setup

**Tool:** Claude Code

**Prompts (summary):**
- Shared the challenge brief and asked for a step-by-step implementation plan in Java / Spring Boot.
- Asked whether to use Java 8 (used at my current job) or a newer version.
- Asked which libraries to use for safe token generation and how to avoid common attacks and data leaks.
- Asked to scaffold the project.

**Decisions:**
- Java 21 + Spring Boot 4.1 instead of Java 8: Java 8 would force Spring Boot 2.7, which is out of open-source support.
- Hand-written token endpoint on top of Spring Security's `JwtEncoder` instead of the full Spring Authorization Server, to keep the scope to what the brief asks for and keep every line explainable.
- RS256 (asymmetric): the resource server only ever holds public keys.
- Key rotation via a JWK Set with `kid`s; the resource server refetches the set when it sees an unknown `kid`.

**Reviewed / changed by hand:**
- _To fill in._

## Step 1 – Signing keys

**Tool:** Claude Code

**Prompt (summary):** "Start Step 1": implement the auth server's signing keys.

**Generated:**
- `RsaKeyFactory`: RSA 2048 key pairs from the JDK `KeyPairGenerator` + `SecureRandom`, wrapped as JWKs with `kid` = RFC 7638 thumbprint, `use=sig`, `alg=RS256`.
- `SigningKeyManager`: active key + retired keys in an immutable `KeyRing` behind an `AtomicReference`.
- `SigningKeyConfig`: wires a `NimbusJwtEncoder` whose key source only offers the active key.
- `SigningKeyProperties`: validated `@Min(2048)` key size.
- Tests for key properties, no private fields in the published set, signatures verifying with the public key, and startup failing on a weak key size.

**Design change from the initial plan:** the plan had two pre-generated keys (`key-1` active, `key-2` next). Instead, rotation (step 5) will create a brand-new key on demand. That way the resource server really has to handle a `kid` it has never seen, which is what the brief asks to demonstrate.

**Fixed after the first test run (bugs in the generated tests):**
- Properties passed with `SpringApplicationBuilder.properties()` are only defaults and were overridden by `application.yml`; switched to command-line args.
- The `alg` header is an enum (`SignatureAlgorithm`), not a string.
- A string check for `d=` also matched `kid=`; replaced it with a check on the serialized JSON keys.

**Reviewed / changed by hand:**
- _To fill in._

## Step 2 – Token endpoint

**Prompt (summary):** "push after every step and keep going until the end".

**Generated:** `TokenService` (RFC 9068 claims, `typ: at+jwt`), `TokenController` (`POST /oauth2/token`, RFC 6749 response, `no-store`), `TokenRequest` (subject pattern), `OAuthErrorHandler` (generic `invalid_request`), `ClientProperties` + `SecurityConfig` (HTTP Basic clients with BCrypt secrets, roles `CLIENT`/`ADMIN`, deny by default, stateless). Tests for claims, client authentication, bad subjects (CR/LF, markup, too long, malformed JSON) and the startup check on plain-text secrets.

**Decisions:**
- Added client authentication although the brief doesn't require it: a token endpoint that anyone can call mints tokens for any subject.
- `typ: at+jwt` so the resource server can reject JWTs that aren't access tokens.

**Fixed after the first test run (bugs in the generated tests):**
- A `not(containsString("script"))` check also matched the word "description".
- `JwtValidators.createDefaultWithValidators()` rejects an empty list.
- Spring Security 7's default `NimbusJwtDecoder` validator requires `typ: JWT` and rejected our `at+jwt` tokens. The test now validates with `JwtValidators.createAtJwtValidator()`, which the resource server will use as well.
- The startup check test ran without a web server, so the security config couldn't load.

**Reviewed / changed by hand:**
- **Token request format (my change).** Reviewing the generated endpoint, I noticed it only accepted a JSON body.
  RFC 6749 §3.2 says clients send token requests as `application/x-www-form-urlencoded`, so I had Claude Code switch
  it to that standard format: `POST /oauth2/token` now takes `subject=Demo` as a form, still accepts the JSON body for convenience, and
  answers `415` to anything else. Both go through the same `TokenRequest` validation and the same generic
  `invalid_request` error.
  - Tests added: a form request gets a valid token; bad form subjects (empty, blank, CR/LF, markup, too long,
    sent twice) get the same 400; another content type gets 415.
  - The new test first failed for the same reason as the original one above: it decoded the token with the default
    validator, which expects `typ: JWT`. Fixed by using `createAtJwtValidator()`, like the existing test.
  - `demo.sh` and the README examples now use the form format.

## Step 3 – JWKS endpoint

**Generated:** `JwksController` (`GET /.well-known/jwks.json`, public, `application/jwk-set+json`), security rule allowing only `GET` on it, tests for its content, missing private fields and read-only access. Passed on the first run.

**Decision:** skipped the RFC 8414 metadata endpoint; the resource server is configured with the JWKS URL and issuer directly.

## Step 4 – Resource server

**Generated:** `JwtValidationProperties`, `JwtDecoderConfig` (Nimbus `JWKSourceBuilder` with cache, rate limit, timeouts, size limit; `NimbusJwtDecoder` pinned to RS256; `createAtJwtValidator()` with issuer, audience and 30 s skew), `OpaqueBearerTokenEntryPoint`, `SecurityConfig` (deny by default, `SCOPE_hello.read`), `HelloController`. Test helpers: `JwksTestServer` (JDK `HttpServer`, no extra dependency) and `TestTokens` (Nimbus token builder for valid and malicious tokens).

**Checked in the library source before writing it:**
- `NimbusJwtDecoder.withJwkSource()` doesn't verify `typ`, so `at+jwt` must be enforced by a validator.
- Spring's `withJwkSetUri()` refetches on an unknown `kid` without rate limiting, so I used Nimbus `JWKSourceBuilder` directly to get caching *and* a rate limit.

**Fixed after the first test run:** a test expected no `error_description` on a 403. Spring's `insufficient_scope` description is a fixed sentence that reveals nothing, so the test now checks the error code instead.

## Step 5 – Key rotation

**Generated:** `SigningKeyManager.rotate()` (synchronized; readers stay lock-free), `KeyRotation`, `retired-keys-to-keep` setting, `KeyRotationController` (`POST /admin/keys/rotate`, ADMIN only, audit log). Tests: manager retention rules, admin-only access, tokens before and after rotation both verifying against the JWKS, and on the resource server the full rotation sequence with an exact count of JWKS fetches.

**Verified in the library source (step 4 claim):** Spring's `NimbusJwtDecoder.withJwkSetUri()` builds its key source with `JWKSourceBuilder...rateLimited(false)`. That confirms why the resource server builds its own `JWKSourceBuilder` with a rate limit.

**Fixed after the first test run:** `JwtValidators.createAtJwtValidator().build()` refuses to build without an issuer check ("iss must be validated"). Good default; the test now sets issuer and audience.

## Step 6 – Security tests

**Generated:** `AttackTokensTest` (21 cases: `alg: none`, HS256 algorithm confusion, untrusted key, trusted `kid` with untrusted key, `jku` injection with a check that the attacker's JWKS is never fetched, embedded `jwk`, tampered payload, RS512, expiry/nbf/skew, issuer, audience, required claims, `typ`, token never logged) and `JwksRefetchRateLimitTest` (flood of unknown `kid`s).

**Real bug found by these tests (in the step 4 code):** with the rate limit reached, an unknown `kid` made Nimbus throw `RateLimitReachedException`; Spring maps that to `AuthenticationServiceException`, i.e. a **500**. Fixed with a small `JWKSource` wrapper that treats it as "no matching key" → 401.

**Fixed in the generated test:** the "expired but within clock skew" token had `exp` before `iat`, which Spring rightly rejects ("expiresAt must be after issuedAt").

## Step 7 – End-to-end demo, Postman, README

**Generated:** `scripts/demo.sh` (curl + jq: token → `/hello` → rotate → new token → old and new tokens → second rotation → removed key refused; exits non-zero on any unexpected status), the Postman collection (11 requests with test scripts, tokens passed through collection variables), and the final README (quick start, sequence diagram, endpoints, design notes, production gaps).

**Verified live, not just in tests:** both jars started on spare ports (9000 and 8081 were taken by other apps on my machine) and `demo.sh` passed end to end, twice. Checked the server logs: rotations audit-logged with the admin name, rejections logged with a reason, **no token anywhere in the logs**. Also checked that the README's `./mvnw -pl auth-server spring-boot:run` works from the root.

**Corrected a wrong claim in my own docs:** I had written that the resource server refetches keys "at most once per 10 s". The live run contradicted it (two fetches about 1 s apart both went through). The bytecode of Nimbus's `RateLimitedJWKSetSource` showed it allows **two** fetches per window. Fixed the README, the property javadoc and the demo script.

**Not verified:** the Postman collection was generated and checked as valid JSON, but not run inside Postman. `demo.sh` covers the same flow.

**Reviewed / changed by hand:**
- _To fill in._
