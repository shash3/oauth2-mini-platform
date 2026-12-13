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

## Status

- [x] Step 0 – Project setup
- [x] Step 1 – Signing keys (auth server)
- [ ] Step 2 – Token endpoint
- [ ] Step 3 – JWKS endpoint
- [ ] Step 4 – Resource server validation and `/hello`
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
