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
- [ ] Step 1 – Signing keys (auth server)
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
