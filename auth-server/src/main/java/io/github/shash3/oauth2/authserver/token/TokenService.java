package io.github.shash3.oauth2.authserver.token;

import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Builds and signs access tokens in the RFC 9068 "JWT access token" format.
 *
 * <p>The {@code typ: at+jwt} header marks the JWT as an access token, so a resource
 * server can refuse other kinds of JWT (an OpenID Connect ID token, for example)
 * that happen to be signed by the same keys.
 */
@Service
public class TokenService {

    static final String ACCESS_TOKEN_TYPE = "at+jwt";

    private final JwtEncoder jwtEncoder;
    private final TokenProperties properties;
    private final Clock clock;

    public TokenService(JwtEncoder jwtEncoder, TokenProperties properties, Clock clock) {
        this.jwtEncoder = jwtEncoder;
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * @param subject  who the token is about ({@code sub}); already validated by the caller
     * @param clientId the authenticated client asking for it ({@code client_id})
     */
    public IssuedToken issue(String subject, String clientId) {
        Instant now = clock.instant();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .subject(subject)
                .audience(List.of(properties.audience()))
                .issuedAt(now)
                .notBefore(now)
                .expiresAt(now.plus(properties.ttl()))
                // Unique id (random UUID from SecureRandom): enables replay detection or revocation lists.
                .id(UUID.randomUUID().toString())
                .claim("client_id", clientId)
                .claim("scope", properties.scope())
                .build();

        // The kid header is added by the encoder from the active key.
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).type(ACCESS_TOKEN_TYPE).build();

        String token = jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new IssuedToken(token, properties.ttl().toSeconds(), properties.scope());
    }
}
