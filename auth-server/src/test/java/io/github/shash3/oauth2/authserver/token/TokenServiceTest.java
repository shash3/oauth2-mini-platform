package io.github.shash3.oauth2.authserver.token;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.github.shash3.oauth2.authserver.keys.RsaKeyFactory;
import io.github.shash3.oauth2.authserver.keys.SigningKeyManager;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class TokenServiceTest {

    private static final Instant NOW = Instant.now();
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    private final SigningKeyManager keyManager =
            new SigningKeyManager(new RsaKeyFactory(2048, new SecureRandom(), clock), 1);
    private final JWKSource<SecurityContext> keySource =
            (selector, context) -> selector.select(new JWKSet(keyManager.activeKey()));
    private final TokenService service = new TokenService(
            new NimbusJwtEncoder(keySource),
            new TokenProperties("http://issuer.test", "hello-api", Duration.ofMinutes(5), "hello.read"),
            clock);

    @Test
    void issuesAnRfc9068AccessTokenWithAllExpectedClaims() throws Exception {
        IssuedToken issued = service.issue("Demo", "demo-client");
        Jwt jwt = decode(issued.value());

        assertThat(jwt.getHeaders()).containsEntry("typ", "at+jwt")
                .containsEntry("kid", keyManager.activeKey().getKeyID());
        assertThat(jwt.getHeaders().get("alg")).hasToString("RS256");

        assertThat(jwt.getIssuer()).hasToString("http://issuer.test");
        assertThat(jwt.getSubject()).isEqualTo("Demo");
        assertThat(jwt.getAudience()).containsExactly("hello-api");
        assertThat(jwt.getClaimAsString("client_id")).isEqualTo("demo-client");
        assertThat(jwt.getClaimAsString("scope")).isEqualTo("hello.read");
        assertThat(jwt.getId()).isNotBlank();

        Instant now = NOW.truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        assertThat(jwt.getIssuedAt()).isEqualTo(now);
        assertThat(jwt.getNotBefore()).isEqualTo(now);
        assertThat(jwt.getExpiresAt()).isEqualTo(now.plus(Duration.ofMinutes(5)));

        assertThat(issued.expiresInSeconds()).isEqualTo(300);
        assertThat(issued.scope()).isEqualTo("hello.read");
    }

    @Test
    void everyTokenGetsItsOwnId() throws Exception {
        String first = decode(service.issue("Demo", "demo-client").value()).getId();
        String second = decode(service.issue("Demo", "demo-client").value()).getId();

        assertThat(first).isNotEqualTo(second);
    }

    private Jwt decode(String token) throws Exception {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey(keyManager.activeKey().toRSAPublicKey())
                .build();
        // Only check the signature here; claim checks are explicit in the tests.
        decoder.setJwtValidator(jwt -> OAuth2TokenValidatorResult.success());
        return decoder.decode(token);
    }
}
