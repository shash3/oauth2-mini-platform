package io.github.shash3.oauth2.authserver.config;

import io.github.shash3.oauth2.authserver.AuthServerApplication;
import io.github.shash3.oauth2.authserver.keys.SigningKeyManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
class SigningKeyConfigTest {

    @Autowired
    JwtEncoder jwtEncoder;

    @Autowired
    SigningKeyManager keyManager;

    @Test
    void signsWithTheActiveKeyAndAdvertisesItsKeyId() throws Exception {
        Jwt jwt = encode("Demo");

        assertThat(jwt.getHeaders().get("alg")).hasToString("RS256");
        assertThat(jwt.getHeaders()).containsEntry("kid", keyManager.activeKey().getKeyID());
    }

    @Test
    void signatureVerifiesWithThePublishedPublicKey() throws Exception {
        Jwt jwt = encode("Demo");

        var decoder = NimbusJwtDecoder
                .withPublicKey(keyManager.publicJwkSet().getKeys().getFirst().toRSAKey().toRSAPublicKey())
                .build();

        assertThat(decoder.decode(jwt.getTokenValue()).getSubject()).isEqualTo("Demo");
    }

    @Test
    void refusesToStartWithAWeakKeySize() {
        // Command-line args, because they override application.yml (plain defaults would not).
        assertThatThrownBy(() -> new SpringApplicationBuilder(AuthServerApplication.class)
                .web(WebApplicationType.NONE)
                .run("--auth.signing-keys.rsa-key-size=1024")
                .close())
                .hasStackTraceContaining("auth.signing-keys")
                .hasStackTraceContaining("rsaKeySize");
    }

    private Jwt encode(String subject) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .subject(subject)
                .issuedAt(now)
                .expiresAt(now.plus(5, ChronoUnit.MINUTES))
                .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claims));
    }
}
