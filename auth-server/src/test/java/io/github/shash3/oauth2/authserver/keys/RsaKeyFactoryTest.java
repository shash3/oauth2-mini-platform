package io.github.shash3.oauth2.authserver.keys;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class RsaKeyFactoryTest {

    private static final Instant NOW = Instant.parse("2026-12-13T10:00:00Z");
    private final RsaKeyFactory factory =
            new RsaKeyFactory(2048, new SecureRandom(), Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void generatesA2048BitRsaKeyRestrictedToRs256Signing() throws Exception {
        RSAKey key = factory.generate();

        assertThat(key.size()).isEqualTo(2048);
        assertThat(key.isPrivate()).isTrue();
        assertThat(key.getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
        assertThat(key.getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(key.getIssueTime().toInstant()).isEqualTo(NOW);
    }

    @Test
    void keyIdIsTheRfc7638ThumbprintOfThePublicKey() throws Exception {
        RSAKey key = factory.generate();

        assertThat(key.getKeyID()).isEqualTo(key.computeThumbprint().toString());
    }

    @Test
    void everyKeyIsDifferent() {
        RSAKey first = factory.generate();
        RSAKey second = factory.generate();

        assertThat(first.getKeyID()).isNotEqualTo(second.getKeyID());
        assertThat(first.getModulus()).isNotEqualTo(second.getModulus());
    }

    @Test
    void refusesKeysSmallerThan2048Bits() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new RsaKeyFactory(1024, new SecureRandom(), Clock.systemUTC()))
                .withMessageContaining("at least 2048 bits");
    }
}
