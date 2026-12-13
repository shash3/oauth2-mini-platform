package io.github.shash3.oauth2.authserver.keys;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;

import static org.assertj.core.api.Assertions.assertThat;

class SigningKeyManagerTest {

    private final SigningKeyManager manager =
            new SigningKeyManager(new RsaKeyFactory(2048, new SecureRandom(), Clock.systemUTC()));

    @Test
    void startsWithOneActiveKeyThatHoldsItsPrivatePart() {
        assertThat(manager.activeKey()).isNotNull();
        assertThat(manager.activeKey().isPrivate()).isTrue();
    }

    @Test
    void publishesTheActiveKeyById() {
        JWKSet published = manager.publicJwkSet();

        assertThat(published.getKeys()).extracting(JWK::getKeyID)
                .containsExactly(manager.activeKey().getKeyID());
    }

    @Test
    void publishedKeysNeverContainPrivateKeyMaterial() {
        JWKSet published = manager.publicJwkSet();

        assertThat(published.getKeys()).allSatisfy(key -> assertThat(key.isPrivate()).isFalse());

        // Check the JSON itself: these are the private RSA parameters (RFC 7518, section 6.3.2).
        String json = JSONObjectUtils.toJSONString(published.toJSONObject(false));
        assertThat(json).doesNotContain("\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\"");
        assertThat(published.getKeys().getFirst().toJSONObject())
                .containsKeys("kty", "kid", "use", "alg", "n", "e")
                .doesNotContainKeys("d", "p", "q", "dp", "dq", "qi");
    }
}
