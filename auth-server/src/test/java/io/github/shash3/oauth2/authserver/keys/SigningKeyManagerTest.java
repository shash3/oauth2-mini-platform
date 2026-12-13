package io.github.shash3.oauth2.authserver.keys;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class SigningKeyManagerTest {

    private final RsaKeyFactory keyFactory = new RsaKeyFactory(2048, new SecureRandom(), Clock.systemUTC());
    private final SigningKeyManager manager = new SigningKeyManager(keyFactory, 1);

    @Test
    void startsWithOneActiveKeyThatHoldsItsPrivatePart() {
        assertThat(manager.activeKey()).isNotNull();
        assertThat(manager.activeKey().isPrivate()).isTrue();
    }

    @Test
    void publishesTheActiveKeyById() {
        assertThat(publishedIds(manager)).containsExactly(manager.activeKey().getKeyID());
    }

    @Test
    void publishedKeysNeverContainPrivateKeyMaterial() {
        manager.rotate();
        JWKSet published = manager.publicJwkSet();

        assertThat(published.getKeys()).hasSize(2)
                .allSatisfy(key -> assertThat(key.isPrivate()).isFalse());

        // Check the JSON itself: these are the private RSA parameters (RFC 7518, section 6.3.2).
        String json = JSONObjectUtils.toJSONString(published.toJSONObject(false));
        assertThat(json).doesNotContain("\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\"");
        assertThat(published.getKeys().getFirst().toJSONObject())
                .containsKeys("kty", "kid", "use", "alg", "n", "e")
                .doesNotContainKeys("d", "p", "q", "dp", "dq", "qi");
    }

    @Test
    void rotationActivatesANewKeyAndKeepsThePreviousOnePublished() {
        String first = manager.activeKey().getKeyID();

        KeyRotation rotation = manager.rotate();

        assertThat(rotation.previousKid()).isEqualTo(first);
        assertThat(rotation.activeKid()).isNotEqualTo(first).isEqualTo(manager.activeKey().getKeyID());
        assertThat(rotation.retiredKids()).containsExactly(first);
        assertThat(rotation.removedKids()).isEmpty();
        assertThat(publishedIds(manager)).containsExactly(rotation.activeKid(), first);
    }

    @Test
    void keysOlderThanTheRetentionLimitStopBeingPublished() {
        String first = manager.activeKey().getKeyID();
        String second = manager.rotate().activeKid();

        KeyRotation rotation = manager.rotate();

        assertThat(rotation.retiredKids()).containsExactly(second);
        assertThat(rotation.removedKids()).containsExactly(first);
        assertThat(publishedIds(manager)).containsExactly(rotation.activeKid(), second);
    }

    @Test
    void withNoRetentionTheOldKeyIsDroppedImmediately() {
        SigningKeyManager noRetention = new SigningKeyManager(keyFactory, 0);
        String first = noRetention.activeKey().getKeyID();

        KeyRotation rotation = noRetention.rotate();

        assertThat(rotation.removedKids()).containsExactly(first);
        assertThat(publishedIds(noRetention)).containsExactly(rotation.activeKid());
    }

    @Test
    void refusesANegativeRetention() {
        assertThatIllegalArgumentException().isThrownBy(() -> new SigningKeyManager(keyFactory, -1));
    }

    private static java.util.List<String> publishedIds(SigningKeyManager manager) {
        return manager.publicJwkSet().getKeys().stream().map(JWK::getKeyID).toList();
    }
}
