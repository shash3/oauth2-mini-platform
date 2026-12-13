package io.github.shash3.oauth2.authserver.keys;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Holds the auth server's signing keys.
 *
 * <ul>
 *   <li>The <b>active</b> key signs every new token.</li>
 *   <li><b>Retired</b> keys no longer sign, but stay published so tokens they signed
 *       keep validating until they expire.</li>
 * </ul>
 *
 * <p>The state is one immutable {@link KeyRing} swapped atomically, so readers (every token
 * request, every JWKS request) never lock and never see a half-updated set of keys.
 * {@link #rotate()} is {@code synchronized}: rotations are rare admin actions, and this
 * keeps two concurrent rotations from losing a key.
 *
 * <p>Keys live only in memory and are regenerated on restart, which invalidates every
 * token issued before. Acceptable for this demo; production would load them from a
 * keystore, a KMS or an HSM.
 */
public class SigningKeyManager {

    private final RsaKeyFactory keyFactory;
    private final int retiredKeysToKeep;
    private final AtomicReference<KeyRing> keyRing;

    public SigningKeyManager(RsaKeyFactory keyFactory, int retiredKeysToKeep) {
        if (retiredKeysToKeep < 0) {
            throw new IllegalArgumentException("retiredKeysToKeep must be >= 0");
        }
        this.keyFactory = keyFactory;
        this.retiredKeysToKeep = retiredKeysToKeep;
        this.keyRing = new AtomicReference<>(new KeyRing(keyFactory.generate(), List.of()));
    }

    /** The key that signs new tokens, including its private part. Never expose it. */
    public RSAKey activeKey() {
        return keyRing.get().active();
    }

    /**
     * Every key a resource server should trust (active first, then retired, newest first),
     * with the private parts removed. This is what the JWKS endpoint publishes.
     */
    public JWKSet publicJwkSet() {
        KeyRing ring = keyRing.get();
        List<JWK> keys = new ArrayList<>();
        keys.add(ring.active());
        keys.addAll(ring.retired());
        return new JWKSet(keys).toPublicJWKSet();
    }

    /**
     * Generates a new key and makes it the active one. The previous active key is retired,
     * and the oldest retired keys beyond {@code retiredKeysToKeep} stop being published.
     */
    public synchronized KeyRotation rotate() {
        KeyRing current = keyRing.get();
        RSAKey newKey = keyFactory.generate();

        List<RSAKey> candidates = new ArrayList<>();
        candidates.add(current.active());
        candidates.addAll(current.retired());
        List<RSAKey> kept = candidates.subList(0, Math.min(retiredKeysToKeep, candidates.size()));
        List<RSAKey> removed = candidates.subList(kept.size(), candidates.size());

        keyRing.set(new KeyRing(newKey, kept));
        return new KeyRotation(current.active().getKeyID(), newKey.getKeyID(), ids(kept), ids(removed));
    }

    private static List<String> ids(List<RSAKey> keys) {
        return keys.stream().map(JWK::getKeyID).toList();
    }

    record KeyRing(RSAKey active, List<RSAKey> retired) {
        KeyRing {
            retired = List.copyOf(retired);
        }
    }
}
