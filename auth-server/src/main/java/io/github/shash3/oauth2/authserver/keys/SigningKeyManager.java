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
 *       keep validating until they expire (step 5, key rotation).</li>
 * </ul>
 *
 * <p>The state is one immutable {@link KeyRing} swapped atomically, so a request
 * never sees a half-updated set of keys, without any locking.
 *
 * <p>Keys live only in memory and are regenerated on restart, which invalidates
 * every token issued before. Acceptable for this demo; production would load them
 * from a keystore, a KMS or an HSM.
 */
public class SigningKeyManager {

    private final AtomicReference<KeyRing> keyRing;

    public SigningKeyManager(RsaKeyFactory keyFactory) {
        this.keyRing = new AtomicReference<>(new KeyRing(keyFactory.generate(), List.of()));
    }

    /** The key that signs new tokens, including its private part. Never expose it. */
    public RSAKey activeKey() {
        return keyRing.get().active();
    }

    /**
     * Every key a resource server should trust (active first, then retired),
     * with the private parts removed. This is what the JWKS endpoint publishes.
     */
    public JWKSet publicJwkSet() {
        KeyRing ring = keyRing.get();
        List<JWK> keys = new ArrayList<>();
        keys.add(ring.active());
        keys.addAll(ring.retired());
        return new JWKSet(keys).toPublicJWKSet();
    }

    record KeyRing(RSAKey active, List<RSAKey> retired) {
        KeyRing {
            retired = List.copyOf(retired);
        }
    }
}
