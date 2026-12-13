package io.github.shash3.oauth2.authserver.keys;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.util.Date;

/**
 * Creates new RSA signing keys with the JDK's own crypto provider (JCA).
 *
 * <p>Each key is wrapped as a JSON Web Key (JWK) that carries:
 * <ul>
 *   <li>{@code kid}: the key's RFC 7638 thumbprint, a hash of the public key. It is unique per
 *       key and cannot be chosen by anyone, so two keys can never share an id.</li>
 *   <li>{@code use=sig} and {@code alg=RS256}: the key may only be used to sign with RS256.</li>
 *   <li>{@code iat}: when the key was created, useful when reasoning about rotation.</li>
 * </ul>
 */
public class RsaKeyFactory {

    private final int keySize;
    private final SecureRandom secureRandom;
    private final Clock clock;

    public RsaKeyFactory(int keySize, SecureRandom secureRandom, Clock clock) {
        if (keySize < 2048) {
            throw new IllegalArgumentException("RSA keys must be at least 2048 bits, got " + keySize);
        }
        this.keySize = keySize;
        this.secureRandom = secureRandom;
        this.clock = clock;
    }

    public RSAKey generate() {
        KeyPair keyPair = generateKeyPair();
        try {
            return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey((RSAPrivateKey) keyPair.getPrivate())
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .issueTime(Date.from(clock.instant()))
                    .keyIDFromThumbprint()
                    .build();
        } catch (JOSEException e) {
            throw new IllegalStateException("Could not compute the key thumbprint", e);
        }
    }

    private KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(keySize, secureRandom);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            // Every Java platform must support RSA, so this means a broken JDK.
            throw new IllegalStateException("RSA is not available in this JDK", e);
        }
    }
}
