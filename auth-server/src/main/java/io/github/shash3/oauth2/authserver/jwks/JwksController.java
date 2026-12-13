package io.github.shash3.oauth2.authserver.jwks;

import io.github.shash3.oauth2.authserver.keys.SigningKeyManager;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Publishes the public signing keys as a JWK Set (RFC 7517).
 *
 * <p>Resource servers fetch this to verify token signatures. It is public on purpose:
 * it only ever contains public keys ({@link SigningKeyManager#publicJwkSet()}).
 */
@RestController
public class JwksController {

    static final String JWK_SET_MEDIA_TYPE = "application/jwk-set+json";

    private final SigningKeyManager keyManager;

    public JwksController(SigningKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    @GetMapping(path = "/.well-known/jwks.json", produces = {JWK_SET_MEDIA_TYPE, MediaType.APPLICATION_JSON_VALUE})
    public Map<String, Object> jwks() {
        return keyManager.publicJwkSet().toJSONObject();
    }
}
