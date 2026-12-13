package io.github.shash3.oauth2.authserver.admin;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.github.shash3.oauth2.authserver.keys.KeyRotation;
import io.github.shash3.oauth2.authserver.keys.SigningKeyManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Simulated key rotation, as the brief allows: an admin triggers it by hand instead of
 * a scheduler. Only {@code ADMIN} clients may call it (see {@code SecurityConfig}).
 *
 * <p>After a rotation, new tokens are signed with a key resource servers have never
 * seen; they pick it up from the JWKS when they meet its {@code kid}.
 */
@RestController
public class KeyRotationController {

    private static final Logger log = LoggerFactory.getLogger(KeyRotationController.class);

    private final SigningKeyManager keyManager;

    public KeyRotationController(SigningKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    @PostMapping("/admin/keys/rotate")
    public ResponseEntity<RotationResponse> rotate(Authentication admin) {
        KeyRotation rotation = keyManager.rotate();
        // Audit trail: who rotated, and which keys changed. Key ids are public; no key material is logged.
        log.info("Signing key rotated by '{}': active={}, previous={}, removed={}",
                admin.getName(), rotation.activeKid(), rotation.previousKid(), rotation.removedKids());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(RotationResponse.from(rotation));
    }

    public record RotationResponse(
            @JsonProperty("active_kid") String activeKid,
            @JsonProperty("previous_kid") String previousKid,
            @JsonProperty("retired_kids") List<String> retiredKids,
            @JsonProperty("removed_kids") List<String> removedKids) {

        static RotationResponse from(KeyRotation rotation) {
            return new RotationResponse(rotation.activeKid(), rotation.previousKid(),
                    rotation.retiredKids(), rotation.removedKids());
        }
    }
}
