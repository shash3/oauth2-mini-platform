package io.github.shash3.oauth2.authserver.keys;

import java.util.List;

/**
 * Outcome of a key rotation.
 *
 * @param previousKid the key that was active before; now retired (or removed if no retired keys are kept)
 * @param activeKid   the new key that signs from now on
 * @param retiredKids keys still published for validation only, newest first
 * @param removedKids keys no longer published; tokens they signed are now rejected
 */
public record KeyRotation(String previousKid, String activeKid, List<String> retiredKids, List<String> removedKids) {
}
