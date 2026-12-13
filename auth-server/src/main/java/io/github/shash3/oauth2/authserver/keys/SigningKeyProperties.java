package io.github.shash3.oauth2.authserver.keys;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Settings for the RSA keys used to sign access tokens.
 *
 * @param rsaKeySize        RSA modulus size in bits. NIST SP 800-57 considers anything below
 *                          2048 bits too weak, so smaller values fail at startup.
 * @param retiredKeysToKeep how many previous keys stay published after a rotation, so tokens
 *                          they signed keep validating until they expire. 0 invalidates every
 *                          earlier token at once (what you'd do after a key compromise).
 */
@Validated
@ConfigurationProperties("auth.signing-keys")
public record SigningKeyProperties(
        @DefaultValue("2048") @Min(2048) int rsaKeySize,
        @DefaultValue("1") @Min(0) @Max(5) int retiredKeysToKeep) {
}
