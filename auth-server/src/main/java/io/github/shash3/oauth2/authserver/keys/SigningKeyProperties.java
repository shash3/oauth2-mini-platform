package io.github.shash3.oauth2.authserver.keys;

import jakarta.validation.constraints.Min;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Settings for the RSA keys used to sign access tokens.
 *
 * @param rsaKeySize RSA modulus size in bits. NIST SP 800-57 considers anything below
 *                   2048 bits too weak, so smaller values fail at startup.
 */
@Validated
@ConfigurationProperties("auth.signing-keys")
public record SigningKeyProperties(
        @DefaultValue("2048") @Min(2048) int rsaKeySize) {
}
