package io.github.shash3.oauth2.authserver.token;

import jakarta.validation.constraints.NotBlank;
import org.hibernate.validator.constraints.time.DurationMax;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * What goes into every access token.
 *
 * @param issuer   {@code iss}: identifies this auth server; resource servers check it.
 * @param audience {@code aud}: the API the token is meant for; other APIs must reject it.
 * @param ttl      lifetime. Kept short because a JWT can't be revoked before it expires.
 * @param scope    {@code scope}: what the token allows.
 */
@Validated
@ConfigurationProperties("auth.token")
public record TokenProperties(
        @NotBlank String issuer,
        @NotBlank String audience,
        @DefaultValue("5m") @DurationMin(seconds = 30) @DurationMax(hours = 1) Duration ttl,
        @DefaultValue("hello.read") @NotBlank String scope) {
}
