package io.github.shash3.oauth2.resourceserver.security;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.hibernate.validator.constraints.time.DurationMax;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.net.URI;
import java.time.Duration;

/**
 * How incoming access tokens are validated.
 *
 * @param jwkSetUri              where the auth server publishes its public keys; the only
 *                               source of keys this server trusts
 * @param issuer                 required {@code iss} claim
 * @param audience               required {@code aud} value: this API's own name
 * @param clockSkew              tolerance for clock differences on {@code exp}/{@code nbf}
 * @param jwksCacheTtl           how long fetched keys are reused before fetching again
 * @param jwksMinRefreshInterval rate-limit window for fetching keys: Nimbus allows at most two
 *                               fetches per window. A token with an unknown {@code kid}
 *                               triggers a fetch; this stops a flood of such tokens from
 *                               turning into a flood of requests to the auth server
 * @param jwksTimeout            connect and read timeout for fetching keys
 */
@Validated
@ConfigurationProperties("resource-server.jwt")
public record JwtValidationProperties(
        @NotNull URI jwkSetUri,
        @NotBlank String issuer,
        @NotBlank String audience,
        @DefaultValue("30s") @DurationMax(minutes = 5) Duration clockSkew,
        @DefaultValue("5m") @DurationMin(seconds = 1) Duration jwksCacheTtl,
        @DefaultValue("10s") @DurationMin(millis = 1) Duration jwksMinRefreshInterval,
        @DefaultValue("2s") @DurationMin(millis = 100) Duration jwksTimeout) {
}
