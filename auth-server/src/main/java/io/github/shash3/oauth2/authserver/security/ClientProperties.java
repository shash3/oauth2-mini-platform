package io.github.shash3.oauth2.authserver.security;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.util.List;
import java.util.Set;

/**
 * The clients allowed to call this server, authenticated with HTTP Basic.
 *
 * <p>Secrets must be stored as BCrypt hashes ({@code {bcrypt}$2a$...}). Startup fails on
 * anything else, so a plain-text secret ({@code {noop}...}) can't slip into the config.
 */
@Validated
@ConfigurationProperties("auth.security")
public record ClientProperties(@NotEmpty List<@Valid Client> clients) {

    public record Client(
            @NotBlank String id,
            @NotBlank @Pattern(regexp = "^\\{bcrypt}\\$2[aby]?\\$\\d{2}\\$.{53}$",
                    message = "must be a {bcrypt} hash") String secret,
            @NotEmpty Set<Role> roles) {
    }

    public enum Role {
        /** May request access tokens. */
        CLIENT,
        /** May manage signing keys. */
        ADMIN
    }
}
