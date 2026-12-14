package io.github.shash3.oauth2.authserver.token;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

/**
 * Body of {@code POST /oauth2/token}, sent as a form ({@code subject=Demo}) or as JSON.
 *
 * <p>The subject is restricted to a short, safe character set. That keeps control
 * characters (log forging via CR/LF), markup and oversized values out of the token
 * and out of any log line that prints it.
 */
public record TokenRequest(
        @NotNull @Pattern(regexp = TokenRequest.SUBJECT_PATTERN) String subject) {

    static final String SUBJECT_PATTERN = "^[A-Za-z0-9._@-]{1,64}$";
}
