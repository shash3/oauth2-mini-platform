package io.github.shash3.oauth2.authserver.web;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Error body shaped as in RFC 6749, section 5.2. */
public record OAuthError(
        @JsonProperty("error") String error,
        @JsonProperty("error_description") String errorDescription) {
}
