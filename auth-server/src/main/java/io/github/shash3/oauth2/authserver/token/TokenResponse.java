package io.github.shash3.oauth2.authserver.token;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Successful token response, shaped as in RFC 6749, section 5.1. */
public record TokenResponse(
        @JsonProperty("access_token") String accessToken,
        @JsonProperty("token_type") String tokenType,
        @JsonProperty("expires_in") long expiresIn,
        @JsonProperty("scope") String scope) {

    static TokenResponse bearer(IssuedToken token) {
        return new TokenResponse(token.value(), "Bearer", token.expiresInSeconds(), token.scope());
    }
}
