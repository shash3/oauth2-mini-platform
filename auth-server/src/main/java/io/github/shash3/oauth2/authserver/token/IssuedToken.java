package io.github.shash3.oauth2.authserver.token;

/** A freshly signed access token and what the client needs to know about it. */
public record IssuedToken(String value, long expiresInSeconds, String scope) {
}
