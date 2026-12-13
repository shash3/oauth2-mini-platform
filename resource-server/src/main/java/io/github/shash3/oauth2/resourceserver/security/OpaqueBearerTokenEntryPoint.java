package io.github.shash3.oauth2.resourceserver.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Answers 401 without saying why a token was rejected.
 *
 * <p>Spring's default entry point puts the reason in {@code WWW-Authenticate}
 * ({@code error_description="Jwt expired at ..."}, "no matching key(s) found", ...). That
 * tells an attacker which check their forged token failed. Here the client only learns
 * that its token is invalid (RFC 6750 §3.1); the reason is logged server-side, never the
 * token itself.
 */
public class OpaqueBearerTokenEntryPoint implements AuthenticationEntryPoint {

    private static final Logger log = LoggerFactory.getLogger(OpaqueBearerTokenEntryPoint.class);

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException exception) {
        if (exception instanceof OAuth2AuthenticationException) {
            log.info("Rejected bearer token on {} {}: {}",
                    request.getMethod(), request.getRequestURI(), exception.getMessage());
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"");
        } else {
            // No token at all: plain challenge, as RFC 6750 §3.1 recommends.
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
    }
}
