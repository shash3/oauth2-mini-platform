package io.github.shash3.oauth2.authserver.web;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Turns bad token requests into a fixed, OAuth-style 400 response.
 *
 * <p>The description is the same for every kind of bad input and never echoes the
 * input or the exception message back, so it leaks nothing about the internals.
 */
@RestControllerAdvice
public class OAuthErrorHandler {

    public static final String INVALID_SUBJECT =
            "subject is required: 1 to 64 characters from A-Z a-z 0-9 . _ @ -";

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
    ResponseEntity<OAuthError> invalidRequest() {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .cacheControl(CacheControl.noStore())
                .body(new OAuthError("invalid_request", INVALID_SUBJECT));
    }
}
