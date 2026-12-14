package io.github.shash3.oauth2.authserver.token;

import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Token endpoint. The caller is an OAuth client authenticated with HTTP Basic
 * (client id + secret) by the security filter chain before this method runs.
 */
@RestController
public class TokenController {

    private final TokenService tokenService;

    public TokenController(TokenService tokenService) {
        this.tokenService = tokenService;
    }

    /**
     * Standard form: RFC 6749 (section 3.2) has clients send token requests as
     * {@code application/x-www-form-urlencoded}, e.g. {@code subject=Demo}.
     */
    @PostMapping(path = "/oauth2/token",
            consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<TokenResponse> issueTokenFromForm(@Valid @ModelAttribute TokenRequest request,
                                                            Authentication client) {
        return issue(request, client);
    }

    /** Same request as a JSON body ({@code {"subject":"Demo"}}), kept for convenience. */
    @PostMapping(path = "/oauth2/token",
            consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<TokenResponse> issueTokenFromJson(@Valid @RequestBody TokenRequest request,
                                                            Authentication client) {
        return issue(request, client);
    }

    private ResponseEntity<TokenResponse> issue(TokenRequest request, Authentication client) {
        IssuedToken token = tokenService.issue(request.subject(), client.getName());

        // RFC 6749 5.1: responses carrying tokens must not be cached by browsers or proxies.
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.PRAGMA, "no-cache")
                .body(TokenResponse.bearer(token));
    }
}
