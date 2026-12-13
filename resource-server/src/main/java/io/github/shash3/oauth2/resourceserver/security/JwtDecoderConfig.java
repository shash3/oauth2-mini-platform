package io.github.shash3.oauth2.resourceserver.security;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.net.MalformedURLException;
import java.util.List;
import java.util.Objects;

/**
 * Builds the {@link JwtDecoder} that checks every bearer token.
 *
 * <p>A token is accepted only if <b>all</b> of these hold:
 * <ol>
 *   <li>It is signed with <b>RS256</b>. The algorithm is fixed here, never read from the
 *       token, which blocks {@code alg: none} and RS256-to-HS256 confusion attacks.</li>
 *   <li>The signature verifies with a key from the configured JWKS URL, picked by
 *       {@code kid}. Headers such as {@code jku}/{@code x5u} that point to other keys
 *       are ignored.</li>
 *   <li>It is an access token per RFC 9068: {@code typ: at+jwt}, with {@code sub},
 *       {@code iat}, {@code jti} and {@code client_id} present.</li>
 *   <li>{@code iss} and {@code aud} match this server's configuration.</li>
 *   <li>{@code exp} and {@code nbf} hold, give or take the configured clock skew.</li>
 * </ol>
 */
@Configuration(proxyBeanMethods = false)
public class JwtDecoderConfig {

    private static final Logger log = LoggerFactory.getLogger(JwtDecoderConfig.class);

    /** Max JWKS response size: a few keys fit easily; a huge answer is refused. */
    private static final int JWKS_SIZE_LIMIT_BYTES = 50 * 1024;

    @Bean
    JwtDecoder jwtDecoder(JwtValidationProperties properties) throws MalformedURLException {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(jwkSource(properties))
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .build();
        decoder.setJwtValidator(accessTokenValidator(properties));
        return decoder;
    }

    /**
     * Fetches keys from the auth server lazily (on the first token) and caches them.
     *
     * <p>A token whose {@code kid} isn't in the cache triggers one refetch, which is how a
     * key created by a rotation is picked up without a restart. The rate limit caps how
     * often that refetch can happen.
     */
    static JWKSource<SecurityContext> jwkSource(JwtValidationProperties properties) throws MalformedURLException {
        int timeoutMillis = Math.toIntExact(properties.jwksTimeout().toMillis());
        var retriever = new DefaultResourceRetriever(timeoutMillis, timeoutMillis, JWKS_SIZE_LIMIT_BYTES);

        JWKSource<SecurityContext> source = JWKSourceBuilder.<SecurityContext>create(properties.jwkSetUri().toURL(), retriever)
                .cache(properties.jwksCacheTtl().toMillis(), JWKSourceBuilder.DEFAULT_CACHE_REFRESH_TIMEOUT)
                .rateLimited(properties.jwksMinRefreshInterval().toMillis())
                .build();
        return rateLimitMeansNoMatchingKey(source);
    }

    /**
     * When the refetch rate limit is hit, Nimbus throws {@link RateLimitReachedException}.
     * Spring would treat that as a server failure and answer 500, so a flood of tokens with
     * made-up {@code kid}s would produce 500s. Here it counts as "no key matches this token",
     * which gives the normal 401. A token whose key really is new is accepted once the
     * interval has passed.
     */
    static JWKSource<SecurityContext> rateLimitMeansNoMatchingKey(JWKSource<SecurityContext> delegate) {
        return (selector, context) -> {
            try {
                return delegate.get(selector, context);
            } catch (RateLimitReachedException e) {
                log.debug("JWKS refetch skipped: rate limit reached");
                return List.of();
            }
        };
    }

    static OAuth2TokenValidator<Jwt> accessTokenValidator(JwtValidationProperties properties) {
        // Replace the default 60 s clock skew with the configured one.
        var timestamps = new JwtTimestampValidator(properties.clockSkew());
        return JwtValidators.createAtJwtValidator()
                .issuer(properties.issuer())
                .audience(properties.audience())
                .validators(validators -> {
                    validators.put(JwtClaimNames.EXP,
                            new DelegatingOAuth2TokenValidator<>(required(JwtClaimNames.EXP), timestamps));
                    validators.put(JwtClaimNames.IAT, required(JwtClaimNames.IAT));
                })
                .build();
    }

    private static OAuth2TokenValidator<Jwt> required(String claim) {
        return new JwtClaimValidator<>(claim, Objects::nonNull);
    }
}
