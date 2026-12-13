package io.github.shash3.oauth2.authserver.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.github.shash3.oauth2.authserver.keys.RsaKeyFactory;
import io.github.shash3.oauth2.authserver.keys.SigningKeyManager;
import io.github.shash3.oauth2.authserver.keys.SigningKeyProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.SecureRandom;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
public class SigningKeyConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    RsaKeyFactory rsaKeyFactory(SigningKeyProperties properties, Clock clock) {
        return new RsaKeyFactory(properties.rsaKeySize(), new SecureRandom(), clock);
    }

    @Bean
    SigningKeyManager signingKeyManager(RsaKeyFactory rsaKeyFactory, SigningKeyProperties properties) {
        return new SigningKeyManager(rsaKeyFactory, properties.retiredKeysToKeep());
    }

    /**
     * Signs tokens with whichever key is active <i>at the time of the call</i>.
     *
     * <p>The key source only ever offers the active key, so the encoder can't pick a
     * retired one, and a rotation takes effect on the very next token.
     */
    @Bean
    JwtEncoder jwtEncoder(SigningKeyManager keyManager) {
        JWKSource<SecurityContext> activeKeyOnly =
                (selector, context) -> selector.select(new JWKSet(keyManager.activeKey()));
        return new NimbusJwtEncoder(activeKeyOnly);
    }
}
