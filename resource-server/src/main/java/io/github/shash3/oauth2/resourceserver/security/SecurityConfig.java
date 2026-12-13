package io.github.shash3.oauth2.resourceserver.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.SecurityFilterChain;

@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

    /** Authority Spring derives from the token's {@code scope} claim. */
    static final String HELLO_READ = "SCOPE_hello.read";

    /**
     * Stateless bearer-token API: a valid token with the right scope on every call.
     *
     * <ul>
     *   <li>Everything not listed is denied.</li>
     *   <li>Tokens are only read from the {@code Authorization} header (Spring's default);
     *       a token in the query string, where it would end up in access logs, is ignored.</li>
     *   <li>No session, CSRF protection, form login or HTTP Basic: none apply to a
     *       bearer-token API without cookies.</li>
     * </ul>
     */
    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/hello").hasAuthority(HELLO_READ)
                        .requestMatchers("/error").permitAll()
                        .anyRequest().denyAll())
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(Customizer.withDefaults())
                        .authenticationEntryPoint(new OpaqueBearerTokenEntryPoint())
                        // 403 with error="insufficient_scope" (RFC 6750 §3.1): valid token, wrong scope.
                        .accessDeniedHandler(new BearerTokenAccessDeniedHandler()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);
        return http.build();
    }
}
