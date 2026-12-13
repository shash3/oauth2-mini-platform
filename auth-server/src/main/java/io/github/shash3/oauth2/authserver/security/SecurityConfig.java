package io.github.shash3.oauth2.authserver.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

import java.util.List;

@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

    /**
     * Everything is denied unless listed here.
     *
     * <ul>
     *   <li>Stateless: no HTTP session, so no session fixation or session-riding.</li>
     *   <li>CSRF protection is off because no cookies are used: credentials travel in the
     *       {@code Authorization} header, which a browser never attaches on its own.</li>
     *   <li>No form login, logout page or saved-request redirects: this is an API only.</li>
     * </ul>
     */
    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.POST, "/oauth2/token").hasRole(ClientProperties.Role.CLIENT.name())
                        .requestMatchers(HttpMethod.GET, "/.well-known/jwks.json").permitAll()
                        .requestMatchers(HttpMethod.POST, "/admin/keys/rotate").hasRole(ClientProperties.Role.ADMIN.name())
                        .requestMatchers("/error").permitAll()
                        .anyRequest().denyAll())
                .httpBasic(Customizer.withDefaults())
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);
        return http.build();
    }

    /** Clients from configuration. Secrets stay hashed; they are never decoded. */
    @Bean
    UserDetailsService clientDetailsService(ClientProperties properties) {
        List<UserDetails> clients = properties.clients().stream()
                .map(client -> User.withUsername(client.id())
                        .password(client.secret())
                        .roles(client.roles().stream().map(Enum::name).toArray(String[]::new))
                        .build())
                .toList();
        return new InMemoryUserDetailsManager(clients);
    }

    /** Reads the {@code {bcrypt}} prefix to pick the hashing algorithm. */
    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }
}
