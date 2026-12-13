package io.github.shash3.oauth2.resourceserver.security;

import com.nimbusds.jose.jwk.RSAKey;
import io.github.shash3.oauth2.resourceserver.support.JwksTestServer;
import io.github.shash3.oauth2.resourceserver.support.TestTokens;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Every token with an unknown {@code kid} asks for a JWKS refetch. Without a limit, an
 * attacker could send thousands of made-up kids and have the resource server hammer the
 * auth server with them. The rate limit caps that.
 */
@SpringBootTest
@AutoConfigureMockMvc
class JwksRefetchRateLimitTest {

    static final RSAKey TRUSTED_KEY = TestTokens.newRsaKey();
    static final JwksTestServer JWKS = JwksTestServer.start().publish(TRUSTED_KEY);

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("resource-server.jwt.jwk-set-uri", JWKS::jwksUri);
        registry.add("resource-server.jwt.issuer", () -> TestTokens.ISSUER);
        registry.add("resource-server.jwt.jwks-min-refresh-interval", () -> "60s");
    }

    @AfterAll
    static void stopJwks() {
        JWKS.close();
    }

    @Autowired
    MockMvc mvc;

    @Test
    void aFloodOfUnknownKidsCausesAtMostOneExtraFetch() throws Exception {
        mvc.perform(get("/hello").header("Authorization", "Bearer " + TestTokens.valid(TRUSTED_KEY)))
                .andExpect(status().isOk());
        int fetchesBefore = JWKS.requestCount();

        for (int i = 0; i < 50; i++) {
            String forged = TestTokens.valid(TestTokens.newRsaKey());
            mvc.perform(get("/hello").header("Authorization", "Bearer " + forged))
                    .andExpect(status().isUnauthorized());
        }

        assertThat(JWKS.requestCount() - fetchesBefore).isLessThanOrEqualTo(1);

        // Legitimate traffic is unaffected.
        mvc.perform(get("/hello").header("Authorization", "Bearer " + TestTokens.valid(TRUSTED_KEY)))
                .andExpect(status().isOk());
    }
}
