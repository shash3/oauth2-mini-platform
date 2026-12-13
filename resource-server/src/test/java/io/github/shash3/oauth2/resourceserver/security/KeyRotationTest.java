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
import org.springframework.test.web.servlet.ResultMatcher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The resource server accepts a token signed with a key it has never seen, without a
 * restart or a config change, by refetching the JWKS when it meets an unknown {@code kid}.
 */
@SpringBootTest
@AutoConfigureMockMvc
class KeyRotationTest {

    static final RSAKey OLD_KEY = TestTokens.newRsaKey();
    static final RSAKey NEW_KEY = TestTokens.newRsaKey();
    static final JwksTestServer JWKS = JwksTestServer.start().publish(OLD_KEY);

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("resource-server.jwt.jwk-set-uri", JWKS::jwksUri);
        registry.add("resource-server.jwt.issuer", () -> TestTokens.ISSUER);
        // No waiting between refetches, so the test needn't sleep. Production uses 10 s.
        registry.add("resource-server.jwt.jwks-min-refresh-interval", () -> "1ms");
    }

    @AfterAll
    static void stopJwks() {
        JWKS.close();
    }

    @Autowired
    MockMvc mvc;

    @Test
    void picksUpANewKeyAfterRotationAndDropsARemovedOne() throws Exception {
        String oldToken = TestTokens.valid(OLD_KEY);
        String newToken = TestTokens.valid(NEW_KEY);

        // 1. Before rotation: only the old key is known; a token from the new key is refused.
        callHello(oldToken, status().isOk());
        callHello(newToken, status().isUnauthorized());
        int fetchesBefore = JWKS.requestCount();

        // 2. The auth server rotates: new key active, old key still published.
        JWKS.publish(NEW_KEY, OLD_KEY);

        callHello(newToken, status().isOk());          // unknown kid -> one refetch -> accepted
        callHello(oldToken, status().isOk());          // tokens from before the rotation still work
        assertThat(JWKS.requestCount()).isEqualTo(fetchesBefore + 1);

        callHello(newToken, status().isOk());          // now cached: no further fetch
        assertThat(JWKS.requestCount()).isEqualTo(fetchesBefore + 1);

        // 3. The old key is removed from the JWKS. Once the cache is refreshed
        //    (forced here by a token with yet another unknown kid), old tokens are refused.
        JWKS.publish(NEW_KEY);
        callHello(TestTokens.valid(TestTokens.newRsaKey()), status().isUnauthorized());

        callHello(oldToken, status().isUnauthorized());
        callHello(newToken, status().isOk());
    }

    private void callHello(String token, ResultMatcher expected) throws Exception {
        mvc.perform(get("/hello").header("Authorization", "Bearer " + token)).andExpect(expected);
    }
}
