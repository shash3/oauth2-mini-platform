package io.github.shash3.oauth2.resourceserver.hello;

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

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class HelloEndpointTest {

    static final RSAKey KEY = TestTokens.newRsaKey();
    static final JwksTestServer JWKS = JwksTestServer.start().publish(KEY);

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("resource-server.jwt.jwk-set-uri", JWKS::jwksUri);
        registry.add("resource-server.jwt.issuer", () -> TestTokens.ISSUER);
    }

    @AfterAll
    static void stopJwks() {
        JWKS.close();
    }

    @Autowired
    MockMvc mvc;

    @Test
    void greetsTheTokenSubject() throws Exception {
        mvc.perform(get("/hello").header("Authorization", "Bearer " + TestTokens.valid(KEY)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Hello, Demo!"));
    }

    @Test
    void withoutATokenAsksForOne() throws Exception {
        mvc.perform(get("/hello"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer"));
    }

    @Test
    void aMalformedTokenIsRejectedWithoutDetails() throws Exception {
        mvc.perform(get("/hello").header("Authorization", "Bearer not.a.jwt"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"invalid_token\""));
    }

    @Test
    void aTokenWithoutTheScopeIsForbidden() throws Exception {
        String token = TestTokens.sign(KEY, TestTokens.header(KEY).build(),
                TestTokens.claims().claim("scope", "profile.read").build());

        mvc.perform(get("/hello").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(header().string("WWW-Authenticate", containsString("error=\"insufficient_scope\"")));
    }

    @Test
    void aTokenInTheQueryStringIsIgnored() throws Exception {
        mvc.perform(get("/hello").param("access_token", TestTokens.valid(KEY)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void otherPathsAndMethodsAreDeniedEvenWithAValidToken() throws Exception {
        String token = TestTokens.valid(KEY);
        mvc.perform(get("/admin").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
        mvc.perform(post("/hello").header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(header().string("WWW-Authenticate", containsString("error=\"insufficient_scope\"")));
    }
}
