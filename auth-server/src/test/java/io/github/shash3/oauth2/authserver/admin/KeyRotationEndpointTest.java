package io.github.shash3.oauth2.authserver.admin;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Rotating changes the shared key manager, so this class gets its own Spring context. */
@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext
class KeyRotationEndpointTest {

    @Autowired
    MockMvc mvc;

    @Test
    void onlyAdminsMayRotate() throws Exception {
        mvc.perform(post("/admin/keys/rotate"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/admin/keys/rotate").with(httpBasic("demo-client", "demo-secret")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/admin/keys/rotate").with(httpBasic("admin", "wrong-secret")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokensFromBeforeAndAfterARotationBothVerifyAgainstThePublishedKeys() throws Exception {
        String before = requestToken();

        String rotation = mvc.perform(post("/admin/keys/rotate").with(httpBasic("admin", "admin-secret")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String newKid = JsonPath.read(rotation, "$.active_kid");
        String oldKid = JsonPath.read(rotation, "$.previous_kid");

        String after = requestToken();
        JWKSet published = JWKSet.parse(mvc.perform(get("/.well-known/jwks.json"))
                .andReturn().getResponse().getContentAsString());
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withJwkSource(new ImmutableJWKSet<SecurityContext>(published))
                .build();
        decoder.setJwtValidator(JwtValidators.createAtJwtValidator()
                .issuer("http://localhost:9000")
                .audience("hello-api")
                .build());

        Jwt oldToken = decoder.decode(before);
        Jwt newToken = decoder.decode(after);

        assertThat(oldToken.getHeaders()).containsEntry("kid", oldKid);
        assertThat(newToken.getHeaders()).containsEntry("kid", newKid);
        assertThat(published.getKeys()).extracting(key -> key.getKeyID()).isEqualTo(List.of(newKid, oldKid));
    }

    private String requestToken() throws Exception {
        String body = mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "demo-secret"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"Demo\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.access_token");
    }
}
