package io.github.shash3.oauth2.authserver.token;

import io.github.shash3.oauth2.authserver.keys.SigningKeyManager;
import io.github.shash3.oauth2.authserver.web.OAuthErrorHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import com.jayway.jsonpath.JsonPath;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class TokenEndpointTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    SigningKeyManager keyManager;

    @Test
    void issuesASignedTokenToAnAuthenticatedClient() throws Exception {
        MvcResult result = mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "demo-secret"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"Demo\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("Pragma", "no-cache"))
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.expires_in").value(300))
                .andExpect(jsonPath("$.scope").value("hello.read"))
                .andReturn();

        String token = JsonPath.read(result.getResponse().getContentAsString(), "$.access_token");
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(keyManager.activeKey().toRSAPublicKey()).build();
        // Spring Security 7's default validator expects typ=JWT; access tokens are typ=at+jwt (RFC 9068).
        decoder.setJwtValidator(JwtValidators.createAtJwtValidator()
                .issuer("http://localhost:9000")
                .audience("hello-api")
                .clientId("demo-client")
                .build());
        Jwt jwt = decoder.decode(token);

        assertThat(jwt.getSubject()).isEqualTo("Demo");
        assertThat(jwt.getClaimAsString("client_id")).isEqualTo("demo-client");
    }

    @Test
    void acceptsTheStandardFormEncodedRequest() throws Exception {
        MvcResult result = mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "demo-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content("subject=Demo"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("Pragma", "no-cache"))
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andReturn();

        String token = JsonPath.read(result.getResponse().getContentAsString(), "$.access_token");
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(keyManager.activeKey().toRSAPublicKey()).build();
        decoder.setJwtValidator(JwtValidators.createAtJwtValidator()
                .issuer("http://localhost:9000")
                .audience("hello-api")
                .clientId("demo-client")
                .build());
        assertThat(decoder.decode(token).getSubject()).isEqualTo("Demo");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "subject=",
            "subject=%20%20%20",
            "subject=Demo%0D%0AINFO+forged+log+line",
            "subject=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "subject=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "subject=Demo&subject=Other"
    })
    void rejectsInvalidFormSubjectsWithAGenericError(String body) throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "demo-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").value(OAuthErrorHandler.INVALID_SUBJECT))
                .andExpect(content().string(not(containsString("Exception"))))
                .andExpect(content().string(not(containsString("<script>"))));
    }

    @Test
    void rejectsAnUnsupportedContentType() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "demo-secret"))
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("subject=Demo"))
                .andExpect(status().isUnsupportedMediaType());
    }

    @Test
    void rejectsRequestsWithoutClientCredentials() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"Demo\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(not(containsString("access_token"))));
    }

    @Test
    void rejectsAWrongClientSecret() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "wrong-secret"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"Demo\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void rejectsAnUnknownClient() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("someone", "demo-secret"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"Demo\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void theAdminAccountCannotRequestTokens() throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("admin", "admin-secret"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"Demo\"}"))
                .andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"subject\":\"\"}",
            "{\"subject\":\"   \"}",
            "{\"subject\":\"Demo\\r\\nINFO forged log line\"}",
            "{\"subject\":\"<script>alert(1)</script>\"}",
            "{\"subject\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
            "{\"subject\":null}",
            "{}",
            "{not json",
            "[]"
    })
    void rejectsInvalidSubjectsWithAGenericError(String body) throws Exception {
        mvc.perform(post("/oauth2/token")
                        .with(httpBasic("demo-client", "demo-secret"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").value(OAuthErrorHandler.INVALID_SUBJECT))
                .andExpect(content().string(not(containsString("Exception"))))
                .andExpect(content().string(not(containsString("<script>"))));
    }

    @Test
    void anyOtherPathIsDenied() throws Exception {
        mvc.perform(get("/oauth2/token").with(httpBasic("demo-client", "demo-secret")))
                .andExpect(status().isForbidden());
        mvc.perform(get("/actuator/env"))
                .andExpect(status().isUnauthorized());
    }
}
