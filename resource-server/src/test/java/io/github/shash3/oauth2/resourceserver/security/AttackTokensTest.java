package io.github.shash3.oauth2.resourceserver.security;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import io.github.shash3.oauth2.resourceserver.support.JwksTestServer;
import io.github.shash3.oauth2.resourceserver.support.TestTokens;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Forged, tampered and otherwise invalid tokens. Every one must get the same bare 401,
 * so the response never tells an attacker which check failed.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class AttackTokensTest {

    /** The auth server's real key, published in the JWKS. */
    static final RSAKey TRUSTED_KEY = TestTokens.newRsaKey();
    /** A key the attacker controls. Never published by the auth server. */
    static final RSAKey ATTACKER_KEY = TestTokens.newRsaKey();

    static final JwksTestServer JWKS = JwksTestServer.start().publish(TRUSTED_KEY);
    /** A JWKS the attacker hosts, to try to make the resource server trust their key. */
    static final JwksTestServer ATTACKER_JWKS = JwksTestServer.start().publish(ATTACKER_KEY);

    @DynamicPropertySource
    static void jwtProperties(DynamicPropertyRegistry registry) {
        registry.add("resource-server.jwt.jwk-set-uri", JWKS::jwksUri);
        registry.add("resource-server.jwt.issuer", () -> TestTokens.ISSUER);
    }

    @AfterAll
    static void stopJwks() {
        JWKS.close();
        ATTACKER_JWKS.close();
    }

    @Autowired
    MockMvc mvc;

    @Test
    void theBaselineTokenIsAccepted() throws Exception {
        mvc.perform(get("/hello").header("Authorization", "Bearer " + TestTokens.valid(TRUSTED_KEY)))
                .andExpect(status().isOk());
    }

    @Nested
    class ForgedSignatures {

        @Test
        void algNoneUnsignedToken() throws Exception {
            String token = new PlainJWT(TestTokens.claims().build()).serialize();
            assertRejected(token);
        }

        @Test
        void hs256SignedWithThePublicKeyAsHmacSecret() throws Exception {
            // Algorithm confusion: a server that let the token pick the algorithm would verify
            // this HMAC using the (public) RSA key as the shared secret, and accept it.
            byte[] publicKeyBytes = TRUSTED_KEY.toRSAPublicKey().getEncoded();
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.HS256).type(TestTokens.ACCESS_TOKEN)
                            .keyID(TRUSTED_KEY.getKeyID()).build(),
                    TestTokens.claims().build());
            jwt.sign(new MACSigner(publicKeyBytes));
            assertRejected(jwt.serialize());
        }

        @Test
        void signedByAnUntrustedKey() throws Exception {
            assertRejected(TestTokens.valid(ATTACKER_KEY));
        }

        @Test
        void signedByAnUntrustedKeyClaimingTheTrustedKid() throws Exception {
            JWSHeader header = TestTokens.header(TRUSTED_KEY).build();
            assertRejected(TestTokens.sign(ATTACKER_KEY, header, TestTokens.claims().build()));
        }

        @Test
        void jkuHeaderPointingToTheAttackersKeySet() throws Exception {
            JWSHeader header = TestTokens.header(ATTACKER_KEY)
                    .jwkURL(URI.create(ATTACKER_JWKS.jwksUri()))
                    .build();
            int attackerFetches = ATTACKER_JWKS.requestCount();

            assertRejected(TestTokens.sign(ATTACKER_KEY, header, TestTokens.claims().build()));
            assertThat(ATTACKER_JWKS.requestCount()).as("attacker's JWKS must never be fetched")
                    .isEqualTo(attackerFetches);
        }

        @Test
        void embeddedJwkHeaderCarryingTheAttackersKey() throws Exception {
            // A server that trusted the key embedded in the header would verify the token with it.
            JWSHeader header = TestTokens.header(ATTACKER_KEY).jwk(ATTACKER_KEY.toPublicJWK()).build();
            assertRejected(TestTokens.sign(ATTACKER_KEY, header, TestTokens.claims().build()));
        }

        @Test
        void tamperedPayloadWithTheOriginalSignature() throws Exception {
            SignedJWT original = SignedJWT.parse(TestTokens.valid(TRUSTED_KEY));
            String forgedClaims = TestTokens.claims().subject("admin").claim("scope", "hello.read admin").build()
                    .toString();
            String tampered = original.getHeader().toBase64URL() + "."
                    + Base64URL.encode(forgedClaims.getBytes(StandardCharsets.UTF_8)) + "."
                    + original.getSignature();
            assertRejected(tampered);
        }

        @Test
        void validKeyButAnotherRsaAlgorithm() throws Exception {
            // Only RS256 is allowed, even with the right key.
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS512).type(TestTokens.ACCESS_TOKEN)
                            .keyID(TRUSTED_KEY.getKeyID()).build(),
                    TestTokens.claims().build());
            jwt.sign(new RSASSASigner(TRUSTED_KEY));
            assertRejected(jwt.serialize());
        }
    }

    @Nested
    class InvalidClaims {

        @Test
        void expired() throws Exception {
            assertRejected(withClaims(TestTokens.claims()
                    .issueTime(minutesAgo(10)).notBeforeTime(minutesAgo(10)).expirationTime(minutesAgo(2))));
        }

        @Test
        void expiredButWithinTheClockSkewIsStillAccepted() throws Exception {
            String token = withClaims(TestTokens.claims()
                    .issueTime(minutesAgo(5)).notBeforeTime(minutesAgo(5))
                    .expirationTime(Date.from(Instant.now().minusSeconds(10))));
            mvc.perform(get("/hello").header("Authorization", "Bearer " + token))
                    .andExpect(status().isOk());
        }

        @Test
        void notYetValid() throws Exception {
            assertRejected(withClaims(TestTokens.claims()
                    .notBeforeTime(Date.from(Instant.now().plus(Duration.ofMinutes(2))))));
        }

        @Test
        void fromAnotherIssuer() throws Exception {
            assertRejected(withClaims(TestTokens.claims().issuer("https://evil.example")));
        }

        @Test
        void meantForAnotherApi() throws Exception {
            assertRejected(withClaims(TestTokens.claims().audience("billing-api")));
        }

        @Test
        void missingExpiry() throws Exception {
            assertRejected(withClaims(TestTokens.claims().expirationTime(null)));
        }

        @Test
        void missingSubject() throws Exception {
            assertRejected(withClaims(TestTokens.claims().subject(null)));
        }

        @Test
        void missingTokenId() throws Exception {
            assertRejected(withClaims(TestTokens.claims().jwtID(null)));
        }

        @Test
        void missingClientId() throws Exception {
            assertRejected(withClaims(TestTokens.claims().claim("client_id", null)));
        }
    }

    @Nested
    class NotAnAccessToken {

        @Test
        void typJwtLikeAnIdToken() throws Exception {
            assertRejected(withType(JOSEObjectType.JWT));
        }

        @Test
        void noTypHeader() throws Exception {
            assertRejected(withType(null));
        }
    }

    @Test
    void rejectedTokensAreNeverLogged(CapturedOutput output) throws Exception {
        String token = withClaims(TestTokens.claims().issuer("https://evil.example"));
        assertRejected(token);

        assertThat(output).contains("Rejected bearer token");
        assertThat(output).doesNotContain(token);
        assertThat(output).doesNotContain(token.substring(token.lastIndexOf('.') + 1));
    }

    private void assertRejected(String token) throws Exception {
        mvc.perform(get("/hello").header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"invalid_token\""));
    }

    private static String withClaims(JWTClaimsSet.Builder claims) {
        return TestTokens.sign(TRUSTED_KEY, TestTokens.header(TRUSTED_KEY).build(), claims.build());
    }

    private static String withType(JOSEObjectType type) {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(type).keyID(TRUSTED_KEY.getKeyID()).build();
        return TestTokens.sign(TRUSTED_KEY, header, TestTokens.claims().build());
    }

    private static Date minutesAgo(int minutes) {
        return Date.from(Instant.now().minus(Duration.ofMinutes(minutes)));
    }
}
