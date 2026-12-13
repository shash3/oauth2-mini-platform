package io.github.shash3.oauth2.authserver.security;

import io.github.shash3.oauth2.authserver.AuthServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ClientPropertiesTest {

    @Test
    void refusesToStartWithAPlainTextClientSecret() {
        assertThatThrownBy(() -> new SpringApplicationBuilder(AuthServerApplication.class)
                .run("--server.port=0", "--auth.security.clients[0].secret={noop}demo-secret")
                .close())
                .hasStackTraceContaining("must be a {bcrypt} hash");
    }
}
