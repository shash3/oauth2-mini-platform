package io.github.shash3.oauth2.resourceserver;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Resource server: exposes a protected HelloWorld endpoint and validates
 * bearer JWTs against the authorization server's JWK Set.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class ResourceServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(ResourceServerApplication.class, args);
    }
}
