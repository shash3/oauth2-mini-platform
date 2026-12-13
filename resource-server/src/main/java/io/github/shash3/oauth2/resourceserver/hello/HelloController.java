package io.github.shash3.oauth2.resourceserver.hello;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

    /** Only reached with a validated token carrying {@code hello.read}. */
    @GetMapping("/hello")
    public Greeting hello(@AuthenticationPrincipal Jwt token) {
        return new Greeting("Hello, " + token.getSubject() + "!");
    }

    public record Greeting(String message) {
    }
}
