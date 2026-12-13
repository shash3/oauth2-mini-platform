package io.github.shash3.oauth2.resourceserver.support;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Stand-in for the auth server's JWKS endpoint, built on the JDK's own HTTP server.
 * Tests choose which public keys it publishes and can count how often it is called.
 */
public final class JwksTestServer implements AutoCloseable {

    private final HttpServer server;
    private final AtomicInteger requests = new AtomicInteger();
    private volatile JWKSet published = new JWKSet();

    private JwksTestServer() {
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        server.createContext("/.well-known/jwks.json", exchange -> {
            requests.incrementAndGet();
            byte[] body = published.toString().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/jwk-set+json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
    }

    public static JwksTestServer start() {
        return new JwksTestServer();
    }

    /** Publishes the public parts of the given keys, replacing what was published before. */
    public JwksTestServer publish(JWK... keys) {
        published = new JWKSet(List.of(keys)).toPublicJWKSet();
        return this;
    }

    public String jwksUri() {
        return "http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort()
                + "/.well-known/jwks.json";
    }

    public int requestCount() {
        return requests.get();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
