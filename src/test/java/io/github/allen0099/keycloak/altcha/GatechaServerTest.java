package io.github.allen0099.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The GateCHA half of the external mode: the URLs the widget and Keycloak use, the checks made on
 * a submitted payload and the question GateCHA is asked about it.
 */
class GatechaServerTest {

    static final long NOW = 1_000_000;
    static final ObjectMapper JSON = new ObjectMapper();
    static final HexFormat HEX = HexFormat.of();

    /** A GateCHA stand-in: answers the verify endpoint like GateCHA does. */
    private HttpServer server;
    private String baseUrl;
    private final AtomicInteger verifyCalls = new AtomicInteger();
    private final AtomicReference<String> lastBody = new AtomicReference<>();
    private volatile int status = 200;
    private volatile String answer = "{\"ok\":true}";

    @BeforeEach
    void startServer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/verify", exchange -> {
            verifyCalls.incrementAndGet();
            try (InputStream in = exchange.getRequestBody()) {
                lastBody.set(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
            byte[] body = answer.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    /** A payload in GateCHA's format: the widget's v1 payload, built from a v1 challenge. */
    static String payload(long expires, String secret) throws Exception {
        String salt = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6?expires=" + expires + "&";
        long number = 42;
        String challenge = hashHex("SHA-256", salt + number);
        String signature = hmacHex("SHA-256", challenge.getBytes(StandardCharsets.US_ASCII), secret);
        String json = "{\"algorithm\":\"SHA-256\",\"challenge\":\"" + challenge + "\",\"number\":" + number
                + ",\"salt\":\"" + salt + "\",\"signature\":\"" + signature + "\"}";
        return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    static String hashHex(String algorithm, String data) throws Exception {
        return HEX.formatHex(MessageDigest.getInstance(algorithm).digest(data.getBytes(StandardCharsets.UTF_8)));
    }

    static String hmacHex(String algorithm, byte[] data, String secret) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("Hmac" + algorithm.replace("-", ""));
        mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), mac.getAlgorithm()));
        return HEX.formatHex(mac.doFinal(data));
    }

    @Test
    void urlsPointAtTheGatechaEndpoints() {
        assertEquals("https://captcha.example.com/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://captcha.example.com", "gk_1"));
        assertEquals("https://captcha.example.com/api/v1/verify?apiKey=gk_1",
                GatechaServer.verifyUrl("https://captcha.example.com", "gk_1"));
        assertEquals("https://captcha.example.com/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://captcha.example.com/", "gk_1"));
        // a full challenge endpoint is accepted as well
        assertEquals("https://captcha.example.com/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://captcha.example.com/api/v1/challenge", "gk_1"));
        assertEquals("https://captcha.example.com/api/v1/verify?apiKey=gk_1",
                GatechaServer.verifyUrl("https://captcha.example.com/api/v1/challenge", "gk_1"));
        // a subpath deployment keeps its prefix
        assertEquals("https://example.com/captcha/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://example.com/captcha", "gk_1"));
        // no key, no query
        assertEquals("https://captcha.example.com/api/v1/challenge",
                GatechaServer.challengeUrl("https://captcha.example.com", ""));
        // the key of the URL is used when none is configured
        assertEquals("https://captcha.example.com/api/v1/verify?apiKey=gk_2",
                GatechaServer.verifyUrl("https://captcha.example.com/api/v1/challenge?apiKey=gk_2", ""));
    }

    @Test
    void aValidPayloadIsAccepted() throws Exception {
        String payload = payload(NOW + 60, "secret");
        assertTrue(GatechaServer.verify(baseUrl, "gk_1", payload, NOW));
        assertEquals(1, verifyCalls.get(), "the payload is verified by gatecha");
        JsonNode body = JSON.readTree(lastBody.get());
        assertEquals(payload, body.path("payload").asText());
    }

    @Test
    void aRefusalFromGatechaFailsTheCheck() throws Exception {
        answer = "{\"ok\":false,\"error\":\"invalid_solution\"}";
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload(NOW + 60, "secret"), NOW));
    }

    @Test
    void anythingButAnOkAnswerFailsTheCheck() throws Exception {
        String payload = payload(NOW + 60, "secret");
        status = 401;
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload, NOW), "unauthorized");
        status = 500;
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload, NOW), "server error");
        status = 200;
        answer = "not json";
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload, NOW), "unparsable answer");
        answer = "{\"ok\":false}";
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload, NOW), "no ok");
    }

    @Test
    void aPayloadWithoutExpiryIsRejectedWithoutCallingGatecha() throws Exception {
        String salt = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6&";
        String json = "{\"algorithm\":\"SHA-256\",\"challenge\":\"abc\",\"number\":1,\"salt\":\"" + salt
                + "\",\"signature\":\"def\"}";
        String payload = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload, NOW), "no expiry");
        assertEquals(0, verifyCalls.get(), "gatecha is not bothered with it");
    }

    @Test
    void anExpiryTooFarInTheFutureIsRejected() throws Exception {
        assertFalse(GatechaServer.verify(
                        baseUrl, "gk_1", payload(NOW + GatechaServer.MAX_CHALLENGE_AGE_SECONDS + 1, "s"), NOW),
                "longer than allowed");
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload(NOW - 1, "s"), NOW), "expired");
        assertEquals(0, verifyCalls.get());
    }

    @Test
    void anExpiryWithinTheAllowedRangeIsAccepted() throws Exception {
        assertTrue(GatechaServer.verify(
                baseUrl, "gk_1", payload(NOW + GatechaServer.MAX_CHALLENGE_AGE_SECONDS, "s"), NOW));
    }

    @Test
    void garbageIsRejectedWithoutCallingGatecha() throws Exception {
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", "not base64!", NOW));
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", "", NOW));
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", null, NOW));
        assertFalse(GatechaServer.verify(baseUrl, "", payload(NOW + 60, "s"), NOW), "no api key");
        assertEquals(0, verifyCalls.get());
    }

    @Test
    void anUnsignedPayloadIsRejected() throws Exception {
        String json = "{\"algorithm\":\"SHA-256\",\"challenge\":\"abc\",\"number\":1,"
                + "\"salt\":\"a1b2?expires=" + (NOW + 60) + "&\",\"signature\":\"\"}";
        String payload = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
        assertFalse(GatechaServer.verify(baseUrl, "gk_1", payload, NOW), "unsigned");
        assertEquals(0, verifyCalls.get());
    }

    @Test
    void theReplayKeyIsTheChallengeTheSolutionBelongsTo() throws Exception {
        String payload = payload(NOW + 60, "secret");
        JsonNode root = JSON.readTree(Base64.getDecoder().decode(payload));
        String key = GatechaServer.replayKey(payload);
        assertTrue(key.startsWith("v1:"));

        // a random signature changes nothing: the key is derived from the verified challenge
        ((com.fasterxml.jackson.databind.node.ObjectNode) root).put("signature", "random");
        String tampered = Base64.getEncoder().encodeToString(JSON.writeValueAsBytes(root));
        assertEquals(key, GatechaServer.replayKey(tampered));

        // another challenge gets another key
        assertFalse(key.equals(GatechaServer.replayKey(payload(NOW + 61, "secret"))));
    }
}
