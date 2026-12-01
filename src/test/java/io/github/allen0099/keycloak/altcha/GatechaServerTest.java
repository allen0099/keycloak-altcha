package io.github.allen0099.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
    private final AtomicReference<String> lastAuthorization = new AtomicReference<>();
    private volatile int status = 200;
    private volatile String answer = "{\"ok\":true}";

    @BeforeEach
    void startServer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/verify", exchange -> {
            verifyCalls.incrementAndGet();
            lastAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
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
        assertEquals(
                "https://captcha.example.com/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://captcha.example.com", "gk_1"));
        assertEquals(
                "https://captcha.example.com/api/v1/verify?apiKey=gk_1",
                GatechaServer.verifyUrl("https://captcha.example.com", "gk_1"));
        assertEquals(
                "https://captcha.example.com/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://captcha.example.com/", "gk_1"));
        // a full challenge endpoint is accepted as well
        assertEquals(
                "https://captcha.example.com/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://captcha.example.com/api/v1/challenge", "gk_1"));
        assertEquals(
                "https://captcha.example.com/api/v1/verify?apiKey=gk_1",
                GatechaServer.verifyUrl("https://captcha.example.com/api/v1/challenge", "gk_1"));
        // a subpath deployment keeps its prefix
        assertEquals(
                "https://example.com/captcha/api/v1/challenge?apiKey=gk_1",
                GatechaServer.challengeUrl("https://example.com/captcha", "gk_1"));
        // no key, no query
        assertEquals(
                "https://captcha.example.com/api/v1/challenge",
                GatechaServer.challengeUrl("https://captcha.example.com", ""));
    }

    static String encode(JsonNode root) throws Exception {
        return Base64.getEncoder().encodeToString(JSON.writeValueAsBytes(root));
    }

    static ObjectNode decode(String payload) throws Exception {
        return (ObjectNode) JSON.readTree(Base64.getDecoder().decode(payload));
    }

    boolean verify(String payload) {
        return GatechaServer.verify(baseUrl, "gk_1", "", "203.0.113.7", payload);
    }

    @Test
    void aSolvedPayloadPassesTheLocalCheck() throws Exception {
        String payload = payload(NOW + 60, "secret");
        assertEquals("v1:" + decode(payload).path("challenge").asText(), GatechaServer.solvedChallenge(payload, NOW));
    }

    @Test
    void aWrongNumberFailsTheLocalCheck() throws Exception {
        ObjectNode root = decode(payload(NOW + 60, "secret"));
        root.put("number", 43);
        assertNull(GatechaServer.solvedChallenge(encode(root), NOW), "does not solve the challenge");
        root.put("number", "42");
        assertNull(GatechaServer.solvedChallenge(encode(root), NOW), "not a number");
        root.put("number", -1);
        assertNull(GatechaServer.solvedChallenge(encode(root), NOW), "negative");
    }

    @Test
    void theExpiryMustBeSetAndWithinTheLimit() throws Exception {
        assertNotNull(GatechaServer.solvedChallenge(payload(NOW + AltchaStep.MAX_TTL, "s"), NOW), "at the limit");
        assertNull(GatechaServer.solvedChallenge(payload(NOW + AltchaStep.MAX_TTL + 1, "s"), NOW), "too long");
        assertNull(GatechaServer.solvedChallenge(payload(NOW - 1, "s"), NOW), "expired");
        String salt = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6&";
        ObjectNode root = decode(payload(NOW + 60, "s"));
        root.put("salt", salt).put("challenge", GatechaServerTest.hashHex("SHA-256", salt + 42));
        assertNull(GatechaServer.solvedChallenge(encode(root), NOW), "no expiry");
    }

    @Test
    void unsignedOrMalformedPayloadsFailTheLocalCheck() throws Exception {
        ObjectNode root = decode(payload(NOW + 60, "s"));
        root.put("signature", "");
        assertNull(GatechaServer.solvedChallenge(encode(root), NOW), "unsigned");
        root = decode(payload(NOW + 60, "s"));
        root.put("algorithm", "MD5");
        assertNull(GatechaServer.solvedChallenge(encode(root), NOW), "unknown algorithm");
        assertNull(GatechaServer.solvedChallenge("not base64!", NOW));
        assertNull(GatechaServer.solvedChallenge(Base64.getEncoder().encodeToString("[1]".getBytes()), NOW));
        assertNull(GatechaServer.solvedChallenge("", NOW));
        assertNull(GatechaServer.solvedChallenge(null, NOW));
    }

    @Test
    void theReplayKeyIsTheChallengeTheSolutionBelongsTo() throws Exception {
        String payload = payload(NOW + 60, "secret");
        String key = GatechaServer.solvedChallenge(payload, NOW);
        // a random signature changes nothing: the key is derived from the signed challenge
        ObjectNode root = decode(payload);
        root.put("signature", "random");
        assertEquals(key, GatechaServer.solvedChallenge(encode(root), NOW));
        // another challenge gets another key
        assertNotEquals(key, GatechaServer.solvedChallenge(payload(NOW + 61, "secret"), NOW));
    }

    @Test
    void gatechaIsAskedWithThePayload() throws Exception {
        String payload = payload(NOW + 60, "secret");
        assertTrue(verify(payload));
        assertEquals(1, verifyCalls.get());
        JsonNode body = JSON.readTree(lastBody.get());
        assertEquals(payload, body.path("payload").asText());
        // without the verify secret GateCHA would ignore the visitor's address, so it is not sent
        assertFalse(body.has("client_ip"));
        assertNull(lastAuthorization.get());
    }

    @Test
    void withTheVerifySecretTheVisitorsAddressIsReported() throws Exception {
        assertTrue(GatechaServer.verify(baseUrl, "gk_1", " gv_1 ", "203.0.113.7", payload(NOW + 60, "s")));
        assertEquals("Bearer gv_1", lastAuthorization.get());
        assertEquals(
                "203.0.113.7", JSON.readTree(lastBody.get()).path("client_ip").asText());
    }

    @Test
    void anythingButAnOkAnswerFailsTheCheck() throws Exception {
        String payload = payload(NOW + 60, "secret");
        answer = "{\"ok\":false,\"error\":\"invalid_solution\"}";
        assertFalse(verify(payload), "refused");
        answer = "{\"ok\":true}";
        status = 429;
        assertFalse(verify(payload), "rate limited");
        status = 500;
        assertFalse(verify(payload), "server error");
        status = 200;
        answer = "not json";
        assertFalse(verify(payload), "unparsable answer");
        answer = "{}";
        assertFalse(verify(payload), "no ok");
    }

    @Test
    void noServerOrKeyMeansNoCall() throws Exception {
        String payload = payload(NOW + 60, "s");
        assertFalse(GatechaServer.verify(baseUrl, "", "", "", payload), "no api key");
        assertFalse(GatechaServer.verify("", "gk_1", "", "", payload), "no server");
        assertFalse(GatechaServer.verify("http://127.0.0.1:9", "gk_1", "", "", payload), "unreachable");
        assertEquals(0, verifyCalls.get());
    }
}
