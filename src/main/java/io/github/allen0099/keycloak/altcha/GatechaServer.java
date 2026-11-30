package io.github.allen0099.keycloak.altcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Verification of the ALTCHA payloads a GateCHA server issues.
 *
 * <p>GateCHA hands out challenges in the ALTCHA v1 format (algorithm, challenge, salt, maxNumber,
 * signature) and checks solutions itself: {@code POST /api/v1/verify} answers {@code {"ok": true}}
 * for a solution it accepts and {@code {"ok": false}} for one it refuses, both with HTTP 200. The
 * server also remembers the challenges it has consumed, so it rejects a replay on its own.
 *
 * <p>The browser fetches the challenge from {@code GET /api/v1/challenge} and the widget submits
 * the solved payload; Keycloak forwards that payload to the verify endpoint and nothing else. The
 * payload is checked here before it is sent: it must be a signed v1 payload and its challenge must
 * carry an expiry that is not too far in the future, so a solution cannot outlive the challenge it
 * belongs to.
 */
final class GatechaServer {

    /** Longest challenge lifetime accepted, in seconds. */
    static final long MAX_CHALLENGE_AGE_SECONDS = 3600;

    private static final String CHALLENGE_PATH = "/api/v1/challenge";
    private static final String VERIFY_PATH = "/api/v1/verify";
    private static final List<String> ALGORITHMS = List.of("SHA-256", "SHA-384", "SHA-512");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HexFormat HEX = HexFormat.of();
    private static final Logger LOG = Logger.getLogger(GatechaServer.class.getName());
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(CONNECT_TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private GatechaServer() {}

    /**
     * The URL the widget fetches the challenge from. {@code serverUrl} is the base URL of the
     * GateCHA instance; a URL that already points at the challenge endpoint is accepted too, and
     * its {@code apiKey} parameter is used when no key is configured separately.
     */
    static String challengeUrl(String serverUrl, String apiKey) {
        return endpoint(serverUrl, apiKey, CHALLENGE_PATH);
    }

    /** The URL Keycloak posts the payload to. */
    static String verifyUrl(String serverUrl, String apiKey) {
        return endpoint(serverUrl, apiKey, VERIFY_PATH);
    }

    /** The base URL of the GateCHA instance, without a trailing slash. */
    static String baseUrl(String serverUrl) {
        String url = serverUrl == null ? "" : serverUrl.trim();
        int question = url.indexOf('?');
        if (question >= 0) {
            url = url.substring(0, question);
        }
        int hash = url.indexOf('#');
        if (hash >= 0) {
            url = url.substring(0, hash);
        }
        if (url.endsWith(CHALLENGE_PATH)) {
            url = url.substring(0, url.length() - CHALLENGE_PATH.length());
        } else if (url.endsWith(VERIFY_PATH)) {
            url = url.substring(0, url.length() - VERIFY_PATH.length());
        }
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        return url;
    }

    /** The API key to use: the configured one, or the one in the server URL's query. */
    static String apiKey(String serverUrl, String apiKey) {
        if (apiKey != null && !apiKey.isBlank()) {
            return apiKey.trim();
        }
        for (String pair : query(serverUrl).split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0 && "apiKey".equals(pair.substring(0, equals))) {
                return pair.substring(equals + 1);
            }
        }
        return "";
    }

    /**
     * True only for a payload GateCHA accepts: a signed v1 payload whose challenge has not
     * expired, and whose expiry is not further away than {@link #MAX_CHALLENGE_AGE_SECONDS}.
     */
    static boolean verify(String serverUrl, String apiKey, String payload, long nowSeconds) {
        if (payload == null || payload.isBlank() || serverUrl == null || serverUrl.isBlank()) {
            return false;
        }
        String key = apiKey(serverUrl, apiKey);
        if (key.isEmpty()) {
            return false;
        }
        JsonNode root;
        try {
            root = JSON.readTree(Base64.getDecoder().decode(payload));
        } catch (Exception e) {
            return false;
        }
        if (root == null || !root.isObject()) {
            return false;
        }
        if (!ALGORITHMS.contains(root.path("algorithm").asText(""))) {
            return false;
        }
        // a signed challenge: without the signature the payload could have been made up
        if (root.path("signature").asText("").isEmpty()) {
            return false;
        }
        if (root.path("challenge").asText("").isEmpty() || root.path("salt").asText("").isEmpty()) {
            return false;
        }
        if (root.path("number").asLong(-1) < 0) {
            return false;
        }
        Long expires = expiry(root.path("salt").asText(""));
        if (expires == null) {
            // no expiry: the challenge could be replayed for as long as the server keeps it
            return false;
        }
        if (expires <= nowSeconds) {
            return false;
        }
        if (expires > nowSeconds + MAX_CHALLENGE_AGE_SECONDS) {
            return false;
        }
        return remoteVerify(endpoint(serverUrl, key, VERIFY_PATH), payload);
    }

    /**
     * Stable key for replay protection of a payload, safe to hold in the single-use store. It is
     * derived from the challenge the solution belongs to, which is the part GateCHA verifies, so
     * changing any other field of the payload cannot make an old solution look new.
     */
    static String replayKey(String payload) {
        try {
            JsonNode root = JSON.readTree(Base64.getDecoder().decode(payload));
            String challenge = root.path("challenge").asText("");
            if (!challenge.isEmpty()) {
                return "v1:" + challenge;
            }
        } catch (Exception ignored) {
            // fall through to the whole payload
        }
        return "payload:" + fingerprint(payload);
    }

    /** The expiry a v1 challenge carries in its salt, or null when it has none. */
    static Long expiry(String salt) {
        int question = salt.indexOf('?');
        if (question < 0) {
            return null;
        }
        for (String pair : salt.substring(question + 1).split("&")) {
            int equals = pair.indexOf('=');
            if (equals < 0 || !"expires".equals(pair.substring(0, equals))) {
                continue;
            }
            try {
                return Long.parseLong(pair.substring(equals + 1));
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    /** Digest of the payload, used when no challenge can be read from it. */
    static String fingerprint(String payload) {
        try {
            return HEX.formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Asks GateCHA whether the solution is valid. A refusal is a normal answer with HTTP 200 and
     * {@code ok:false}, so only that answer passes; every other outcome (transport error, wrong
     * status code, unparsable body) fails the check.
     */
    private static boolean remoteVerify(String verifyUrl, String payload) {
        try {
            String body = JSON.writeValueAsString(Map.of("payload", payload));
            HttpRequest request = HttpRequest.newBuilder(URI.create(verifyUrl))
                    .timeout(REQUEST_TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                LOG.fine(() -> "altcha: gatecha answered HTTP " + response.statusCode());
                return false;
            }
            JsonNode root = JSON.readTree(response.body());
            boolean ok = root != null && root.path("ok").asBoolean(false);
            if (ok) {
                LOG.fine(() -> "altcha: payload verified by gatecha");
            }
            return ok;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception e) {
            LOG.log(Level.FINE, "altcha: gatecha verify request failed", e);
            return false;
        }
    }

    private static String endpoint(String serverUrl, String apiKey, String path) {
        StringBuilder url = new StringBuilder(baseUrl(serverUrl)).append(path);
        String key = apiKey(serverUrl, apiKey);
        if (!key.isEmpty()) {
            url.append("?apiKey=").append(URLEncoder.encode(key, StandardCharsets.UTF_8));
        }
        return url.toString();
    }

    /** The query of a URL, without the leading question mark. */
    private static String query(String serverUrl) {
        String url = serverUrl == null ? "" : serverUrl.trim();
        int question = url.indexOf('?');
        return question < 0 ? "" : url.substring(question + 1);
    }
}
