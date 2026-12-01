package io.github.allen0099.keycloak.altcha;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
 * the solved payload. Keycloak checks the payload itself first ({@link #solvedChallenge}), records
 * its challenge as used, and only then forwards it to the verify endpoint ({@link #verify}).
 */
final class GatechaServer {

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
     * GateCHA instance; a URL that already points at the challenge endpoint is accepted too.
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

    /**
     * The local half of the check, made before GateCHA is asked: a signed v1 payload whose number
     * solves its challenge, and whose challenge has not expired and expires no further away than
     * {@link AltchaStep#MAX_TTL}, so the single-use entry always outlives it. Returns the replay key
     * (derived from the challenge, which the signature covers, so changing any other field cannot
     * make an old solution look new), or null when the payload fails.
     *
     * <p>A payload that fails here never reaches GateCHA, so it cannot use up the verify rate
     * limit GateCHA applies to this Keycloak.
     */
    static String solvedChallenge(String payload, long nowSeconds) {
        if (payload == null || payload.isBlank()) {
            return null;
        }
        JsonNode root;
        try {
            root = JSON.readTree(Base64.getDecoder().decode(payload));
        } catch (Exception e) {
            return null;
        }
        if (root == null || !root.isObject()) {
            return null;
        }
        String algorithm = root.path("algorithm").asText("");
        String challenge = root.path("challenge").asText("");
        String salt = root.path("salt").asText("");
        JsonNode number = root.path("number");
        if (!ALGORITHMS.contains(algorithm)
                || challenge.isEmpty()
                || salt.isEmpty()
                || !number.canConvertToLong()
                || !number.isIntegralNumber()
                || number.asLong() < 0
                // a signed challenge: without the signature the payload could have been made up
                || root.path("signature").asText("").isEmpty()) {
            return null;
        }
        Long expires = expiry(salt);
        // no expiry: the challenge could be replayed for as long as the server keeps it
        if (expires == null || expires <= nowSeconds || expires > nowSeconds + AltchaStep.MAX_TTL) {
            return null;
        }
        if (!challenge.equals(hashHex(algorithm, salt + number.asLong()))) {
            return null;
        }
        return "v1:" + challenge;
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

    /**
     * Asks GateCHA whether the solution is valid. A refusal is a normal answer with HTTP 200 and
     * {@code ok:false}, so only {@code ok:true} passes; every other outcome (transport error, wrong
     * status code such as 429 for an exhausted rate limit, unparsable body) fails the check.
     *
     * <p>GateCHA rate-limits verify calls per source address and key. Every call comes from
     * Keycloak, so with no {@code verifySecret} all visitors share one budget. With the key's
     * verify secret, the visitor's {@code clientIp} is reported and GateCHA counts per visitor.
     */
    static boolean verify(String serverUrl, String apiKey, String verifySecret, String clientIp, String payload) {
        String key = trimmed(apiKey);
        String secret = trimmed(verifySecret);
        if (trimmed(serverUrl).isEmpty() || key.isEmpty() || payload == null) {
            return false;
        }
        try {
            ObjectNode body = JSON.createObjectNode().put("payload", payload);
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(endpoint(serverUrl, key, VERIFY_PATH)))
                    .timeout(REQUEST_TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json");
            if (!secret.isEmpty()) {
                request.header("Authorization", "Bearer " + secret);
                if (clientIp != null && !clientIp.isBlank()) {
                    body.put("client_ip", clientIp);
                }
            }
            HttpResponse<String> response = CLIENT.send(
                    request.POST(HttpRequest.BodyPublishers.ofString(
                                    JSON.writeValueAsString(body), StandardCharsets.UTF_8))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                LOG.warning(() -> "altcha: gatecha answered HTTP " + response.statusCode()
                        + (response.statusCode() == 429 ? " (rate limited; see altchaVerifySecret)" : ""));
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
            LOG.warning(() -> "altcha: gatecha verify request failed: " + e);
            return false;
        }
    }

    private static String hashHex(String algorithm, String data) {
        try {
            return HEX.formatHex(MessageDigest.getInstance(algorithm).digest(data.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String endpoint(String serverUrl, String apiKey, String path) {
        StringBuilder url = new StringBuilder(baseUrl(serverUrl)).append(path);
        String key = trimmed(apiKey);
        if (!key.isEmpty()) {
            url.append("?apiKey=").append(URLEncoder.encode(key, StandardCharsets.UTF_8));
        }
        return url.toString();
    }

    private static String trimmed(String value) {
        return value == null ? "" : value.trim();
    }
}
