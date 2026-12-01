package io.github.allen0099.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * Checks the GateCHA integration against a running GateCHA server. Set GATECHA_URL and
 * GATECHA_API_KEY to run it; without them the test is skipped.
 */
class GatechaLiveTest {

    static final ObjectMapper JSON = new ObjectMapper();
    static final HexFormat HEX = HexFormat.of();

    @Test
    void theWidgetFormatIsAcceptedByGatecha() throws Exception {
        String base = System.getenv("GATECHA_URL");
        String apiKey = System.getenv("GATECHA_API_KEY");
        Assumptions.assumeTrue(base != null && !base.isBlank(), "GATECHA_URL is not set");
        Assumptions.assumeTrue(apiKey != null && !apiKey.isBlank(), "GATECHA_API_KEY is not set");
        HttpClient client = HttpClient.newHttpClient();

        HttpResponse<String> challengeResponse = client.send(
                HttpRequest.newBuilder(URI.create(base + "/api/v1/challenge?apiKey=" + apiKey))
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        System.out.println("challenge: " + challengeResponse.body());
        JsonNode challenge = JSON.readTree(challengeResponse.body());
        String salt = challenge.path("salt").asText();
        String expected = challenge.path("challenge").asText();
        String algorithm = challenge.path("algorithm").asText("SHA-256");
        String signature = challenge.path("signature").asText();

        // what the widget does for a v1 challenge: find the counter whose hash is the challenge
        long number = -1;
        for (long c = 0; c <= challenge.path("maxNumber").asLong(100000); c++) {
            byte[] digest = MessageDigest.getInstance(algorithm).digest((salt + c).getBytes(StandardCharsets.UTF_8));
            if (HEX.formatHex(digest).equals(expected)) {
                number = c;
                break;
            }
        }
        System.out.println("solved number: " + number);
        assertTrue(number >= 0, "solved");

        String json = "{\"algorithm\":\"" + algorithm + "\",\"challenge\":\"" + expected + "\",\"number\":" + number
                + ",\"salt\":\"" + salt + "\",\"signature\":\"" + signature + "\",\"took\":1}";
        String payload = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
        System.out.println("payload: " + payload);

        long now = System.currentTimeMillis() / 1000;
        assertTrue(GatechaServer.solvedChallenge(payload, now) != null, "the local check passes");
        assertTrue(GatechaServer.verify(base, apiKey, "", "", payload), "gatecha accepts the solution");
        assertFalse(GatechaServer.verify(base, apiKey, "", "", payload), "gatecha refuses the replay");
    }
}
