package me.moonmare1.cordex.premium;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;

/** The two official Mojang web services used by the licence check. All calls are asynchronous. */
final class MojangApi {

    /** A profile confirmed by Mojang. */
    record VerifiedProfile(UUID uuid, String name) {}

    private record CachedLookup(UUID uuid, long expiresAt) {}

    private static final long FOUND_TTL_MS = 10 * 60_000L;
    private static final long NOT_FOUND_TTL_MS = 2 * 60_000L;

    private final HttpClient client;
    private final Duration timeout;
    private final Semaphore concurrency = new Semaphore(8);
    private final ConcurrentHashMap<String, CachedLookup> lookups = new ConcurrentHashMap<>();

    MojangApi(int timeoutSeconds) {
        this.timeout = Duration.ofSeconds(Math.max(2, timeoutSeconds));
        this.client = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    /**
     * Completes with the UUID of the licensed account that owns this nickname, or null if there is none.
     * Completes exceptionally if Mojang could not be reached or answered with an error.
     */
    CompletableFuture<UUID> lookupUuid(String name) {
        String key = name.toLowerCase(java.util.Locale.ROOT);
        CachedLookup cached = lookups.get(key);
        if (cached != null && cached.expiresAt() > System.currentTimeMillis()) {
            return CompletableFuture.completedFuture(cached.uuid());
        }
        URI uri = URI.create("https://api.mojang.com/users/profiles/minecraft/"
                + URLEncoder.encode(name, StandardCharsets.UTF_8));
        return send(uri).thenApply(response -> {
            int status = response.statusCode();
            if (status == 200) {
                UUID uuid = parseId(JsonParser.parseString(response.body()).getAsJsonObject());
                lookups.put(key, new CachedLookup(uuid, System.currentTimeMillis() + FOUND_TTL_MS));
                return uuid;
            }
            if (status == 204 || status == 404) {
                lookups.put(key, new CachedLookup(null, System.currentTimeMillis() + NOT_FOUND_TTL_MS));
                return null;
            }
            throw new IllegalStateException("Mojang answered HTTP " + status);
        });
    }

    /**
     * Asks the session server whether the client has really joined with this server hash (proof of ownership of the
     * account). Completes with null if Mojang says "no"; exceptionally if Mojang could not be reached.
     */
    CompletableFuture<VerifiedProfile> hasJoined(String name, String serverHash, String ip) {
        StringBuilder url = new StringBuilder("https://sessionserver.mojang.com/session/minecraft/hasJoined?username=")
                .append(URLEncoder.encode(name, StandardCharsets.UTF_8))
                .append("&serverId=").append(URLEncoder.encode(serverHash, StandardCharsets.UTF_8));
        if (ip != null) {
            url.append("&ip=").append(URLEncoder.encode(ip, StandardCharsets.UTF_8));
        }
        return send(URI.create(url.toString())).thenApply(response -> {
            int status = response.statusCode();
            if (status == 200) {
                JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                return new VerifiedProfile(parseId(json), json.get("name").getAsString());
            }
            if (status == 204 || status == 403) {
                return null;
            }
            throw new IllegalStateException("Mojang answered HTTP " + status);
        });
    }

    private CompletableFuture<HttpResponse<String>> send(URI uri) {
        if (!concurrency.tryAcquire()) {
            return CompletableFuture.failedFuture(new IOException("Too many simultaneous Mojang requests"));
        }
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("User-Agent", "Cordex")
                .GET()
                .build();
        return client.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .whenComplete((r, t) -> concurrency.release());
    }

    private static UUID parseId(JsonObject json) {
        String id = json.get("id").getAsString();
        return UUID.fromString(id.replaceFirst(
                "(\\p{XDigit}{8})(\\p{XDigit}{4})(\\p{XDigit}{4})(\\p{XDigit}{4})(\\p{XDigit}+)", "$1-$2-$3-$4-$5"));
    }
}
