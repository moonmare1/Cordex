package me.moonmare1.cordex.auth;

import java.util.Map;
import java.util.UUID;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory state of who is online, who is in the middle of authentication and who has passed it
 * but has not yet joined the world. All collections are thread-safe (used from netty/async threads).
 */
public final class SessionRegistry {

    /** How long a successful authentication stays valid until the player actually joins. */
    private static final long AUTH_VALID_MS = 60_000L;

    private final Set<UUID> online = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Long> authenticating = new ConcurrentHashMap<>();
    private final Map<UUID, Long> authenticated = new ConcurrentHashMap<>();
    private final Map<UUID, String> loginIps = new ConcurrentHashMap<>();
    private final Map<UUID, Long> premiumVerified = new ConcurrentHashMap<>();

    /** True if this player is in the game or currently authenticating (a new connection must be refused). */
    public boolean isBusy(UUID uuid) {
        if (online.contains(uuid)) return true;
        Long exp = authenticating.get(uuid);
        return exp != null && exp > System.currentTimeMillis();
    }

    /** Starts authentication. Returns false if the player is already online or already authenticating. */
    public boolean tryBeginAuth(UUID uuid, long ttlMs) {
        if (online.contains(uuid)) return false;
        long now = System.currentTimeMillis();
        boolean[] started = {false};
        authenticating.compute(uuid, (k, exp) -> {
            if (exp != null && exp > now) return exp;
            started[0] = true;
            return now + ttlMs;
        });
        return started[0];
    }

    public void endAuth(UUID uuid) {
        authenticating.remove(uuid);
    }

    /** Authentication succeeded: the player may now join the world within the next minute. */
    public void markAuthenticated(UUID uuid) {
        long exp = System.currentTimeMillis() + AUTH_VALID_MS;
        authenticated.put(uuid, exp);
        authenticating.put(uuid, exp); // keep the nick reserved until the player joins
    }

    /** One-time check at world join. */
    public boolean consumeAuthenticated(UUID uuid) {
        Long exp = authenticated.remove(uuid);
        return exp != null && exp >= System.currentTimeMillis();
    }

    /** The connection of this player has proven with Mojang that he owns the licensed account (valid one minute). */
    public void markPremiumVerified(UUID uuid) {
        premiumVerified.put(uuid, System.currentTimeMillis() + AUTH_VALID_MS);
    }

    /** One-time check used instead of the password prompt. */
    public boolean consumePremiumVerified(UUID uuid) {
        Long exp = premiumVerified.remove(uuid);
        return exp != null && exp >= System.currentTimeMillis();
    }

    public void markOnline(UUID uuid) { online.add(uuid); }

    public void markOffline(UUID uuid) { online.remove(uuid); }

    public boolean isOnline(UUID uuid) { return online.contains(uuid); }

    public void setIp(UUID uuid, String ip) {
        if (ip == null) loginIps.remove(uuid); else loginIps.put(uuid, ip);
    }

    public String getIp(UUID uuid) { return loginIps.get(uuid); }

    public void clearIp(UUID uuid) { loginIps.remove(uuid); }

    public void cleanup() {
        long now = System.currentTimeMillis();
        authenticated.entrySet().removeIf(e -> e.getValue() < now);
        authenticating.entrySet().removeIf(e -> e.getValue() < now);
        premiumVerified.entrySet().removeIf(e -> e.getValue() < now);
    }
}
