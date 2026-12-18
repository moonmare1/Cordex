package me.moonmare1.cordex.premium;

import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.discord.DiscordBot;
import me.moonmare1.cordex.security.AttemptLimiter;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import org.bukkit.Bukkit;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Licence check for servers with online-mode=false.
 *
 * A player may switch on "licensed login" for his nickname (/premium on). From then on, when somebody connects with
 * that nickname, the login handshake is run like an online-mode server would do it: the client must prove with
 * Mojang's session server that it owns the licensed account (and the same account that was recorded when the mode
 * was switched on). If the proof succeeds the password is skipped. In every other case (no proof, Mojang
 * unavailable, anything unexpected) the player simply enters his password: the password is never removed.
 *
 * Players who did not switch the mode on are never touched.
 */
public final class PremiumService {

    public record Entry(UUID accountUuid, String name, UUID premiumUuid, boolean active) {}

    private record Verified(String ip, long expiresAt) {}

    private static final long VERIFIED_TTL_MS = 30_000L;
    private static final long SKIP_TTL_MS = 2 * 60_000L;
    private static final long MOJANG_DOWN_MS = 60_000L;

    private final Cordex plugin;
    private final MojangApi mojang;
    private final SecureRandom random = new SecureRandom();
    private final ConcurrentHashMap<String, Entry> registry = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Verified> verified = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> skipUntil = new ConcurrentHashMap<>();
    private final AttemptLimiter failedByIp;
    private final boolean verifyIp;
    private volatile long mojangDownUntil;
    private volatile boolean running;
    private KeyPair keyPair;
    private ConnectionInjector injector;

    public PremiumService(Cordex plugin) {
        this.plugin = plugin;
        this.mojang = new MojangApi(plugin.getConfig().getInt("premium.mojang-timeout-seconds", 5));
        this.failedByIp = new AttemptLimiter(plugin.getConfig().getInt("premium.ip-max-failures", 10), 5 * 60_000L);
        this.verifyIp = plugin.getConfig().getBoolean("premium.verify-ip", true);
    }

    // ------------------------------------------------------------- lifecycle

    /** Starts the module. On any problem it stays off and everybody keeps using passwords. */
    public boolean start() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(1024);
            keyPair = generator.generateKeyPair();
            for (DatabaseManager.PremiumRow row : plugin.getDatabase().listPremium()) {
                registry.put(key(row.name()), new Entry(row.uuid(), row.name(), row.premiumUuid(), row.active()));
            }
            injector = new ConnectionInjector(this);
            injector.install();
            running = true;
            plugin.getLogger().info("Licence check module is on (" + registry.size()
                    + " account(s) use licensed login). Everybody else keeps using passwords.");
            return true;
        } catch (Throwable t) {
            plugin.logError("The licence check module could not start; everybody keeps using passwords", t);
            stop();
            return false;
        }
    }

    public void stop() {
        running = false;
        if (injector != null) {
            injector.uninstall();
            injector = null;
        }
    }

    public boolean isRunning() {
        return running;
    }

    // -------------------------------------------------------------- registry

    private static String key(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    public Entry get(String name) {
        return registry.get(key(name));
    }

    public void put(Entry entry) {
        registry.put(key(entry.name()), entry);
    }

    public void forget(String name) {
        registry.remove(key(name));
    }

    MojangApi mojang() {
        return mojang;
    }

    public java.util.concurrent.CompletableFuture<UUID> lookupUuid(String name) {
        return mojang.lookupUuid(name);
    }

    // ------------------------------------------- called by the login handshake

    KeyPair keyPair() {
        return keyPair;
    }

    byte[] newToken() {
        byte[] token = new byte[4];
        random.nextBytes(token);
        return token;
    }

    boolean verifyIp() {
        return verifyIp;
    }

    long timeoutMillis() {
        return Math.max(2, plugin.getConfig().getInt("premium.mojang-timeout-seconds", 5)) * 1000L;
    }

    /** Should the login of this nickname go through the licence handshake? Cheap, runs on a network thread. */
    boolean shouldChallenge(String name, String ip) {
        if (!running || !registry.containsKey(key(name))) return false;
        long now = System.currentTimeMillis();
        if (now < mojangDownUntil) return false;
        Long skip = skipUntil.get(key(name) + "|" + ip);
        if (skip != null && skip > now) return false;
        return failedByIp.remainingLockMs(ip) == 0;
    }

    /** Is this the account that was recorded when the licensed mode was switched on? */
    boolean acceptProfile(String name, MojangApi.VerifiedProfile profile) {
        Entry entry = registry.get(key(name));
        return entry != null && profile != null
                && profile.name().equalsIgnoreCase(name)
                && profile.uuid().equals(entry.premiumUuid());
    }

    /** A licence check has just started for this nickname. */
    void onChallengeStarted(String name, String ip) {
        if (plugin.getConfig().getBoolean("premium.log-started", true)) {
            channelLog("premium-log-started", name, ip, null);
        }
    }

    void onVerified(String name, String ip) {
        Entry entry = registry.get(key(name));
        if (entry == null) return;
        channelLog("premium-log-verified", name, ip, null);
        verified.put(key(name), new Verified(ip, System.currentTimeMillis() + VERIFIED_TTL_MS));
        failedByIp.registerSuccess(ip);
        plugin.getSecurityLog().log(Level.INFO, Type.PREMIUM_VERIFIED, entry.accountUuid(), null,
                "minecraft", "ok", "name=" + entry.name());
        if (!plugin.isEnabled()) return;
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                plugin.getDatabase().markPremiumVerified(entry.accountUuid());
                if (!entry.active()) {
                    registry.put(key(name), new Entry(entry.accountUuid(), entry.name(), entry.premiumUuid(), true));
                }
            } catch (Exception e) {
                plugin.logError("Could not save the licence check result", e);
            }
        });
    }

    /** The handshake did not succeed. The player is not blamed: on the next attempt he is asked for the password. */
    void onFailed(String name, String ip, String reason, boolean mojangProblem) {
        long now = System.currentTimeMillis();
        skipUntil.put(key(name) + "|" + ip, now + SKIP_TTL_MS);
        if (mojangProblem) {
            mojangDownUntil = now + MOJANG_DOWN_MS;
        } else {
            failedByIp.registerFailure(ip);
        }
        Entry entry = registry.get(key(name));
        plugin.getSecurityLog().log(Level.WARNING, Type.PREMIUM_FAILED, entry == null ? null : entry.accountUuid(), null,
                "minecraft", reason, "name=" + name);
        String messageKey = switch (reason) {
            case "mojang_unavailable" -> "premium-log-failed-mojang";
            case "not_verified_by_mojang" -> "premium-log-failed-not-verified";
            case "different_account" -> "premium-log-failed-different";
            default -> "premium-log-error";
        };
        channelLog(messageKey, name, ip, reason);
    }

    /** The client closed the connection while it was asked to prove the account (typical for an unlicensed client). */
    void onAborted(String name, String ip) {
        skipUntil.put(key(name) + "|" + ip, System.currentTimeMillis() + SKIP_TTL_MS);
        Entry entry = registry.get(key(name));
        plugin.getSecurityLog().log(Level.INFO, Type.PREMIUM_FAILED, entry == null ? null : entry.accountUuid(), null,
                "minecraft", "client_did_not_answer", "name=" + name);
        channelLog("premium-log-aborted", name, ip, null);
    }

    // ------------------------------------------------------ Discord channel

    /** The player entered the server without a password thanks to a confirmed licence. */
    public void logJoined(String name) {
        channelLog("premium-log-joined", name, null, null);
    }

    public void logEnabled(String name) {
        channelLog("premium-log-enabled", name, null, null);
    }

    /** by: who switched it off ("player" or the admin's name). */
    public void logDisabled(String name, String by) {
        channelLog("premium-log-disabled", name, null, by);
    }

    /**
     * Posts one line about the licence check into the separate Discord channel (premium.log-channel-id).
     * Texts are in config.yml (messages.premium-log-*). Safe to call from any thread; nothing happens if no
     * channel is set. The nickname always belongs to a registered account, so it is safe to print.
     */
    private void channelLog(String messageKey, String name, String ip, String extra) {
        String channelId = plugin.cfg("premium.log-channel-id", "");
        DiscordBot bot = plugin.getDiscordBot();
        if (channelId.isBlank() || bot == null) return;
        String text = plugin.cfg("messages." + messageKey, "")
                .replace("%player%", name)
                .replace("%reason%", extra == null ? "" : extra)
                .replace("%by%", extra == null ? "" : extra);
        if (text.isBlank()) return;
        if (ip != null && plugin.getConfig().getBoolean("logging.record-ip", false)) {
            text += " (IP `" + ip + "`)";
        }
        bot.sendToChannel(channelId, text);
    }

    String failureMessage() {
        return plugin.cfg("messages.premium-failed-kick", "").replaceAll("[§&][0-9a-fk-orA-FK-OR]", "");
    }

    // --------------------------------- called by the pre-login listener (Bukkit)

    /** Takes the "verified by Mojang" mark of a connection. It is single use and bound to the player's IP address. */
    public boolean claimVerified(String name, String ip) {
        Verified v = verified.remove(key(name));
        return v != null && v.expiresAt() >= System.currentTimeMillis() && v.ip().equals(ip);
    }

    public void cleanup() {
        long now = System.currentTimeMillis();
        verified.entrySet().removeIf(e -> e.getValue().expiresAt() < now);
        skipUntil.entrySet().removeIf(e -> e.getValue() < now);
        failedByIp.cleanup();
    }

    public List<Entry> entries() {
        return List.copyOf(registry.values());
    }
}
