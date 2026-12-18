package me.moonmare1.cordex.security;

import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;

import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Security journal. Events are written to the database on a separate thread through a bounded queue,
 * so logging never blocks the game thread. Never pass passwords, codes or tokens here.
 */
public final class SecurityLog {

    public enum Level { INFO, WARNING, HIGH, CRITICAL }

    public enum Type {
        SYSTEM_START,
        SYSTEM_STOP,
        CODE_ISSUED,
        LINK_SUCCESS,
        LINK_FAILED,
        LINK_CONFLICT,
        ACCOUNT_LOCKED,
        MANUAL_LINK,
        UNLINK,
        PREMIUM_ENABLED,
        PREMIUM_VERIFIED,
        PREMIUM_FAILED,
        PREMIUM_DISABLED,
        RECOVERY_REQUESTED,
        RECOVERY_PROOF_SHOWN,
        RECOVERY_PROOF_OK,
        RECOVERY_PROOF_FAILED,
        RECOVERY_APPROVED,
        RECOVERY_DENIED,
        RECOVERY_CANCELLED,
        REGISTER_SUCCESS,
        REGISTER_FAILED,
        LOGIN_SUCCESS,
        LOGIN_FAILED,
        LOGIN_BLOCKED,
        PASSWORD_CHANGED,
        PASSWORD_CHANGE_FAILED,
        PASSWORD_RESET,
        DUPLICATE_LOGIN,
        AUTH_BYPASS,
        ERROR
    }

    private static final int QUEUE_SIZE = 5000;

    private final Cordex plugin;
    private final DatabaseManager db;
    private final ThreadPoolExecutor executor;
    private final AtomicLong dropped = new AtomicLong();

    public SecurityLog(Cordex plugin, DatabaseManager db) {
        this.plugin = plugin;
        this.db = db;
        this.executor = new ThreadPoolExecutor(
                1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(QUEUE_SIZE),
                r -> {
                    Thread t = new Thread(r, "Cordex-SecurityLog");
                    t.setDaemon(true);
                    return t;
                },
                (r, ex) -> dropped.incrementAndGet());
    }

    public void log(Level level, Type type, UUID uuid, String discordId,
                    String source, String result, String details) {
        long ts = System.currentTimeMillis();
        String uuidStr = uuid == null ? null : uuid.toString();
        String discord = sanitize(discordId, 32);
        String src = sanitize(source, 64);
        String res = sanitize(result, 64);
        String det = sanitize(details, 200);
        String lvl = level.name();
        String typ = type.name();

        if (level != Level.INFO) {
            String line = "[security] " + lvl + " " + typ
                    + (uuidStr != null ? " uuid=" + uuidStr : "")
                    + (discord != null ? " discord=" + discord : "")
                    + " result=" + res
                    + (det != null ? " (" + det + ")" : "");
            if (level == Level.WARNING) {
                plugin.getLogger().warning(line);
            } else {
                plugin.getLogger().severe(line);
            }
        }

        plugin.notifyLogChannel(level, type, uuidStr, discord, res, det);

        executor.execute(() -> {
            try {
                db.insertSecurityEvent(ts, lvl, typ, uuidStr, discord, src, res, det);
            } catch (Exception e) {
                plugin.logError("Could not write to the security log", e);
            }
        });
    }

    public void shutdown() {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(3, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        long lost = dropped.get();
        if (lost > 0) {
            plugin.getLogger().warning(lost + " security log events were dropped (queue full or shutting down).");
        }
    }

    /** Removes control characters and caps the length of strings that may come from outside. */
    private static String sanitize(String s, int max) {
        if (s == null) return null;
        StringBuilder sb = new StringBuilder(Math.min(s.length(), max));
        for (int i = 0; i < s.length() && sb.length() < max; i++) {
            char c = s.charAt(i);
            if (c >= 0x20 && c != 0x7f) sb.append(c);
        }
        return sb.toString();
    }
}
