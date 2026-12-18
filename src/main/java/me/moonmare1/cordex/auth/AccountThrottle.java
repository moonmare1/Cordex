package me.moonmare1.cordex.auth;

import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Slows down password guessing for an account WITHOUT locking it: after a few failures every next attempt
 * is delayed (up to 30 s). The real owner can still log in, so nobody can lock out someone else's account.
 */
public final class AccountThrottle {

    private record State(int fails, long lastFail) {}

    private static final long WINDOW_MS = 10 * 60_000L;
    private static final long MAX_DELAY_MS = 30_000L;

    private final ConcurrentHashMap<UUID, State> states = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, Long> lastNotify = new ConcurrentHashMap<>();

    public long delayMs(UUID uuid) {
        State s = states.get(uuid);
        if (s == null || System.currentTimeMillis() - s.lastFail() > WINDOW_MS || s.fails() < 2) {
            return 0;
        }
        return Math.min(MAX_DELAY_MS, 1000L << Math.min(s.fails() - 2, 5));
    }

    public void fail(UUID uuid) {
        long now = System.currentTimeMillis();
        states.compute(uuid, (k, old) ->
                (old == null || now - old.lastFail() > WINDOW_MS) ? new State(1, now) : new State(old.fails() + 1, now));
    }

    /** Number of recent failed attempts (within the last 10 minutes). */
    public int failCount(UUID uuid) {
        State s = states.get(uuid);
        if (s == null || System.currentTimeMillis() - s.lastFail() > WINDOW_MS) return 0;
        return s.fails();
    }

    /** True at most once per 10 minutes per account: used to avoid spamming the owner with warnings. */
    public boolean shouldNotify(UUID uuid) {
        long now = System.currentTimeMillis();
        boolean[] notify = {false};
        lastNotify.compute(uuid, (k, old) -> {
            if (old == null || now - old > WINDOW_MS) {
                notify[0] = true;
                return now;
            }
            return old;
        });
        return notify[0];
    }

    public void reset(UUID uuid) {
        states.remove(uuid);
    }

    public void cleanup() {
        long now = System.currentTimeMillis();
        states.entrySet().removeIf(e -> now - e.getValue().lastFail() > WINDOW_MS);
        lastNotify.entrySet().removeIf(e -> now - e.getValue() > WINDOW_MS);
    }
}
