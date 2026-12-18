package me.moonmare1.cordex.security;

import java.util.concurrent.ConcurrentHashMap;

/** Counts wrong code attempts per Discord account and locks the account for a while. */
public class AttemptLimiter {

    private record State(int fails, long lastFail, long lockedUntil) {}

    private final ConcurrentHashMap<String, State> states = new ConcurrentHashMap<>();
    private final int maxAttempts;
    private final long lockoutMs;

    public AttemptLimiter(int maxAttempts, long lockoutMs) {
        this.maxAttempts = Math.max(1, maxAttempts);
        this.lockoutMs = Math.max(1000L, lockoutMs);
    }

    /** Milliseconds left on the lock, or 0 if not locked. */
    public long remainingLockMs(String id) {
        State s = states.get(id);
        if (s == null) return 0;
        return Math.max(0, s.lockedUntil() - System.currentTimeMillis());
    }

    /** Registers a failed attempt. Returns true if the account is now locked. */
    public boolean registerFailure(String id) {
        long now = System.currentTimeMillis();
        State s = states.compute(id, (k, old) -> {
            int fails = 1;
            // old failures expire after one lockout period without new ones
            if (old != null && now - old.lastFail() <= lockoutMs) {
                fails = old.fails() + 1;
            }
            if (fails >= maxAttempts) {
                return new State(0, now, now + lockoutMs);
            }
            return new State(fails, now, 0);
        });
        return s.lockedUntil() > now;
    }

    public void registerSuccess(String id) {
        states.remove(id);
    }

    public void cleanup() {
        long now = System.currentTimeMillis();
        states.entrySet().removeIf(e ->
                e.getValue().lockedUntil() <= now && now - e.getValue().lastFail() > lockoutMs);
    }
}
