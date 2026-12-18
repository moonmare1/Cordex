package me.moonmare1.cordex.auth;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Argon2id password hashing (Bouncy Castle implementation, no custom crypto).
 * Hash format: $argon2id$v=19$m=65536,t=3,p=1$salt$hash (Base64 without padding).
 * The number of simultaneous hash computations is limited, because each one uses a lot of memory.
 */
public final class PasswordHasher {

    /** Thrown when no hashing slot became available in time (the server is overloaded). */
    public static final class BusyException extends RuntimeException {
        public BusyException() {
            super("Password hashing is busy");
        }
    }

    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;
    private static final Base64.Encoder B64 = Base64.getEncoder().withoutPadding();

    private final SecureRandom random = new SecureRandom();
    private final Semaphore permits;
    private final int memoryKb;
    private final int iterations;
    private final int parallelism;

    public PasswordHasher(int memoryKb, int iterations, int parallelism, int concurrency) {
        this.memoryKb = Math.max(8192, Math.min(262_144, memoryKb));
        this.iterations = Math.max(1, Math.min(10, iterations));
        this.parallelism = Math.max(1, Math.min(4, parallelism));
        this.permits = new Semaphore(Math.max(1, concurrency), true);
    }

    public String hash(String password) {
        byte[] salt = new byte[SALT_LENGTH];
        random.nextBytes(salt);
        byte[] out = derive(password, salt, memoryKb, iterations, parallelism, HASH_LENGTH);
        String encoded = "$argon2id$v=19$m=" + memoryKb + ",t=" + iterations + ",p=" + parallelism
                + "$" + B64.encodeToString(salt) + "$" + B64.encodeToString(out);
        Arrays.fill(out, (byte) 0);
        return encoded;
    }

    /** Checks a password against a stored hash string; any malformed hash simply does not match. */
    public boolean verify(String password, String encoded) {
        try {
            String[] parts = encoded.split("\\$");
            if (parts.length != 6 || !parts[1].equals("argon2id") || !parts[2].equals("v=19")) {
                return false;
            }
            int m = 0;
            int t = 0;
            int p = 0;
            for (String kv : parts[3].split(",")) {
                String[] pair = kv.split("=");
                if (pair.length != 2) return false;
                switch (pair[0]) {
                    case "m" -> m = Integer.parseInt(pair[1]);
                    case "t" -> t = Integer.parseInt(pair[1]);
                    case "p" -> p = Integer.parseInt(pair[1]);
                    default -> { return false; }
                }
            }
            if (m < 8192 || m > 262_144 || t < 1 || t > 10 || p < 1 || p > 4) return false;
            byte[] salt = Base64.getDecoder().decode(parts[4]);
            byte[] expected = Base64.getDecoder().decode(parts[5]);
            if (expected.length < 16 || expected.length > 64) return false;
            byte[] actual = derive(password, salt, m, t, p, expected.length);
            boolean ok = MessageDigest.isEqual(actual, expected);
            Arrays.fill(actual, (byte) 0);
            return ok;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private byte[] derive(String password, byte[] salt, int m, int t, int p, int length) {
        byte[] pw = password.getBytes(StandardCharsets.UTF_8);
        boolean acquired = false;
        try {
            acquired = permits.tryAcquire(30, TimeUnit.SECONDS);
            if (!acquired) {
                throw new BusyException();
            }
            Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withIterations(t)
                    .withMemoryAsKB(m)
                    .withParallelism(p)
                    .withSalt(salt)
                    .build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(params);
            byte[] out = new byte[length];
            generator.generateBytes(pw, out);
            return out;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BusyException();
        } finally {
            Arrays.fill(pw, (byte) 0);
            if (acquired) {
                permits.release();
            }
        }
    }
}
