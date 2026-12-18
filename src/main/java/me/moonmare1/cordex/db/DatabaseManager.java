package me.moonmare1.cordex.db;

import me.moonmare1.cordex.Cordex;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class DatabaseManager {

    /** No O, 0, I, 1 — easy to confuse. */
    public static final String CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final int SCHEMA_VERSION = 6;

    public enum Status { SUCCESS, INVALID_CODE, DISCORD_ALREADY_LINKED, PLAYER_ALREADY_LINKED, RELINK_BLOCKED }

    /**
     * playerName: the bound player (SUCCESS), the player already linked to this Discord account
     * (DISCORD_ALREADY_LINKED) or the code owner (PLAYER_ALREADY_LINKED). uuid: the code owner.
     */
    public record ConsumeResult(Status status, String playerName, String uuid) {}

    public record IssuedCode(String code, boolean created) {}

    public record SecurityRow(long id, long ts, String level, String type,
                              String uuid, String discordId, String source, String result, String details) {}

    public enum ManualResult { OK, PLAYER_LINKED, DISCORD_LINKED }

    /** Everything /account shows. uuid may be null (manual binding whose UUID is not known yet). */
    public record AccountInfo(String uuid, String playerName, String discordId, long verifiedAt,
                              long lastLoginAt, boolean hasPassword, long passwordChangedAt) {}

    public record UnlinkResult(String playerName, String uuid) {}

    public record HistoryRow(long ts, String type, String result) {}

    /** A player who switched on licensed login. premiumUuid is the Mojang account recorded at that moment. */
    public record PremiumRow(UUID uuid, String name, UUID premiumUuid, boolean active) {}

    // ---- recovery of access (new Discord account takes over an existing binding) ----

    /** proofCode is a secret: never log it, never show it to anybody but the player in game. */
    public record RecoveryRequest(long id, String uuid, String playerName, String oldDiscordId, String newDiscordId,
                                  String proofCode, String status, int proofAttempts,
                                  long createdAt, long expiresAt, long proofShownAt) {}

    public enum RecoveryStartStatus { OK, NOT_FOUND, NO_PASSWORD, ALREADY_LINKED, OWN_ACTIVE, TARGET_ACTIVE, COOLDOWN }

    public record RecoveryStartResult(RecoveryStartStatus status, RecoveryRequest request, long waitMs) {}

    public enum RecoveryConfirmStatus { OK, NO_REQUEST, WRONG_CODE, TOO_MANY }

    public record RecoveryConfirmResult(RecoveryConfirmStatus status, RecoveryRequest request, int attemptsLeft) {}

    public enum RecoveryDecisionStatus { OK, NOT_FOUND, NOT_PENDING, EXPIRED, BINDING_CHANGED, NEW_ALREADY_LINKED }

    public record RecoveryDecisionResult(RecoveryDecisionStatus status, RecoveryRequest request) {}

    private static final String RECOVERY_COLS = "id, uuid, player_name, old_discord_id, new_discord_id, proof_code, "
            + "status, proof_attempts, created_at, expires_at, proof_shown_at";
    private static final String ACTIVE = "('PENDING_PROOF','AWAITING_ADMIN')";

    private final Cordex plugin;
    private final SecureRandom random = new SecureRandom();
    private Connection connection;

    public DatabaseManager(Cordex plugin) {
        this.plugin = plugin;
    }

    // ------------------------------------------------------------------ setup

    public synchronized void connect() throws Exception {
        File dbFile = new File(plugin.getDataFolder(), "auth.db");
        connection = DriverManager.getConnection("jdbc:sqlite:" + dbFile.getAbsolutePath());
        migrate(dbFile);
    }

    private void migrate(File dbFile) throws Exception {
        int version = queryInt("PRAGMA user_version");
        if (version >= SCHEMA_VERSION) {
            return;
        }

        boolean legacy = version < 1 && tableExists("verified_players") && !tableHasColumn("verified_players", "uuid");
        if (legacy) {
            backup(dbFile, "auth.db.bak-1.0.0");
        } else if (version == 1) {
            backup(dbFile, "auth.db.bak-schema1");
        } else if (version == 2) {
            backup(dbFile, "auth.db.bak-schema2");
        } else if (version == 3) {
            backup(dbFile, "auth.db.bak-schema3");
        } else if (version == 4) {
            backup(dbFile, "auth.db.bak-schema4");
        } else if (version == 5) {
            backup(dbFile, "auth.db.bak-schema5");
        }

        connection.setAutoCommit(false);
        try (Statement st = connection.createStatement()) {
            if (version < 1) {
                if (legacy) {
                    st.execute("ALTER TABLE verified_players RENAME TO verified_players_legacy");
                }
                st.execute("DROP TABLE IF EXISTS pending_codes");
                createTablesV1(st);
                if (legacy) {
                    int total = queryInt("SELECT COUNT(*) FROM verified_players_legacy");
                    int copied = st.executeUpdate("""
                        INSERT OR IGNORE INTO verified_players (uuid, player_name, discord_id, verified_at)
                        SELECT NULL, player_name, discord_id, verified_at FROM verified_players_legacy""");
                    plugin.getLogger().info("Migrated " + copied + " of " + total
                            + " bindings to the new schema (UUIDs are filled in on each player's next login).");
                    if (copied < total) {
                        plugin.getLogger().warning((total - copied)
                                + " old bindings were skipped because their Discord ID was already linked to another player.");
                    }
                }
            }
            if (version < 2) {
                createSecurityTables(st);
            }
            if (version < 3) {
                createAuthTables(st);
            }
            if (version < 6) {
                st.execute("""
                    CREATE TABLE IF NOT EXISTS premium_accounts (
                        uuid         TEXT PRIMARY KEY,
                        player_name  TEXT NOT NULL,
                        premium_uuid TEXT NOT NULL,
                        status       TEXT NOT NULL,
                        created_at   INTEGER NOT NULL,
                        verified_at  INTEGER
                    )""");
            }
            if (version < 5) {
                st.execute("""
                    CREATE TABLE IF NOT EXISTS recovery_requests (
                        id              INTEGER PRIMARY KEY AUTOINCREMENT,
                        uuid            TEXT NOT NULL,
                        player_name     TEXT NOT NULL,
                        old_discord_id  TEXT NOT NULL,
                        new_discord_id  TEXT NOT NULL,
                        proof_code      TEXT NOT NULL,
                        status          TEXT NOT NULL,
                        proof_attempts  INTEGER NOT NULL DEFAULT 0,
                        created_at      INTEGER NOT NULL,
                        expires_at      INTEGER NOT NULL,
                        proof_shown_at  INTEGER,
                        decided_at      INTEGER,
                        decided_by      TEXT
                    )""");
                st.execute("CREATE INDEX IF NOT EXISTS idx_rec_uuid ON recovery_requests(uuid, status)");
                st.execute("CREATE INDEX IF NOT EXISTS idx_rec_new ON recovery_requests(new_discord_id, status)");
            }
            if (version < 4) {
                st.execute("ALTER TABLE verified_players ADD COLUMN last_login_at INTEGER");
                st.execute("""
                    CREATE TABLE IF NOT EXISTS relink_blocks (
                        kind  TEXT NOT NULL,
                        id    TEXT NOT NULL,
                        until INTEGER NOT NULL,
                        PRIMARY KEY (kind, id)
                    )""");
            }
            st.execute("PRAGMA user_version = " + SCHEMA_VERSION);
            connection.commit();
        } catch (Exception e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    private void backup(File dbFile, String backupName) throws Exception {
        File backup = new File(plugin.getDataFolder(), backupName);
        if (!backup.exists()) {
            Files.copy(dbFile.toPath(), backup.toPath(), StandardCopyOption.REPLACE_EXISTING);
            plugin.getLogger().info("Database backed up to " + backup.getName() + " before migration.");
        }
    }

    private void createTablesV1(Statement st) throws SQLException {
        st.execute("""
            CREATE TABLE IF NOT EXISTS verified_players (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid        TEXT UNIQUE,
                player_name TEXT NOT NULL,
                discord_id  TEXT NOT NULL UNIQUE,
                verified_at INTEGER NOT NULL
            )""");
        st.execute("CREATE INDEX IF NOT EXISTS idx_verified_name ON verified_players(player_name COLLATE NOCASE)");
        st.execute("""
            CREATE TABLE IF NOT EXISTS pending_codes (
                uuid        TEXT PRIMARY KEY,
                player_name TEXT NOT NULL,
                code        TEXT NOT NULL UNIQUE,
                created_at  INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL
            )""");
    }

    private void createSecurityTables(Statement st) throws SQLException {
        st.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         INTEGER NOT NULL,
                level      TEXT NOT NULL,
                type       TEXT NOT NULL,
                uuid       TEXT,
                discord_id TEXT,
                source     TEXT,
                result     TEXT NOT NULL,
                details    TEXT
            )""");
        st.execute("CREATE INDEX IF NOT EXISTS idx_sec_ts ON security_events(ts)");
        st.execute("CREATE INDEX IF NOT EXISTS idx_sec_uuid ON security_events(uuid)");
        st.execute("CREATE INDEX IF NOT EXISTS idx_sec_discord ON security_events(discord_id)");
    }

    private void createAuthTables(Statement st) throws SQLException {
        st.execute("""
            CREATE TABLE IF NOT EXISTS player_auth (
                uuid          TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                created_at    INTEGER NOT NULL,
                changed_at    INTEGER NOT NULL
            )""");
    }

    private int queryInt(String sql) throws SQLException {
        try (Statement st = connection.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    private boolean tableExists(String table) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?")) {
            ps.setString(1, table);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private boolean tableHasColumn(String table, String column) throws SQLException {
        try (Statement st = connection.createStatement();
             ResultSet rs = st.executeQuery("PRAGMA table_info(" + table + ")")) {
            while (rs.next()) {
                if (column.equalsIgnoreCase(rs.getString("name"))) return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------ login flow

    /**
     * True if this player is bound. Also keeps the stored name up to date and fills in the UUID
     * for bindings that came from the old (name-only) version.
     */
    public synchronized boolean isVerifiedAndSync(UUID uuid, String name) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT id, player_name FROM verified_players WHERE uuid = ?")) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    long id = rs.getLong("id");
                    if (!name.equals(rs.getString("player_name"))) {
                        updateName(id, name);
                    }
                    return true;
                }
            }
        }
        // Binding from the old version: matched by name, UUID is adopted now
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT id FROM verified_players WHERE uuid IS NULL AND player_name = ? COLLATE NOCASE ORDER BY id LIMIT 1")) {
            ps.setString(1, name);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    try (PreparedStatement up = connection.prepareStatement(
                            "UPDATE verified_players SET uuid = ?, player_name = ? WHERE id = ?")) {
                        up.setString(1, uuid.toString());
                        up.setString(2, name);
                        up.setLong(3, rs.getLong("id"));
                        up.executeUpdate();
                    }
                    return true;
                }
            }
        }
        return false;
    }

    private void updateName(long id, String name) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE verified_players SET player_name = ? WHERE id = ?")) {
            ps.setString(1, name);
            ps.setLong(2, id);
            ps.executeUpdate();
        }
    }

    /** Returns the active code for this player, or creates a new one if none/expired. */
    public synchronized IssuedCode getOrCreateCode(UUID uuid, String name, int length, long ttlMs) throws SQLException {
        long now = System.currentTimeMillis();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT code FROM pending_codes WHERE uuid = ? AND expires_at > ?")) {
            ps.setString(1, uuid.toString());
            ps.setLong(2, now);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return new IssuedCode(rs.getString("code"), false);
            }
        }
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM pending_codes WHERE uuid = ?")) {
            ps.setString(1, uuid.toString());
            ps.executeUpdate();
        }

        SQLException last = null;
        for (int i = 0; i < 10; i++) {
            String code = randomCode(length);
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO pending_codes (uuid, player_name, code, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")) {
                ps.setString(1, uuid.toString());
                ps.setString(2, name);
                ps.setString(3, code);
                ps.setLong(4, now);
                ps.setLong(5, now + ttlMs);
                ps.executeUpdate();
                return new IssuedCode(code, true);
            } catch (SQLException e) {
                last = e; // most likely a code collision, try another one
            }
        }
        throw last != null ? last : new SQLException("Could not generate a unique code");
    }

    private String randomCode(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(CODE_ALPHABET.charAt(random.nextInt(CODE_ALPHABET.length())));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------- verifying

    /** Atomically checks a code and, if everything is fine, consumes it and creates the binding. */
    public synchronized ConsumeResult consumeCode(String code, String discordId) throws SQLException {
        long now = System.currentTimeMillis();
        connection.setAutoCommit(false);
        try {
            String uuid;
            String name;
            long expiresAt;
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT uuid, player_name, expires_at FROM pending_codes WHERE code = ?")) {
                ps.setString(1, code);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        connection.rollback();
                        return new ConsumeResult(Status.INVALID_CODE, null, null);
                    }
                    uuid = rs.getString("uuid");
                    name = rs.getString("player_name");
                    expiresAt = rs.getLong("expires_at");
                }
            }
            if (expiresAt <= now) {
                deleteCode(uuid);
                connection.commit();
                return new ConsumeResult(Status.INVALID_CODE, null, null);
            }

            String linkedPlayer = getPlayerByDiscordId(discordId);
            if (linkedPlayer != null) {
                connection.rollback();
                return new ConsumeResult(Status.DISCORD_ALREADY_LINKED, linkedPlayer, uuid);
            }
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT 1 FROM verified_players WHERE uuid = ?")) {
                ps.setString(1, uuid);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        deleteCode(uuid);
                        connection.commit();
                        return new ConsumeResult(Status.PLAYER_ALREADY_LINKED, name, uuid);
                    }
                }
            }

            if (blockedUntil(discordId, uuid) > now) {
                connection.rollback();
                return new ConsumeResult(Status.RELINK_BLOCKED, name, uuid);
            }

            deleteCode(uuid); // one-time use
            try (PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO verified_players (uuid, player_name, discord_id, verified_at) VALUES (?, ?, ?, ?)")) {
                ps.setString(1, uuid);
                ps.setString(2, name);
                ps.setString(3, discordId);
                ps.setLong(4, now);
                ps.executeUpdate();
            }
            connection.commit();
            return new ConsumeResult(Status.SUCCESS, name, uuid);
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    private void deleteCode(String uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM pending_codes WHERE uuid = ?")) {
            ps.setString(1, uuid);
            ps.executeUpdate();
        }
    }

    /** Manual binding by an admin. uuid may be null (then it is adopted on the player's next login). */
    public synchronized ManualResult linkManual(String name, UUID uuid, String discordId) throws SQLException {
        if (getPlayerByDiscordId(discordId) != null) {
            return ManualResult.DISCORD_LINKED;
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM verified_players WHERE player_name = ? COLLATE NOCASE OR uuid = ?")) {
            ps.setString(1, name);
            ps.setString(2, uuid == null ? "" : uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return ManualResult.PLAYER_LINKED;
            }
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO verified_players (uuid, player_name, discord_id, verified_at) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, uuid == null ? null : uuid.toString());
            ps.setString(2, name);
            ps.setString(3, discordId);
            ps.setLong(4, System.currentTimeMillis());
            ps.executeUpdate();
        }
        if (uuid != null) {
            deleteCode(uuid.toString());
        }
        return ManualResult.OK;
    }

    /** Returns the player name linked to a Discord ID, or null. */
    public synchronized String getPlayerByDiscordId(String discordId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT player_name FROM verified_players WHERE discord_id = ?")) {
            ps.setString(1, discordId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString("player_name") : null;
            }
        }
    }

    // --------------------------------------------------------------- accounts

    public synchronized AccountInfo getAccountByDiscordId(String discordId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT v.uuid, v.player_name, v.discord_id, v.verified_at, v.last_login_at, a.changed_at "
                        + "FROM verified_players v LEFT JOIN player_auth a ON a.uuid = v.uuid WHERE v.discord_id = ?")) {
            ps.setString(1, discordId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return new AccountInfo(rs.getString("uuid"), rs.getString("player_name"), rs.getString("discord_id"),
                        rs.getLong("verified_at"), rs.getLong("last_login_at"),
                        rs.getObject("changed_at") != null, rs.getLong("changed_at"));
            }
        }
    }

    public synchronized String getDiscordIdByUuid(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT discord_id FROM verified_players WHERE uuid = ?")) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString("discord_id") : null;
            }
        }
    }

    public synchronized void touchLogin(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE verified_players SET last_login_at = ? WHERE uuid = ?")) {
            ps.setLong(1, System.currentTimeMillis());
            ps.setString(2, uuid.toString());
            ps.executeUpdate();
        }
    }

    /**
     * Removes the binding and the password (one transaction) and, if cooldownMs > 0, forbids binding this
     * Discord account and this Minecraft account again until the cooldown ends. Returns null if not bound.
     */
    public synchronized UnlinkResult unlink(String discordId, long cooldownMs) throws SQLException {
        connection.setAutoCommit(false);
        try {
            String uuid;
            String name;
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT uuid, player_name FROM verified_players WHERE discord_id = ?")) {
                ps.setString(1, discordId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        connection.rollback();
                        return null;
                    }
                    uuid = rs.getString("uuid");
                    name = rs.getString("player_name");
                }
            }
            try (PreparedStatement ps = connection.prepareStatement("DELETE FROM verified_players WHERE discord_id = ?")) {
                ps.setString(1, discordId);
                ps.executeUpdate();
            }
            if (uuid != null) {
                try (PreparedStatement ps = connection.prepareStatement("DELETE FROM player_auth WHERE uuid = ?")) {
                    ps.setString(1, uuid);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = connection.prepareStatement("DELETE FROM premium_accounts WHERE uuid = ?")) {
                    ps.setString(1, uuid);
                    ps.executeUpdate();
                }
                deleteCode(uuid);
            }
            if (cooldownMs > 0) {
                long until = System.currentTimeMillis() + cooldownMs;
                addRelinkBlock("discord", discordId, until);
                if (uuid != null) addRelinkBlock("uuid", uuid, until);
            }
            connection.commit();
            return new UnlinkResult(name, uuid);
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    private void addRelinkBlock(String kind, String id, long until) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT OR REPLACE INTO relink_blocks (kind, id, until) VALUES (?, ?, ?)")) {
            ps.setString(1, kind);
            ps.setString(2, id);
            ps.setLong(3, until);
            ps.executeUpdate();
        }
    }

    /** Time (ms since epoch) until which this Discord account or Minecraft UUID may not be bound; 0 if free. */
    public synchronized long blockedUntil(String discordId, String uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT MAX(until) FROM relink_blocks WHERE (kind = 'discord' AND id = ?) OR (kind = 'uuid' AND id = ?)")) {
            ps.setString(1, discordId);
            ps.setString(2, uuid == null ? "" : uuid);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getLong(1) : 0L;
            }
        }
    }

    /** Events from the security log that concern this account, for /history (own account only). */
    public synchronized List<HistoryRow> historyFor(String uuid, String discordId, int limit) throws SQLException {
        List<HistoryRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT ts, type, result FROM security_events "
                        + "WHERE (uuid = ? OR discord_id = ?) AND type IN ("
                        + "'LINK_SUCCESS','UNLINK','REGISTER_SUCCESS','LOGIN_SUCCESS','LOGIN_FAILED',"
                        + "'PASSWORD_CHANGED','PASSWORD_RESET','MANUAL_LINK','DUPLICATE_LOGIN',"
                        + "'RECOVERY_REQUESTED','RECOVERY_APPROVED','RECOVERY_CANCELLED') "
                        + "ORDER BY id DESC LIMIT ?")) {
            ps.setString(1, uuid == null ? "" : uuid);
            ps.setString(2, discordId);
            ps.setInt(3, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(new HistoryRow(rs.getLong("ts"), rs.getString("type"), rs.getString("result")));
                }
            }
        }
        return rows;
    }

    // --------------------------------------------------------------- recovery

    private RecoveryRequest mapRecovery(ResultSet rs) throws SQLException {
        return new RecoveryRequest(rs.getLong("id"), rs.getString("uuid"), rs.getString("player_name"),
                rs.getString("old_discord_id"), rs.getString("new_discord_id"), rs.getString("proof_code"),
                rs.getString("status"), rs.getInt("proof_attempts"), rs.getLong("created_at"),
                rs.getLong("expires_at"), rs.getLong("proof_shown_at"));
    }

    private void expireRecoveries(long now) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE recovery_requests SET status = 'EXPIRED', decided_at = ?, decided_by = 'system:expired' "
                        + "WHERE status IN " + ACTIVE + " AND expires_at <= ?")) {
            ps.setLong(1, now);
            ps.setLong(2, now);
            ps.executeUpdate();
        }
    }

    public synchronized RecoveryRequest getRecovery(long id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + RECOVERY_COLS + " FROM recovery_requests WHERE id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapRecovery(rs) : null;
            }
        }
    }

    /**
     * Creates a recovery request: the Discord account newDiscordId asks to take over the binding of nick.
     * The nick must be bound to another Discord account and must have a password (the password is the proof
     * of ownership: whoever can log in under the nick receives the proof code in game).
     */
    public synchronized RecoveryStartResult startRecovery(String newDiscordId, String nick, long ttlMs,
                                                          long cooldownMs, int codeLength,
                                                          boolean passwordRequired) throws SQLException {
        long now = System.currentTimeMillis();
        expireRecoveries(now);

        if (getPlayerByDiscordId(newDiscordId) != null) {
            return new RecoveryStartResult(RecoveryStartStatus.ALREADY_LINKED, null, 0);
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM recovery_requests WHERE new_discord_id = ? AND status IN " + ACTIVE)) {
            ps.setString(1, newDiscordId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return new RecoveryStartResult(RecoveryStartStatus.OWN_ACTIVE, null, 0);
            }
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT MAX(created_at) FROM recovery_requests WHERE new_discord_id = ?")) {
            ps.setString(1, newDiscordId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    long last = rs.getLong(1);
                    if (last > 0 && now - last < cooldownMs) {
                        return new RecoveryStartResult(RecoveryStartStatus.COOLDOWN, null, cooldownMs - (now - last));
                    }
                }
            }
        }

        String uuid;
        String name;
        String oldDiscord;
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT uuid, player_name, discord_id FROM verified_players "
                        + "WHERE player_name = ? COLLATE NOCASE AND uuid IS NOT NULL LIMIT 1")) {
            ps.setString(1, nick);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return new RecoveryStartResult(RecoveryStartStatus.NOT_FOUND, null, 0);
                uuid = rs.getString("uuid");
                name = rs.getString("player_name");
                oldDiscord = rs.getString("discord_id");
            }
        }
        if (passwordRequired) {
            try (PreparedStatement ps = connection.prepareStatement("SELECT 1 FROM player_auth WHERE uuid = ?")) {
                ps.setString(1, uuid);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) return new RecoveryStartResult(RecoveryStartStatus.NO_PASSWORD, null, 0);
                }
            }
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM recovery_requests WHERE uuid = ? AND status IN " + ACTIVE)) {
            ps.setString(1, uuid);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return new RecoveryStartResult(RecoveryStartStatus.TARGET_ACTIVE, null, 0);
            }
        }

        String proof = randomCode(codeLength);
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO recovery_requests (uuid, player_name, old_discord_id, new_discord_id, proof_code, "
                        + "status, proof_attempts, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'PENDING_PROOF', 0, ?, ?)")) {
            ps.setString(1, uuid);
            ps.setString(2, name);
            ps.setString(3, oldDiscord);
            ps.setString(4, newDiscordId);
            ps.setString(5, proof);
            ps.setLong(6, now);
            ps.setLong(7, now + ttlMs);
            ps.executeUpdate();
        }
        long id;
        try (Statement st = connection.createStatement(); ResultSet rs = st.executeQuery("SELECT last_insert_rowid()")) {
            id = rs.next() ? rs.getLong(1) : 0L;
        }
        return new RecoveryStartResult(RecoveryStartStatus.OK, getRecovery(id), 0);
    }

    /** The request whose proof code should be shown to this player now (null if there is none). */
    public synchronized RecoveryRequest getProofRequestForUuid(UUID uuid) throws SQLException {
        expireRecoveries(System.currentTimeMillis());
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + RECOVERY_COLS + " FROM recovery_requests WHERE uuid = ? AND status = 'PENDING_PROOF' "
                        + "ORDER BY id DESC LIMIT 1")) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapRecovery(rs) : null;
            }
        }
    }

    public synchronized void markProofShown(long id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE recovery_requests SET proof_shown_at = ? WHERE id = ? AND proof_shown_at IS NULL")) {
            ps.setLong(1, System.currentTimeMillis());
            ps.setLong(2, id);
            ps.executeUpdate();
        }
    }

    /** The requester submits the proof code. Moves the request to the administrator's queue on success. */
    public synchronized RecoveryConfirmResult confirmRecovery(String newDiscordId, String code, int maxAttempts,
                                                              long adminWaitMs) throws SQLException {
        long now = System.currentTimeMillis();
        expireRecoveries(now);
        RecoveryRequest req;
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + RECOVERY_COLS + " FROM recovery_requests WHERE new_discord_id = ? "
                        + "AND status = 'PENDING_PROOF' ORDER BY id DESC LIMIT 1")) {
            ps.setString(1, newDiscordId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return new RecoveryConfirmResult(RecoveryConfirmStatus.NO_REQUEST, null, 0);
                req = mapRecovery(rs);
            }
        }
        boolean match = java.security.MessageDigest.isEqual(
                req.proofCode().getBytes(java.nio.charset.StandardCharsets.UTF_8),
                code.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (!match) {
            int attempts = req.proofAttempts() + 1;
            if (attempts >= Math.max(1, maxAttempts)) {
                try (PreparedStatement ps = connection.prepareStatement(
                        "UPDATE recovery_requests SET status = 'CANCELLED', proof_attempts = ?, decided_at = ?, "
                                + "decided_by = 'system:too_many_attempts' WHERE id = ?")) {
                    ps.setInt(1, attempts);
                    ps.setLong(2, now);
                    ps.setLong(3, req.id());
                    ps.executeUpdate();
                }
                return new RecoveryConfirmResult(RecoveryConfirmStatus.TOO_MANY, req, 0);
            }
            try (PreparedStatement ps = connection.prepareStatement(
                    "UPDATE recovery_requests SET proof_attempts = ? WHERE id = ?")) {
                ps.setInt(1, attempts);
                ps.setLong(2, req.id());
                ps.executeUpdate();
            }
            return new RecoveryConfirmResult(RecoveryConfirmStatus.WRONG_CODE, req, Math.max(1, maxAttempts) - attempts);
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE recovery_requests SET status = 'AWAITING_ADMIN', expires_at = ? WHERE id = ?")) {
            ps.setLong(1, now + adminWaitMs);
            ps.setLong(2, req.id());
            ps.executeUpdate();
        }
        return new RecoveryConfirmResult(RecoveryConfirmStatus.OK, getRecovery(req.id()), 0);
    }

    /** Administrator approves: the binding of the nick moves to the new Discord account (one transaction). */
    public synchronized RecoveryDecisionResult approveRecovery(long id, String decidedBy) throws SQLException {
        long now = System.currentTimeMillis();
        connection.setAutoCommit(false);
        try {
            RecoveryRequest req = getRecovery(id);
            if (req == null) {
                connection.rollback();
                return new RecoveryDecisionResult(RecoveryDecisionStatus.NOT_FOUND, null);
            }
            if (!req.status().equals("AWAITING_ADMIN")) {
                connection.rollback();
                return new RecoveryDecisionResult(RecoveryDecisionStatus.NOT_PENDING, req);
            }
            if (req.expiresAt() <= now) {
                expireRecoveries(now);
                connection.commit();
                return new RecoveryDecisionResult(RecoveryDecisionStatus.EXPIRED, req);
            }
            String currentDiscord = null;
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT discord_id FROM verified_players WHERE uuid = ?")) {
                ps.setString(1, req.uuid());
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) currentDiscord = rs.getString("discord_id");
                }
            }
            if (currentDiscord == null || !currentDiscord.equals(req.oldDiscordId())) {
                connection.rollback();
                return new RecoveryDecisionResult(RecoveryDecisionStatus.BINDING_CHANGED, req);
            }
            if (getPlayerByDiscordId(req.newDiscordId()) != null) {
                connection.rollback();
                return new RecoveryDecisionResult(RecoveryDecisionStatus.NEW_ALREADY_LINKED, req);
            }
            try (PreparedStatement ps = connection.prepareStatement(
                    "UPDATE verified_players SET discord_id = ? WHERE uuid = ?")) {
                ps.setString(1, req.newDiscordId());
                ps.setString(2, req.uuid());
                ps.executeUpdate();
            }
            try (PreparedStatement ps = connection.prepareStatement(
                    "UPDATE recovery_requests SET status = 'APPROVED', decided_at = ?, decided_by = ? WHERE id = ?")) {
                ps.setLong(1, now);
                ps.setString(2, decidedBy);
                ps.setLong(3, id);
                ps.executeUpdate();
            }
            connection.commit();
            return new RecoveryDecisionResult(RecoveryDecisionStatus.OK, req);
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(true);
        }
    }

    /** Ends an active request with the given final status (DENIED / CANCELLED). Returns null if it was not active. */
    public synchronized RecoveryRequest finishRecovery(long id, String finalStatus, String decidedBy) throws SQLException {
        RecoveryRequest req = getRecovery(id);
        if (req == null || !(req.status().equals("PENDING_PROOF") || req.status().equals("AWAITING_ADMIN"))) {
            return null;
        }
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE recovery_requests SET status = ?, decided_at = ?, decided_by = ? WHERE id = ?")) {
            ps.setString(1, finalStatus);
            ps.setLong(2, System.currentTimeMillis());
            ps.setString(3, decidedBy);
            ps.setLong(4, id);
            ps.executeUpdate();
        }
        return req;
    }

    /** The old owner pressed "It was not me". Only the old owner of that request may cancel it this way. */
    public synchronized RecoveryRequest cancelRecoveryByOldOwner(long id, String oldDiscordId) throws SQLException {
        RecoveryRequest req = getRecovery(id);
        if (req == null || !req.oldDiscordId().equals(oldDiscordId)) return null;
        return finishRecovery(id, "CANCELLED", "old_owner");
    }

    /** The requester cancels their own active request. */
    public synchronized RecoveryRequest cancelRecoveryByRequester(String newDiscordId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT id FROM recovery_requests WHERE new_discord_id = ? AND status IN " + ACTIVE + " LIMIT 1")) {
            ps.setString(1, newDiscordId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return finishRecovery(rs.getLong("id"), "CANCELLED", "requester");
            }
        }
    }

    /** The real player cancels an active request on their own account (in game). */
    public synchronized RecoveryRequest cancelRecoveryByPlayer(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT id FROM recovery_requests WHERE uuid = ? AND status IN " + ACTIVE + " LIMIT 1")) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return finishRecovery(rs.getLong("id"), "CANCELLED", "player");
            }
        }
    }

    public synchronized List<RecoveryRequest> listAwaitingAdmin(int limit) throws SQLException {
        expireRecoveries(System.currentTimeMillis());
        List<RecoveryRequest> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + RECOVERY_COLS + " FROM recovery_requests WHERE status = 'AWAITING_ADMIN' ORDER BY id LIMIT ?")) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) rows.add(mapRecovery(rs));
            }
        }
        return rows;
    }

    // ---------------------------------------------------------- licensed login

    public synchronized List<PremiumRow> listPremium() throws SQLException {
        List<PremiumRow> rows = new ArrayList<>();
        try (Statement st = connection.createStatement();
             ResultSet rs = st.executeQuery("SELECT uuid, player_name, premium_uuid, status FROM premium_accounts")) {
            while (rs.next()) {
                try {
                    rows.add(new PremiumRow(UUID.fromString(rs.getString("uuid")), rs.getString("player_name"),
                            UUID.fromString(rs.getString("premium_uuid")), "ACTIVE".equals(rs.getString("status"))));
                } catch (IllegalArgumentException ignored) {
                    // a broken row is skipped: that player simply uses the password
                }
            }
        }
        return rows;
    }

    /** Switches licensed login on (waiting for the first successful check). Resets an existing record. */
    public synchronized void upsertPremiumPending(UUID uuid, String name, UUID premiumUuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT OR REPLACE INTO premium_accounts (uuid, player_name, premium_uuid, status, created_at, verified_at) "
                        + "VALUES (?, ?, ?, 'PENDING', ?, NULL)")) {
            ps.setString(1, uuid.toString());
            ps.setString(2, name);
            ps.setString(3, premiumUuid.toString());
            ps.setLong(4, System.currentTimeMillis());
            ps.executeUpdate();
        }
    }

    public synchronized void markPremiumVerified(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE premium_accounts SET status = 'ACTIVE', verified_at = ? WHERE uuid = ?")) {
            ps.setLong(1, System.currentTimeMillis());
            ps.setString(2, uuid.toString());
            ps.executeUpdate();
        }
    }

    public synchronized boolean removePremium(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM premium_accounts WHERE uuid = ?")) {
            ps.setString(1, uuid.toString());
            return ps.executeUpdate() == 1;
        }
    }

    // -------------------------------------------------------------- passwords

    /** Returns the stored Argon2id hash string for this player, or null if no password is registered. */
    public synchronized String getPasswordHash(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT password_hash FROM player_auth WHERE uuid = ?")) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString("password_hash") : null;
            }
        }
    }

    /** Registers a password. Returns false if the player already has one (nothing is changed then). */
    public synchronized boolean insertPassword(UUID uuid, String hash) throws SQLException {
        long now = System.currentTimeMillis();
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT OR IGNORE INTO player_auth (uuid, password_hash, created_at, changed_at) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, uuid.toString());
            ps.setString(2, hash);
            ps.setLong(3, now);
            ps.setLong(4, now);
            return ps.executeUpdate() == 1;
        }
    }

    public synchronized boolean updatePassword(UUID uuid, String hash) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE player_auth SET password_hash = ?, changed_at = ? WHERE uuid = ?")) {
            ps.setString(1, hash);
            ps.setLong(2, System.currentTimeMillis());
            ps.setString(3, uuid.toString());
            return ps.executeUpdate() == 1;
        }
    }

    public synchronized boolean deletePassword(UUID uuid) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM player_auth WHERE uuid = ?")) {
            ps.setString(1, uuid.toString());
            return ps.executeUpdate() == 1;
        }
    }

    /** UUID of a bound player by nickname, or null if unknown (or the UUID is not known yet). */
    public synchronized UUID findUuidByName(String name) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT uuid FROM verified_players WHERE player_name = ? COLLATE NOCASE AND uuid IS NOT NULL LIMIT 1")) {
            ps.setString(1, name);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                try {
                    return UUID.fromString(rs.getString("uuid"));
                } catch (IllegalArgumentException e) {
                    return null;
                }
            }
        }
    }

    // --------------------------------------------------------- security log

    public synchronized void insertSecurityEvent(long ts, String level, String type, String uuid, String discordId,
                                                 String source, String result, String details) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO security_events (ts, level, type, uuid, discord_id, source, result, details) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
            ps.setLong(1, ts);
            ps.setString(2, level);
            ps.setString(3, type);
            ps.setString(4, uuid);
            ps.setString(5, discordId);
            ps.setString(6, source);
            ps.setString(7, result);
            ps.setString(8, details);
            ps.executeUpdate();
        }
    }

    public synchronized List<SecurityRow> recentSecurityEvents(int limit) throws SQLException {
        List<SecurityRow> rows = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT id, ts, level, type, uuid, discord_id, source, result, details "
                        + "FROM security_events ORDER BY id DESC LIMIT ?")) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(new SecurityRow(rs.getLong("id"), rs.getLong("ts"), rs.getString("level"),
                            rs.getString("type"), rs.getString("uuid"), rs.getString("discord_id"),
                            rs.getString("source"), rs.getString("result"), rs.getString("details")));
                }
            }
        }
        return rows;
    }

    public synchronized int cleanupSecurityEvents(long olderThanMs) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM security_events WHERE ts < ?")) {
            ps.setLong(1, olderThanMs);
            return ps.executeUpdate();
        }
    }

    // ------------------------------------------------------------ maintenance

    public synchronized int cleanupExpiredCodes() throws SQLException {
        long now = System.currentTimeMillis();
        expireRecoveries(now);
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM relink_blocks WHERE until <= ?")) {
            ps.setLong(1, now);
            ps.executeUpdate();
        }
        try (PreparedStatement ps = connection.prepareStatement("DELETE FROM pending_codes WHERE expires_at <= ?")) {
            ps.setLong(1, now);
            return ps.executeUpdate();
        }
    }

    public synchronized void disconnect() {
        try {
            if (connection != null && !connection.isClosed()) {
                connection.close();
            }
        } catch (SQLException ignored) {
            // shutting down
        }
    }
}
