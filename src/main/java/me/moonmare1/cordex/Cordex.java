package me.moonmare1.cordex;

import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.PluginCommand;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;
import me.moonmare1.cordex.auth.AccountThrottle;
import me.moonmare1.cordex.auth.AuthDialogs;
import me.moonmare1.cordex.auth.PasswordHasher;
import me.moonmare1.cordex.auth.PasswordPolicy;
import me.moonmare1.cordex.auth.SessionRegistry;
import me.moonmare1.cordex.command.AdminCommand;
import me.moonmare1.cordex.command.PasswordCommand;
import me.moonmare1.cordex.command.PremiumCommand;
import me.moonmare1.cordex.command.RecoveryCommand;
import me.moonmare1.cordex.command.VerifyCommand;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.discord.DiscordBot;
import me.moonmare1.cordex.listener.AuthListener;
import me.moonmare1.cordex.listener.ConfigurationAuthListener;
import me.moonmare1.cordex.listener.PasswordChangeListener;
import me.moonmare1.cordex.listener.SessionListener;
import me.moonmare1.cordex.premium.PremiumService;
import me.moonmare1.cordex.recovery.RecoveryManager;
import me.moonmare1.cordex.security.AttemptLimiter;
import me.moonmare1.cordex.security.SecurityLog;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

public class Cordex extends JavaPlugin {

    private static final Pattern VALID_NAME = Pattern.compile("[A-Za-z0-9_.]{1,16}");

    /** Events that always go to the log channel (if one is configured), whatever their level. */
    private static final Set<Type> ALWAYS_NOTIFY = EnumSet.of(
            Type.LINK_SUCCESS, Type.UNLINK, Type.REGISTER_SUCCESS, Type.PASSWORD_RESET, Type.AUTH_BYPASS,
            Type.RECOVERY_REQUESTED, Type.RECOVERY_PROOF_OK, Type.RECOVERY_APPROVED, Type.RECOVERY_DENIED,
            Type.RECOVERY_CANCELLED);

    private DatabaseManager database;
    private SecurityLog securityLog;
    private DiscordBot discordBot;
    private SessionRegistry sessions;
    private AccountThrottle accountThrottle;
    private AttemptLimiter ipLimiter;
    private PasswordPolicy passwordPolicy;
    private PasswordHasher passwordHasher;
    private AuthDialogs authDialogs;
    private RecoveryManager recovery;
    private PremiumService premium;
    private volatile boolean lockdown;

    @Override
    public void onEnable() {
        saveDefaultConfig();

        database = new DatabaseManager(this);
        try {
            database.connect();
            getLogger().info("SQLite connected.");
        } catch (Exception e) {
            logError("SQLite error", e);
            // Fail closed: stay enabled and refuse every login instead of letting players in without checks
            lockdown = true;
            Bukkit.getPluginManager().registerEvents(new AuthListener(this), this);
            getLogger().severe("LOCKDOWN: the database is not available, all logins are refused until this is fixed.");
            return;
        }

        securityLog = new SecurityLog(this, database);

        sessions = new SessionRegistry();
        accountThrottle = new AccountThrottle();
        ipLimiter = new AttemptLimiter(
                getConfig().getInt("auth.ip-max-failures", 10),
                getConfig().getLong("auth.ip-lockout-minutes", 10) * 60_000L);
        passwordPolicy = new PasswordPolicy(
                getConfig().getInt("auth.password.min-length", 10),
                getConfig().getInt("auth.password.max-length", 32),
                getConfig().getInt("auth.password.min-character-classes", 2));
        passwordHasher = new PasswordHasher(
                getConfig().getInt("auth.argon2.memory-kb", 65536),
                getConfig().getInt("auth.argon2.iterations", 3),
                getConfig().getInt("auth.argon2.parallelism", 1),
                getConfig().getInt("auth.hash-concurrency", 2));
        authDialogs = new AuthDialogs(this);
        recovery = new RecoveryManager(this);

        // Optional licence check (only makes sense when Minecraft itself does not verify accounts)
        if (getConfig().getBoolean("premium.enabled", false)) {
            if (Bukkit.getOnlineMode()) {
                getLogger().info("premium.enabled is ignored: online-mode=true already verifies every account with Mojang.");
            } else {
                PremiumService service = new PremiumService(this);
                if (service.start()) {
                    premium = service;
                }
            }
        }

        // Players who are already online (e.g. after /reload) are treated as authenticated
        for (Player online : Bukkit.getOnlinePlayers()) {
            sessions.markOnline(online.getUniqueId());
        }

        if (Bukkit.getOnlineMode()) {
            if (usesPasswords()) {
                getLogger().info("Server is in online mode; passwords are still required (auth.password-for-licensed: true).");
            } else {
                getLogger().info("Server is in online mode: Minecraft verifies every account with Mojang, "
                        + "so Cordex does not ask for passwords.");
            }
        } else {
            getLogger().info("Server is in offline mode: accounts are not verified by Mojang and player UUIDs are "
                    + "derived from nicknames, so every player registers a password and enters it on each login.");
        }

        discordBot = new DiscordBot(this);
        if (tokenLooksUnset()) {
            getLogger().severe("discord.token is not set in config.yml. The bot was not started; "
                    + "players will get codes they can't use until you fill in the config and restart.");
        } else {
            Bukkit.getScheduler().runTaskAsynchronously(this, discordBot::startWithRetry);
        }

        Bukkit.getPluginManager().registerEvents(new AuthListener(this), this);
        Bukkit.getPluginManager().registerEvents(new ConfigurationAuthListener(this), this);
        Bukkit.getPluginManager().registerEvents(new SessionListener(this), this);
        Bukkit.getPluginManager().registerEvents(new PasswordChangeListener(this), this);

        PluginCommand verify = getCommand("verify");
        if (verify != null) {
            VerifyCommand handler = new VerifyCommand(this);
            verify.setExecutor(handler);
            verify.setTabCompleter(handler);
        }
        PluginCommand admin = getCommand("cordex");
        if (admin != null) {
            AdminCommand handler = new AdminCommand(this);
            admin.setExecutor(handler);
            admin.setTabCompleter(handler);
        }
        PluginCommand premiumCommand = getCommand("premium");
        if (premiumCommand != null) {
            premiumCommand.setExecutor(new PremiumCommand(this));
        }
        PluginCommand recoveryCommand = getCommand("recovery");
        if (recoveryCommand != null) {
            recoveryCommand.setExecutor(new RecoveryCommand(this));
        }
        PluginCommand password = getCommand("password");
        if (password != null) {
            password.setExecutor(new PasswordCommand(this));
        }

        // Once a minute: drop expired codes and stale counters; once an hour: old security log entries
        AtomicInteger minutes = new AtomicInteger();
        Bukkit.getScheduler().runTaskTimerAsynchronously(this, () -> {
            try {
                database.cleanupExpiredCodes();
                if (minutes.getAndIncrement() % 60 == 0) {
                    long days = Math.max(1L, getConfig().getLong("logging.retention-days", 90));
                    database.cleanupSecurityEvents(System.currentTimeMillis() - days * 86_400_000L);
                }
            } catch (Exception e) {
                logError("Cleanup error", e);
            }
            discordBot.cleanup();
            ipLimiter.cleanup();
            accountThrottle.cleanup();
            sessions.cleanup();
            if (premium != null) premium.cleanup();
        }, 1200L, 1200L);

        securityLog.log(Level.INFO, Type.SYSTEM_START, null, null, "system", "ok",
                "version=" + getPluginMeta().getVersion());
        getLogger().info("Cordex enabled.");
    }

    @Override
    public void onDisable() {
        if (premium != null) premium.stop();
        if (securityLog != null) {
            securityLog.log(Level.INFO, Type.SYSTEM_STOP, null, null, "system", "ok", null);
        }
        if (discordBot != null) discordBot.shutdown();
        if (securityLog != null) securityLog.shutdown();
        if (database != null) database.disconnect();
        getLogger().info("Cordex disabled.");
    }

    private boolean tokenLooksUnset() {
        String token = getConfig().getString("discord.token", "");
        return token == null || token.isBlank() || token.contains("ВАШ_ТОКЕН");
    }

    public DatabaseManager getDatabase() { return database; }

    public SecurityLog getSecurityLog() { return securityLog; }

    public DiscordBot getDiscordBot() { return discordBot; }

    public SessionRegistry getSessions() { return sessions; }

    public AccountThrottle getAccountThrottle() { return accountThrottle; }

    public AttemptLimiter getIpLimiter() { return ipLimiter; }

    public PasswordPolicy getPasswordPolicy() { return passwordPolicy; }

    public PasswordHasher getPasswordHasher() { return passwordHasher; }

    public AuthDialogs getAuthDialogs() { return authDialogs; }

    public RecoveryManager getRecovery() { return recovery; }

    /** The licence check module; null when it is switched off or could not start. */
    public PremiumService getPremium() { return premium; }

    public boolean isLockdown() { return lockdown; }

    /**
     * Whether players must register and enter a password. In online mode Minecraft itself verifies the account with
     * Mojang's session servers during login, so a password is not needed (unless auth.password-for-licensed is true).
     * In offline mode nothing verifies the player, so the password is required for everyone.
     */
    public boolean usesPasswords() {
        return !Bukkit.getOnlineMode() || getConfig().getBoolean("auth.password-for-licensed", false);
    }

    public int codeLength() {
        return Math.max(6, Math.min(12, getConfig().getInt("code.length", 6)));
    }

    public long codeTtlMs() {
        return Math.max(1L, getConfig().getLong("code.expire-minutes", 10)) * 60_000L;
    }

    /** How long a player has to answer a password dialog before being disconnected. */
    public long authTimeoutMs() {
        return Math.max(15, getConfig().getInt("auth.timeout-seconds", 60)) * 1000L;
    }

    public static boolean isValidName(String name) {
        return name != null && VALID_NAME.matcher(name).matches();
    }

    /** Adds the player to the vanilla whitelist (safe to call from any thread). */
    public void whitelistAdd(String name) {
        if (!isValidName(name) || !isEnabled()) return;
        Bukkit.getScheduler().runTask(this, () ->
                Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "whitelist add " + name));
    }

    /** Whether the player is on the vanilla whitelist; null if unknown. Completes on the main thread. */
    public CompletableFuture<Boolean> isWhitelisted(String uuidString) {
        CompletableFuture<Boolean> future = new CompletableFuture<>();
        if (uuidString == null || !isEnabled()) {
            future.complete(null);
            return future;
        }
        Bukkit.getScheduler().runTask(this, () -> {
            try {
                future.complete(Bukkit.getOfflinePlayer(UUID.fromString(uuidString)).isWhitelisted());
            } catch (Exception e) {
                future.complete(null);
            }
        });
        return future;
    }

    /** Sends a private Discord message to the owner of the account. Call from an async thread (uses the database). */
    public void notifyOwner(UUID uuid, String playerName, String messageKey) {
        if (!getConfig().getBoolean("notifications.dm-owner", true) || discordBot == null) return;
        try {
            String discordId = database.getDiscordIdByUuid(uuid);
            if (discordId == null) return;
            discordBot.dm(discordId, cfg("messages." + messageKey, "").replace("%player%", playerName));
        } catch (Exception e) {
            logError("Could not notify the account owner", e);
        }
    }

    /** Posts important security events into the Discord log channel. Safe to call from any thread. */
    public void notifyLogChannel(Level level, Type type, String uuid, String discordId, String result, String details) {
        DiscordBot bot = discordBot;
        if (bot == null) return;
        Level min;
        try {
            min = Level.valueOf(cfg("notifications.log-min-level", "HIGH").toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            min = Level.HIGH;
        }
        if (level.ordinal() < min.ordinal() && !ALWAYS_NOTIFY.contains(type)) return;
        StringBuilder sb = new StringBuilder("**[").append(level).append("] ").append(type).append("**");
        if (uuid != null) sb.append(" `").append(uuid).append('`');
        if (discordId != null) sb.append(" discord=`").append(discordId).append('`');
        sb.append(" → ").append(result);
        if (details != null) sb.append(" (").append(details).append(')');
        bot.sendLogEvent(sb.toString());
    }

    /** Config string helper. */
    public String cfg(String path, String def) {
        String raw = getConfig().getString(path, def);
        return raw == null ? def : raw;
    }

    public Component msg(String key) {
        return Text.colored(cfg("messages." + key, ""));
    }

    /** Logs an error without ever printing the bot token. */
    public void logError(String context, Throwable t) {
        String msg = t.getClass().getSimpleName() + (t.getMessage() != null ? ": " + t.getMessage() : "");
        getLogger().severe(context + " — " + redact(msg));
    }

    private String redact(String text) {
        String token = getConfig().getString("discord.token", "");
        if (token != null && token.length() >= 8) {
            text = text.replace(token, "***");
        }
        return text;
    }
}
