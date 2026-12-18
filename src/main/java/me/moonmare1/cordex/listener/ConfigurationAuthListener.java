package me.moonmare1.cordex.listener;

import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.dialog.DialogResponseView;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.key.Key;
import org.bukkit.Bukkit;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.auth.AuthDialogs;
import me.moonmare1.cordex.auth.PasswordHasher;
import me.moonmare1.cordex.auth.PasswordPolicy;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.security.AttemptLimiter;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Registration and login. They run in the configuration phase (before the player enters the world):
 * the player gets a dialog with password fields and the connection is held until they finish.
 * Passwords never go through chat or commands and are never logged.
 */
public class ConfigurationAuthListener implements Listener {

    private static final int MAX_REGISTER_ERRORS = 5;

    private final Cordex plugin;
    private final Map<UUID, CompletableFuture<Map<String, String>>> pending = new ConcurrentHashMap<>();

    public ConfigurationAuthListener(Cordex plugin) {
        this.plugin = plugin;
    }

    @EventHandler
    public void onConfigure(AsyncPlayerConnectionConfigureEvent event) {
        PlayerConfigurationConnection connection = event.getConnection();
        var profile = connection.getProfile();
        UUID uuid = profile.getId();
        String name = profile.getName();
        if (uuid == null || name == null) {
            kick(connection, "auth-kick-error");
            return;
        }
        if (plugin.isLockdown()) {
            kick(connection, "auth-kick-error");
            return;
        }
        if (!plugin.getSessions().tryBeginAuth(uuid, plugin.authTimeoutMs() + 30_000L)) {
            plugin.getSecurityLog().log(Level.WARNING, Type.DUPLICATE_LOGIN, uuid, null,
                    "minecraft", "refused", "name=" + name);
            kick(connection, "auth-kick-already-online");
            return;
        }
        boolean success = false;
        try {
            success = authenticate(connection, uuid, name);
        } catch (Exception e) {
            // Fail closed: any error means the player does not get in
            plugin.logError("Authentication error", e);
            plugin.getSecurityLog().log(Level.WARNING, Type.ERROR, uuid, null,
                    "minecraft", "internal_error", e.getClass().getSimpleName());
            kick(connection, "auth-kick-error");
        } finally {
            pending.remove(uuid);
            plugin.getSessions().clearIp(uuid);
            if (!success) {
                plugin.getSessions().endAuth(uuid);
            }
        }
    }

    /** Collects the dialog answer for a player who is in the configuration phase. */
    @EventHandler
    public void onClick(PlayerCustomClickEvent event) {
        if (!(event.getCommonConnection() instanceof PlayerConfigurationConnection connection)) {
            return;
        }
        Key id = event.getIdentifier();
        boolean register = id.equals(AuthDialogs.REGISTER);
        if (!register && !id.equals(AuthDialogs.LOGIN)) {
            return;
        }
        UUID uuid = connection.getProfile().getId();
        if (uuid == null) return;
        CompletableFuture<Map<String, String>> future = pending.get(uuid);
        if (future == null) return;

        DialogResponseView view = event.getDialogResponseView();
        Map<String, String> form = new HashMap<>();
        if (view != null) {
            String password = view.getText("password");
            form.put("password", password == null ? "" : password);
            if (register) {
                String confirm = view.getText("confirm");
                form.put("confirm", confirm == null ? "" : confirm);
            }
        }
        future.complete(form);
    }

    // ------------------------------------------------------------------ flow

    private boolean authenticate(PlayerConfigurationConnection connection, UUID uuid, String name) throws Exception {
        DatabaseManager db = plugin.getDatabase();
        if (!db.isVerifiedAndSync(uuid, name)) {
            kick(connection, "auth-kick-not-verified");
            return false;
        }
        if (!plugin.usesPasswords()) {
            // Online mode: the account was already verified by Mojang during the login handshake
            plugin.getSecurityLog().log(Level.INFO, Type.LOGIN_SUCCESS, uuid, null,
                    "minecraft", "mojang_verified", "name=" + name);
            db.touchLogin(uuid);
            plugin.getSessions().markAuthenticated(uuid);
            return true;
        }
        if (plugin.getSessions().consumePremiumVerified(uuid)) {
            // Licensed login: Mojang confirmed the account during this very connection
            plugin.getSecurityLog().log(Level.INFO, Type.LOGIN_SUCCESS, uuid, null,
                    "minecraft", "premium_verified", "name=" + name);
            if (plugin.getPremium() != null) plugin.getPremium().logJoined(name);
            db.touchLogin(uuid);
            plugin.getSessions().markAuthenticated(uuid);
            return true;
        }
        String storedHash = db.getPasswordHash(uuid);
        if (storedHash == null) {
            return register(connection, uuid, name);
        }
        return login(connection, uuid, name, storedHash);
    }

    private boolean register(PlayerConfigurationConnection connection, UUID uuid, String name) throws Exception {
        Audience audience = connection.getAudience();
        PasswordPolicy policy = plugin.getPasswordPolicy();
        String error = null;
        for (int attempt = 0; attempt < MAX_REGISTER_ERRORS; attempt++) {
            Map<String, String> form = await(uuid, audience, plugin.getAuthDialogs().registration(error));
            if (form == null) {
                kick(connection, "auth-kick-timeout");
                return false;
            }
            String password = form.getOrDefault("password", "");
            if (!password.equals(form.getOrDefault("confirm", ""))) {
                error = plugin.cfg("messages.auth-error-mismatch", "");
                continue;
            }
            PasswordPolicy.Result check = policy.validate(password, name);
            if (check != PasswordPolicy.Result.OK) {
                error = policyMessage(policy, check);
                continue;
            }
            String hash;
            try {
                hash = plugin.getPasswordHasher().hash(password);
            } catch (PasswordHasher.BusyException e) {
                kick(connection, "auth-kick-busy");
                return false;
            }
            if (!plugin.getDatabase().insertPassword(uuid, hash)) {
                // somebody registered at the same moment: do not let this connection in
                kick(connection, "auth-kick-error");
                return false;
            }
            audience.closeDialog();
            plugin.getSecurityLog().log(Level.INFO, Type.REGISTER_SUCCESS, uuid, null,
                    "minecraft", "ok", "name=" + name);
            plugin.whitelistAdd(name);
            plugin.getDatabase().touchLogin(uuid);
            plugin.getSessions().markAuthenticated(uuid);
            return true;
        }
        plugin.getSecurityLog().log(Level.WARNING, Type.REGISTER_FAILED, uuid, null,
                "minecraft", "too_many_invalid_passwords", "name=" + name);
        kick(connection, "auth-kick-too-many");
        return false;
    }

    private boolean login(PlayerConfigurationConnection connection, UUID uuid, String name, String storedHash)
            throws Exception {
        Audience audience = connection.getAudience();
        AttemptLimiter ipLimiter = plugin.getIpLimiter();
        String ip = plugin.getSessions().getIp(uuid);
        int maxAttempts = Math.max(1, plugin.getConfig().getInt("auth.max-login-attempts", 5));

        if (ip != null) {
            long lockMs = ipLimiter.remainingLockMs(ip);
            if (lockMs > 0) {
                plugin.getSecurityLog().log(Level.WARNING, Type.LOGIN_BLOCKED, uuid, null,
                        "minecraft", "ip_locked", "name=" + name);
                kickLocked(connection, lockMs);
                return false;
            }
        }

        String error = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            Map<String, String> form = await(uuid, audience, plugin.getAuthDialogs().login(name, error));
            if (form == null) {
                kick(connection, "auth-kick-timeout");
                return false;
            }
            String password = form.getOrDefault("password", "");

            long delay = plugin.getAccountThrottle().delayMs(uuid);
            if (delay > 0) {
                Thread.sleep(delay);
            }
            boolean ok;
            try {
                ok = plugin.getPasswordHasher().verify(password, storedHash);
            } catch (PasswordHasher.BusyException e) {
                kick(connection, "auth-kick-busy");
                return false;
            }

            if (ok) {
                plugin.getAccountThrottle().reset(uuid);
                if (ip != null) ipLimiter.registerSuccess(ip);
                audience.closeDialog();
                plugin.getSecurityLog().log(Level.INFO, Type.LOGIN_SUCCESS, uuid, null,
                        "minecraft", "ok", "name=" + name);
                plugin.getDatabase().touchLogin(uuid);
                plugin.getSessions().markAuthenticated(uuid);
                return true;
            }

            plugin.getAccountThrottle().fail(uuid);
            if (plugin.getAccountThrottle().failCount(uuid) >= 3 && plugin.getAccountThrottle().shouldNotify(uuid)) {
                plugin.notifyOwner(uuid, name, "dm-suspicious-login");
            }
            plugin.getSecurityLog().log(Level.WARNING, Type.LOGIN_FAILED, uuid, null,
                    "minecraft", "wrong_password", "attempt " + attempt + "/" + maxAttempts);
            if (ip != null && ipLimiter.registerFailure(ip)) {
                plugin.getSecurityLog().log(Level.HIGH, Type.LOGIN_BLOCKED, uuid, null,
                        "minecraft", "ip_locked", "too many wrong passwords from one address");
                kickLocked(connection, ipLimiter.remainingLockMs(ip));
                return false;
            }
            error = plugin.cfg("messages.auth-error-wrong-password", "")
                    .replace("%left%", String.valueOf(maxAttempts - attempt));
        }
        kick(connection, "auth-kick-too-many");
        return false;
    }

    /** Shows a dialog and waits for the answer. Returns null on timeout or interruption. */
    private Map<String, String> await(UUID uuid, Audience audience, Dialog dialog) {
        CompletableFuture<Map<String, String>> future = new CompletableFuture<>();
        pending.put(uuid, future);
        audience.showDialog(dialog);
        try {
            return future.get(plugin.authTimeoutMs(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException | ExecutionException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } finally {
            pending.remove(uuid, future);
        }
    }

    // --------------------------------------------------------------- helpers

    private String policyMessage(PasswordPolicy policy, PasswordPolicy.Result result) {
        String key = switch (result) {
            case TOO_SHORT -> "auth-error-too-short";
            case TOO_LONG -> "auth-error-too-long";
            case CONTAINS_NAME -> "auth-error-contains-name";
            case TOO_FEW_CLASSES -> "auth-error-classes";
            default -> "auth-error-weak";
        };
        return plugin.cfg("messages." + key, "")
                .replace("%min%", String.valueOf(policy.getMinLength()))
                .replace("%max%", String.valueOf(policy.getMaxLength()))
                .replace("%n%", String.valueOf(policy.getMinClasses()));
    }

    private void kick(PlayerConfigurationConnection connection, String messageKey) {
        connection.disconnect(Text.colored(plugin.cfg("messages." + messageKey, "")));
    }

    private void kickLocked(PlayerConfigurationConnection connection, long lockMs) {
        long minutes = Math.max(1, (lockMs + 59_999L) / 60_000L);
        connection.disconnect(Text.colored(
                plugin.cfg("messages.auth-kick-locked", "").replace("%minutes%", String.valueOf(minutes))));
    }
}
