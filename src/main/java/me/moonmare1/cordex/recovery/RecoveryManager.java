package me.moonmare1.cordex.recovery;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.db.DatabaseManager.RecoveryConfirmResult;
import me.moonmare1.cordex.db.DatabaseManager.RecoveryDecisionResult;
import me.moonmare1.cordex.db.DatabaseManager.RecoveryRequest;
import me.moonmare1.cordex.db.DatabaseManager.RecoveryStartResult;
import me.moonmare1.cordex.discord.DiscordBot;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.sql.SQLException;
import java.util.UUID;

/**
 * Recovery of access: a new Discord account takes over the binding of a nickname when the old Discord is lost.
 *
 * Steps: (1) the new Discord account starts a request for the nick; (2) the real player logs in with the password
 * and is shown a one-time proof code in game; (3) the requester submits the code to the bot; (4) an administrator
 * approves or denies; the old owner is warned and can cancel. The password is what proves ownership of the nick.
 *
 * Every method that uses the database must be called from an async thread.
 */
public final class RecoveryManager {

    private final Cordex plugin;

    public RecoveryManager(Cordex plugin) {
        this.plugin = plugin;
    }

    public boolean enabled() {
        return plugin.getConfig().getBoolean("recovery.enabled", true);
    }

    private long minutes(String path, long def) {
        return Math.max(1L, plugin.getConfig().getLong(path, def)) * 60_000L;
    }

    // ----------------------------------------------------------------- steps

    public RecoveryStartResult start(String newDiscordId, String nick) throws SQLException {
        RecoveryStartResult result = plugin.getDatabase().startRecovery(
                newDiscordId, nick,
                minutes("recovery.request-minutes", 30),
                minutes("recovery.request-cooldown-minutes", 60),
                Math.max(6, Math.min(12, plugin.getConfig().getInt("recovery.proof-code-length", 8))),
                plugin.usesPasswords());
        if (result.status() == DatabaseManager.RecoveryStartStatus.OK) {
            RecoveryRequest r = result.request();
            plugin.getSecurityLog().log(Level.WARNING, Type.RECOVERY_REQUESTED, parse(r.uuid()), newDiscordId,
                    "discord", "ok", "request=" + r.id() + " name=" + r.playerName());
            DiscordBot bot = plugin.getDiscordBot();
            if (bot != null) {
                bot.dmRecoveryWarning(r);
            }
        } else {
            plugin.getSecurityLog().log(Level.INFO, Type.RECOVERY_REQUESTED, null, newDiscordId,
                    "discord", result.status().name().toLowerCase(), null);
        }
        return result;
    }

    public RecoveryConfirmResult confirm(String newDiscordId, String code) throws SQLException {
        RecoveryConfirmResult result = plugin.getDatabase().confirmRecovery(
                newDiscordId, code,
                plugin.getConfig().getInt("recovery.max-proof-attempts", 5),
                Math.max(1L, plugin.getConfig().getLong("recovery.admin-wait-hours", 24)) * 3_600_000L);
        RecoveryRequest r = result.request();
        switch (result.status()) {
            case OK -> {
                plugin.getSecurityLog().log(Level.WARNING, Type.RECOVERY_PROOF_OK, parse(r.uuid()), newDiscordId,
                        "discord", "awaiting_admin", "request=" + r.id() + " name=" + r.playerName());
                DiscordBot bot = plugin.getDiscordBot();
                if (bot != null) {
                    bot.postRecoveryForReview(r);
                }
            }
            case TOO_MANY -> plugin.getSecurityLog().log(Level.HIGH, Type.RECOVERY_CANCELLED, parse(r.uuid()),
                    newDiscordId, "discord", "too_many_wrong_codes", "request=" + r.id());
            case WRONG_CODE -> plugin.getSecurityLog().log(Level.WARNING, Type.RECOVERY_PROOF_FAILED, parse(r.uuid()),
                    newDiscordId, "discord", "wrong_code", "request=" + r.id());
            default -> { }
        }
        return result;
    }

    /** An administrator approves a request: the binding moves to the new Discord account. */
    public RecoveryDecisionResult approve(long id, String by) throws SQLException {
        RecoveryDecisionResult result = plugin.getDatabase().approveRecovery(id, by);
        if (result.status() == DatabaseManager.RecoveryDecisionStatus.OK) {
            RecoveryRequest r = result.request();
            plugin.getSecurityLog().log(Level.HIGH, Type.RECOVERY_APPROVED, parse(r.uuid()), r.newDiscordId(),
                    by, "ok", "request=" + r.id() + " old=" + r.oldDiscordId() + " name=" + r.playerName());
            DiscordBot bot = plugin.getDiscordBot();
            if (bot != null) {
                bot.removeRole(r.oldDiscordId());
                bot.giveRole(r.newDiscordId());
                bot.dm(r.newDiscordId(), text("dm-recovery-approved-new", r));
                bot.dm(r.oldDiscordId(), text("dm-recovery-approved-old", r));
            }
            plugin.whitelistAdd(r.playerName());
        }
        return result;
    }

    public RecoveryRequest deny(long id, String by) throws SQLException {
        RecoveryRequest r = plugin.getDatabase().finishRecovery(id, "DENIED", by);
        if (r != null) {
            plugin.getSecurityLog().log(Level.WARNING, Type.RECOVERY_DENIED, parse(r.uuid()), r.newDiscordId(),
                    by, "denied", "request=" + r.id());
            DiscordBot bot = plugin.getDiscordBot();
            if (bot != null) {
                bot.dm(r.newDiscordId(), text("dm-recovery-denied", r));
            }
        }
        return r;
    }

    public RecoveryRequest cancelByOldOwner(long id, String oldDiscordId) throws SQLException {
        RecoveryRequest r = plugin.getDatabase().cancelRecoveryByOldOwner(id, oldDiscordId);
        if (r != null) {
            plugin.getSecurityLog().log(Level.HIGH, Type.RECOVERY_CANCELLED, parse(r.uuid()), oldDiscordId,
                    "discord", "old_owner_says_not_me", "request=" + r.id() + " requester=" + r.newDiscordId());
        }
        return r;
    }

    public RecoveryRequest cancelByRequester(String newDiscordId) throws SQLException {
        RecoveryRequest r = plugin.getDatabase().cancelRecoveryByRequester(newDiscordId);
        if (r != null) {
            plugin.getSecurityLog().log(Level.INFO, Type.RECOVERY_CANCELLED, parse(r.uuid()), newDiscordId,
                    "discord", "requester", "request=" + r.id());
        }
        return r;
    }

    public RecoveryRequest cancelByPlayer(UUID uuid) throws SQLException {
        RecoveryRequest r = plugin.getDatabase().cancelRecoveryByPlayer(uuid);
        if (r != null) {
            plugin.getSecurityLog().log(Level.HIGH, Type.RECOVERY_CANCELLED, uuid, r.newDiscordId(),
                    "minecraft", "player_says_not_me", "request=" + r.id());
        }
        return r;
    }

    // ------------------------------------------------------------ in game

    /** Called when an authenticated player joins: shows the proof code if someone asked to recover this account. */
    public void showProofOnJoin(Player player) {
        if (!enabled()) return;
        UUID uuid = player.getUniqueId();
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                RecoveryRequest r = plugin.getDatabase().getProofRequestForUuid(uuid);
                if (r == null) return;
                plugin.getDatabase().markProofShown(r.id());
                // The code itself is never logged.
                plugin.getSecurityLog().log(Level.INFO, Type.RECOVERY_PROOF_SHOWN, uuid, null,
                        "minecraft", "shown", "request=" + r.id());
                String message = plugin.cfg("messages.recovery-proof", "")
                        .replace("%code%", r.proofCode())
                        .replace("%discord%", r.newDiscordId());
                Bukkit.getScheduler().runTask(plugin, () -> {
                    if (player.isOnline()) {
                        player.sendMessage(Text.colored(message));
                    }
                });
            } catch (Exception e) {
                plugin.logError("Could not show the recovery code", e);
            }
        });
    }

    // ---------------------------------------------------------------- helpers

    private String text(String key, RecoveryRequest r) {
        return plugin.cfg("messages." + key, "")
                .replace("%player%", r.playerName())
                .replace("%new%", r.newDiscordId())
                .replace("%old%", r.oldDiscordId())
                .replace("%id%", String.valueOf(r.id()));
    }

    private static UUID parse(String s) {
        try {
            return s == null ? null : UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
