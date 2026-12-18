package me.moonmare1.cordex.listener;

import io.papermc.paper.connection.PlayerGameConnection;
import io.papermc.paper.dialog.DialogResponseView;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.auth.AuthDialogs;
import me.moonmare1.cordex.auth.PasswordHasher;
import me.moonmare1.cordex.auth.PasswordPolicy;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.util.UUID;

/** Handles the "change password" dialog opened with /password (in game). */
public class PasswordChangeListener implements Listener {

    private final Cordex plugin;

    public PasswordChangeListener(Cordex plugin) {
        this.plugin = plugin;
    }

    @EventHandler
    public void onClick(PlayerCustomClickEvent event) {
        if (!event.getIdentifier().equals(AuthDialogs.CHANGE)) return;
        if (!(event.getCommonConnection() instanceof PlayerGameConnection connection)) return;
        DialogResponseView view = event.getDialogResponseView();
        if (view == null) return;

        Player player = connection.getPlayer();
        String oldPassword = nz(view.getText("old"));
        String newPassword = nz(view.getText("new"));
        String confirm = nz(view.getText("confirm"));

        // Hashing is heavy: never on the main thread
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () ->
                process(player, player.getUniqueId(), player.getName(), oldPassword, newPassword, confirm));
    }

    private void process(Player player, UUID uuid, String name, String oldPassword, String newPassword, String confirm) {
        try {
            String stored = plugin.getDatabase().getPasswordHash(uuid);
            if (stored == null) {
                tell(player, plugin.cfg("messages.password-change-no-password", ""));
                return;
            }

            long delay = plugin.getAccountThrottle().delayMs(uuid);
            if (delay > 0) {
                Thread.sleep(delay);
            }
            if (!plugin.getPasswordHasher().verify(oldPassword, stored)) {
                plugin.getAccountThrottle().fail(uuid);
                plugin.getSecurityLog().log(Level.WARNING, Type.PASSWORD_CHANGE_FAILED, uuid, null,
                        "minecraft", "wrong_old_password", "name=" + name);
                reopen(player, plugin.cfg("messages.auth-error-wrong-old", ""));
                return;
            }
            if (!newPassword.equals(confirm)) {
                reopen(player, plugin.cfg("messages.auth-error-mismatch", ""));
                return;
            }
            PasswordPolicy policy = plugin.getPasswordPolicy();
            PasswordPolicy.Result check = policy.validate(newPassword, name);
            if (check != PasswordPolicy.Result.OK) {
                reopen(player, policyMessage(policy, check));
                return;
            }

            String hash = plugin.getPasswordHasher().hash(newPassword);
            plugin.getDatabase().updatePassword(uuid, hash);
            plugin.getAccountThrottle().reset(uuid);
            plugin.getSecurityLog().log(Level.INFO, Type.PASSWORD_CHANGED, uuid, null,
                    "minecraft", "ok", "name=" + name);
            tell(player, plugin.cfg("messages.password-change-success", ""));
            plugin.notifyOwner(uuid, name, "dm-password-changed");
        } catch (PasswordHasher.BusyException e) {
            tell(player, plugin.cfg("messages.auth-kick-busy", ""));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            plugin.logError("Error changing password", e);
            tell(player, plugin.cfg("messages.auth-kick-error", ""));
        }
    }

    private void reopen(Player player, String error) {
        Bukkit.getScheduler().runTask(plugin, () -> {
            if (player.isOnline()) {
                player.showDialog(plugin.getAuthDialogs().changePassword(error));
            }
        });
    }

    private void tell(Player player, String text) {
        Component message = Text.colored(text);
        Bukkit.getScheduler().runTask(plugin, () -> {
            if (player.isOnline()) {
                player.sendMessage(message);
            }
        });
    }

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

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
