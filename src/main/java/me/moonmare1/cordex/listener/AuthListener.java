package me.moonmare1.cordex.listener;

import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent.Result;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

public class AuthListener implements Listener {

    private final Cordex plugin;

    public AuthListener(Cordex plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        // Don't touch events other plugins already denied (bans etc.)
        if (event.getLoginResult() != Result.ALLOWED) {
            return;
        }
        // Fail closed: if the plugin could not start properly, nobody gets in
        if (plugin.isLockdown()) {
            event.disallow(Result.KICK_OTHER, Text.colored(plugin.cfg("messages.auth-kick-error", "")));
            return;
        }
        try {
            if (plugin.getDatabase().isVerifiedAndSync(event.getUniqueId(), event.getName())) {
                // Bound player: refuse a second connection under the same nick (also while it is authenticating)
                if (plugin.getSessions().isBusy(event.getUniqueId())) {
                    plugin.getSecurityLog().log(Level.WARNING, Type.DUPLICATE_LOGIN, event.getUniqueId(), null,
                            sourceOf(event), "refused", "name=" + event.getName());
                    event.disallow(Result.KICK_OTHER, Text.colored(plugin.cfg("messages.auth-kick-already-online", "")));
                    return;
                }
                String ip = event.getAddress() != null ? event.getAddress().getHostAddress() : null;
                plugin.getSessions().setIp(event.getUniqueId(), ip);
                if (ip != null && plugin.getPremium() != null
                        && plugin.getPremium().claimVerified(event.getName(), ip)) {
                    plugin.getSessions().markPremiumVerified(event.getUniqueId());
                }
                return;
            }
            DatabaseManager.IssuedCode issued = plugin.getDatabase().getOrCreateCode(
                    event.getUniqueId(), event.getName(), plugin.codeLength(), plugin.codeTtlMs());
            if (issued.created()) {
                // The code itself is never logged.
                plugin.getSecurityLog().log(Level.INFO, Type.CODE_ISSUED, event.getUniqueId(), null,
                        sourceOf(event), "ok", "name=" + event.getName());
            }
            String kickMsg = plugin.cfg("messages.kick", "").replace("%code%", issued.code());
            event.disallow(Result.KICK_WHITELIST, Text.colored(kickMsg));
        } catch (Exception e) {
            plugin.logError("Database error on pre-login", e);
            event.disallow(Result.KICK_OTHER, Text.colored(plugin.cfg("messages.auth-kick-error", "")));
        }
    }

    private String sourceOf(AsyncPlayerPreLoginEvent event) {
        if (plugin.getConfig().getBoolean("logging.record-ip", false) && event.getAddress() != null) {
            return "minecraft ip=" + event.getAddress().getHostAddress();
        }
        return "minecraft";
    }
}
