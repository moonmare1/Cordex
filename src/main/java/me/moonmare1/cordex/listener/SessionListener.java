package me.moonmare1.cordex.listener;

import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.util.UUID;

/** Last line of defence: nobody stays in the world without having passed authentication. */
public class SessionListener implements Listener {

    private final Cordex plugin;

    public SessionListener(Cordex plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        plugin.getSessions().endAuth(uuid);
        if (!plugin.getSessions().consumeAuthenticated(uuid)) {
            plugin.getSecurityLog().log(Level.CRITICAL, Type.AUTH_BYPASS, uuid, null,
                    "minecraft", "kicked", "joined without passing authentication, name=" + player.getName());
            event.joinMessage(null);
            player.kick(Text.colored(plugin.cfg("messages.auth-kick-bypass", "")));
            return;
        }
        plugin.getSessions().markOnline(uuid);
        plugin.getRecovery().showProofOnJoin(player);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        plugin.getSessions().markOffline(event.getPlayer().getUniqueId());
    }
}
