package me.moonmare1.cordex.command;

import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.premium.PremiumService;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** /premium on | off | status — licensed login for the player's own nickname (offline-mode servers only). */
public class PremiumCommand implements CommandExecutor, TabCompleter {

    private final Cordex plugin;
    private final Map<UUID, Long> lastUse = new ConcurrentHashMap<>();

    public PremiumCommand(Cordex plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage(Component.text("Только для игроков."));
            return true;
        }
        if (!sender.hasPermission("cordex.premium")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return true;
        }
        PremiumService service = plugin.getPremium();
        if (Bukkit.getOnlineMode()) {
            tell(player, "premium-online-mode");
            return true;
        }
        if (service == null || !service.isRunning()) {
            tell(player, "premium-not-available");
            return true;
        }
        if (args.length != 1) {
            tell(player, "premium-usage");
            return true;
        }
        long now = System.currentTimeMillis();
        Long last = lastUse.put(player.getUniqueId(), now);
        if (last != null && now - last < 5_000L) {
            tell(player, "premium-too-fast");
            return true;
        }

        UUID uuid = player.getUniqueId();
        String name = player.getName();
        switch (args[0].toLowerCase()) {
            case "on" -> enable(player, service, uuid, name);
            case "off" -> Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                try {
                    boolean removed = plugin.getDatabase().removePremium(uuid);
                    service.forget(name);
                    if (removed) {
                        plugin.getSecurityLog().log(Level.INFO, Type.PREMIUM_DISABLED, uuid, null,
                                "minecraft", "by_player", "name=" + name);
                        service.logDisabled(name, "игрок");
                    }
                    tellLater(player, "premium-disabled");
                } catch (Exception e) {
                    plugin.logError("Error in /premium off", e);
                    tellLater(player, "auth-kick-error");
                }
            });
            case "status" -> {
                PremiumService.Entry entry = service.get(name);
                tell(player, entry == null ? "premium-status-off"
                        : entry.active() ? "premium-status-active" : "premium-status-pending");
            }
            default -> tell(player, "premium-usage");
        }
        return true;
    }

    private void enable(Player player, PremiumService service, UUID uuid, String name) {
        service.lookupUuid(name).whenComplete((premiumUuid, error) -> {
            if (error != null) {
                tellLater(player, "premium-lookup-failed");
                return;
            }
            if (premiumUuid == null) {
                tellLater(player, "premium-not-licensed");
                return;
            }
            Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                try {
                    plugin.getDatabase().upsertPremiumPending(uuid, name, premiumUuid);
                    service.put(new PremiumService.Entry(uuid, name, premiumUuid, false));
                    plugin.getSecurityLog().log(Level.INFO, Type.PREMIUM_ENABLED, uuid, null,
                            "minecraft", "pending", "name=" + name);
                    service.logEnabled(name);
                    tellLater(player, "premium-enabled");
                } catch (Exception e) {
                    plugin.logError("Error in /premium on", e);
                    tellLater(player, "auth-kick-error");
                }
            });
        });
    }

    private void tell(Player player, String key) {
        player.sendMessage(Text.colored(plugin.cfg("messages." + key, "")));
    }

    private void tellLater(Player player, String key) {
        if (!plugin.isEnabled()) return;
        Component message = Text.colored(plugin.cfg("messages." + key, ""));
        Bukkit.getScheduler().runTask(plugin, () -> {
            if (player.isOnline()) player.sendMessage(message);
        });
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            String prefix = args[0].toLowerCase();
            return List.of("on", "off", "status").stream().filter(s -> s.startsWith(prefix)).toList();
        }
        return List.of();
    }
}
