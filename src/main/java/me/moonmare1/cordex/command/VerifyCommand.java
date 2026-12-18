package me.moonmare1.cordex.command;

import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

public class VerifyCommand implements CommandExecutor, TabCompleter {

    private static final Pattern DISCORD_ID = Pattern.compile("\\d{17,20}");

    private final Cordex plugin;

    public VerifyCommand(Cordex plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission("cordex.verify")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return true;
        }
        if (args.length != 2) {
            sender.sendMessage(Component.text("§cИспользование: /" + label + " <player> <discord_id>"));
            return true;
        }

        String playerName = args[0];
        String discordId = args[1];
        if (!Cordex.isValidName(playerName) || !DISCORD_ID.matcher(discordId).matches()) {
            sender.sendMessage(Text.colored(plugin.cfg("messages.manual-bad-args", "")));
            return true;
        }

        // Only use the UUID if it's already known locally (no Mojang lookup on the main thread);
        // otherwise it gets filled in on the player's next login.
        OfflinePlayer cached = Bukkit.getOfflinePlayerIfCached(playerName);
        UUID uuid = cached != null ? cached.getUniqueId() : null;
        String source = "command:" + sender.getName();

        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                DatabaseManager.ManualResult result = plugin.getDatabase().linkManual(playerName, uuid, discordId);
                plugin.getSecurityLog().log(
                        result == DatabaseManager.ManualResult.OK ? Level.INFO : Level.WARNING,
                        Type.MANUAL_LINK, uuid, discordId, source, result.name().toLowerCase(), "name=" + playerName);
                Bukkit.getScheduler().runTask(plugin, () -> finish(sender, result, playerName, discordId));
            } catch (Exception e) {
                plugin.logError("Error in /verify", e);
                plugin.getSecurityLog().log(Level.WARNING, Type.ERROR, uuid, discordId, source,
                        "internal_error", e.getClass().getSimpleName());
                Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text("§cОшибка, см. консоль.")));
            }
        });
        return true;
    }

    private void finish(CommandSender sender, DatabaseManager.ManualResult result, String playerName, String discordId) {
        switch (result) {
            case PLAYER_LINKED -> sender.sendMessage(Text.colored(
                    plugin.cfg("messages.manual-verify-fail", "").replace("%player%", playerName)));
            case DISCORD_LINKED -> sender.sendMessage(Text.colored(plugin.cfg("messages.manual-discord-linked", "")));
            case OK -> {
                Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "whitelist add " + playerName);
                plugin.getDiscordBot().giveRole(discordId);
                sender.sendMessage(Text.colored(
                        plugin.cfg("messages.manual-verify-success", "").replace("%player%", playerName)));
            }
        }
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            String prefix = args[0].toLowerCase();
            return Bukkit.getOnlinePlayers().stream()
                    .map(Player::getName)
                    .filter(n -> n.toLowerCase().startsWith(prefix))
                    .toList();
        }
        return List.of();
    }
}
