package me.moonmare1.cordex.command;

import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.util.Text;

/** /recovery cancel — the real owner of the account cancels a recovery request he did not make. */
public class RecoveryCommand implements CommandExecutor {

    private final Cordex plugin;

    public RecoveryCommand(Cordex plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage(Component.text("Только для игроков."));
            return true;
        }
        if (!sender.hasPermission("cordex.recovery")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return true;
        }
        if (args.length != 1 || !args[0].equalsIgnoreCase("cancel")) {
            sender.sendMessage(Component.text("§cИспользование: /" + label + " cancel"));
            return true;
        }
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                boolean cancelled = plugin.getRecovery().cancelByPlayer(player.getUniqueId()) != null;
                Component message = Text.colored(plugin.cfg(cancelled
                        ? "messages.recovery-cancel-success" : "messages.recovery-cancel-none", ""));
                Bukkit.getScheduler().runTask(plugin, () -> {
                    if (player.isOnline()) player.sendMessage(message);
                });
            } catch (Exception e) {
                plugin.logError("Error in /recovery cancel", e);
            }
        });
        return true;
    }
}
