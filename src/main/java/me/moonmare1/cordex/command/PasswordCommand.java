package me.moonmare1.cordex.command;

import net.kyori.adventure.text.Component;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.util.Text;

/** /password — opens the change-password dialog. The password itself is typed into the dialog, not the chat. */
public class PasswordCommand implements CommandExecutor {

    private final Cordex plugin;

    public PasswordCommand(Cordex plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage(Component.text("Только для игроков."));
            return true;
        }
        if (!sender.hasPermission("cordex.password")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return true;
        }
        if (!plugin.usesPasswords()) {
            player.sendMessage(Text.colored(plugin.cfg("messages.password-not-needed", "")));
            return true;
        }
        player.showDialog(plugin.getAuthDialogs().changePassword(null));
        return true;
    }
}
