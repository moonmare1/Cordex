package me.moonmare1.cordex.command;

import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.db.DatabaseManager.RecoveryDecisionResult;
import me.moonmare1.cordex.db.DatabaseManager.RecoveryRequest;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.UUID;

/**
 * /cordex log [count]                       — latest security log entries
 * /cordex resetpassword &lt;player&gt; [confirm] — force a password reset (the player registers a new one)
 * /cordex recovery list | approve &lt;id&gt; confirm | deny &lt;id&gt; — decide access recovery requests
 */
public class AdminCommand implements CommandExecutor, TabCompleter {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final Cordex plugin;

    public AdminCommand(Cordex plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission("cordex.admin")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return true;
        }
        if (args.length >= 1 && args[0].equalsIgnoreCase("log")) {
            showLog(sender, args);
            return true;
        }
        if (args.length >= 1 && args[0].equalsIgnoreCase("resetpassword")) {
            resetPassword(sender, label, args);
            return true;
        }
        if (args.length >= 1 && args[0].equalsIgnoreCase("premium")) {
            premiumCommand(sender, label, args);
            return true;
        }
        if (args.length >= 1 && args[0].equalsIgnoreCase("recovery")) {
            recoveryCommand(sender, label, args);
            return true;
        }
        sender.sendMessage(Component.text("§cИспользование: /" + label
                + " log [количество] | resetpassword <ник> [confirm] | recovery list|approve|deny"));
        return true;
    }

    // ------------------------------------------------------- licensed login

    /** /cordex premium off <player>: switches licensed login off for a player (for example if he is locked out). */
    private void premiumCommand(CommandSender sender, String label, String[] args) {
        if (!sender.hasPermission("cordex.admin.premium")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return;
        }
        if (args.length != 3 || !args[1].equalsIgnoreCase("off") || !Cordex.isValidName(args[2])) {
            sender.sendMessage(Component.text("§cИспользование: /" + label + " premium off <ник>"));
            return;
        }
        String name = args[2];
        String source = "command:" + sender.getName();
        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                UUID uuid = plugin.getDatabase().findUuidByName(name);
                boolean removed = uuid != null && plugin.getDatabase().removePremium(uuid);
                if (plugin.getPremium() != null) plugin.getPremium().forget(name);
                if (removed) {
                    plugin.getSecurityLog().log(Level.WARNING, Type.PREMIUM_DISABLED, uuid, null, source, "by_admin",
                            "name=" + name);
                    if (plugin.getPremium() != null) plugin.getPremium().logDisabled(name, sender.getName());
                }
                Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text(removed
                        ? "§aЛицензионный вход для " + name + " выключен: он входит по паролю."
                        : "§eУ игрока " + name + " лицензионный вход не был включён.")));
            } catch (Exception e) {
                plugin.logError("Error in /cordex premium", e);
                Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text("§cОшибка, см. консоль.")));
            }
        });
    }

    // -------------------------------------------------------------- recovery

    private void recoveryCommand(CommandSender sender, String label, String[] args) {
        if (!sender.hasPermission("cordex.admin.recovery")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return;
        }
        String sub = args.length >= 2 ? args[1].toLowerCase() : "";
        String source = "command:" + sender.getName();
        switch (sub) {
            case "list" -> Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                try {
                    List<RecoveryRequest> list = plugin.getDatabase().listAwaitingAdmin(20);
                    Bukkit.getScheduler().runTask(plugin, () -> {
                        if (list.isEmpty()) {
                            sender.sendMessage(Component.text("§7Заявок на восстановление, ожидающих решения, нет."));
                            return;
                        }
                        sender.sendMessage(Component.text("§6Заявки на восстановление (ожидают решения):"));
                        for (RecoveryRequest r : list) {
                            sender.sendMessage(Component.text("§e#" + r.id() + " §f" + r.playerName()
                                    + " §7старый Discord " + r.oldDiscordId() + " → новый " + r.newDiscordId()
                                    + " §7до " + TIME.format(Instant.ofEpochMilli(r.expiresAt()))));
                        }
                    });
                } catch (Exception e) {
                    plugin.logError("Error listing recovery requests", e);
                    Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text("§cОшибка, см. консоль.")));
                }
            });
            case "approve", "deny" -> {
                long id;
                try {
                    id = Long.parseLong(args.length >= 3 ? args[2] : "");
                } catch (NumberFormatException e) {
                    sender.sendMessage(Component.text("§cИспользование: /" + label + " recovery approve <номер> confirm | deny <номер>"));
                    return;
                }
                boolean approve = sub.equals("approve");
                if (approve && !(args.length >= 4 && args[3].equalsIgnoreCase("confirm"))) {
                    sender.sendMessage(Component.text("§eОдобрение переносит привязку ника на другой Discord-аккаунт. Для подтверждения: /"
                            + label + " recovery approve " + id + " confirm"));
                    return;
                }
                final long requestId = id;
                Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                    try {
                        String text;
                        if (approve) {
                            RecoveryDecisionResult result = plugin.getRecovery().approve(requestId, source);
                            text = result.status() == DatabaseManager.RecoveryDecisionStatus.OK
                                    ? "§aЗаявка #" + requestId + " одобрена, привязка перенесена."
                                    : "§cЗаявку нельзя одобрить: " + result.status().name().toLowerCase() + ".";
                        } else {
                            text = plugin.getRecovery().deny(requestId, source) != null
                                    ? "§aЗаявка #" + requestId + " отклонена."
                                    : "§cЗаявка не найдена или уже обработана.";
                        }
                        Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text(text)));
                    } catch (Exception e) {
                        plugin.logError("Error deciding a recovery request", e);
                        Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text("§cОшибка, см. консоль.")));
                    }
                });
            }
            default -> sender.sendMessage(Component.text("§cИспользование: /" + label
                    + " recovery list | approve <номер> confirm | deny <номер>"));
        }
    }

    // ------------------------------------------------------------------ log

    private void showLog(CommandSender sender, String[] args) {
        int count = 10;
        if (args.length >= 2) {
            try {
                count = Math.max(1, Math.min(20, Integer.parseInt(args[1])));
            } catch (NumberFormatException e) {
                sender.sendMessage(Component.text("§cКоличество должно быть числом от 1 до 20."));
                return;
            }
        }
        final int limit = count;

        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                List<DatabaseManager.SecurityRow> rows = plugin.getDatabase().recentSecurityEvents(limit);
                Bukkit.getScheduler().runTask(plugin, () -> show(sender, rows));
            } catch (Exception e) {
                plugin.logError("Error reading the security log", e);
                Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text("§cОшибка, см. консоль.")));
            }
        });
    }

    private void show(CommandSender sender, List<DatabaseManager.SecurityRow> rows) {
        if (rows.isEmpty()) {
            sender.sendMessage(Component.text("§7Журнал безопасности пуст."));
            return;
        }
        sender.sendMessage(Component.text("§6Журнал безопасности (последние " + rows.size() + "):"));
        for (DatabaseManager.SecurityRow r : rows) {
            String color = switch (r.level()) {
                case "WARNING" -> "§e";
                case "HIGH" -> "§c";
                case "CRITICAL" -> "§4";
                default -> "§7";
            };
            StringBuilder sb = new StringBuilder();
            sb.append(color).append(TIME.format(Instant.ofEpochMilli(r.ts())))
              .append(" ").append(r.level()).append(" ").append(r.type());
            if (r.uuid() != null) sb.append(" uuid=").append(r.uuid(), 0, Math.min(8, r.uuid().length()));
            if (r.discordId() != null) sb.append(" discord=").append(r.discordId());
            sb.append(" → ").append(r.result());
            if (r.details() != null) sb.append(" (").append(r.details()).append(")");
            sender.sendMessage(Component.text(sb.toString()));
        }
    }

    // -------------------------------------------------------- reset password

    private void resetPassword(CommandSender sender, String label, String[] args) {
        if (!sender.hasPermission("cordex.admin.resetpassword")) {
            sender.sendMessage(Component.text("§cНет прав."));
            return;
        }
        if (args.length < 2 || !Cordex.isValidName(args[1])) {
            sender.sendMessage(Component.text("§cИспользование: /" + label + " resetpassword <ник> [confirm]"));
            return;
        }
        String name = args[1];
        boolean confirmed = args.length >= 3 && args[2].equalsIgnoreCase("confirm");
        if (!confirmed) {
            sender.sendMessage(Component.text("§eЭто удалит пароль игрока " + name
                    + ": он войдёт под своим ником и зарегистрирует новый пароль. Для подтверждения: /"
                    + label + " resetpassword " + name + " confirm"));
            return;
        }
        String source = "command:" + sender.getName();

        Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                UUID uuid = plugin.getDatabase().findUuidByName(name);
                if (uuid == null) {
                    Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text(
                            "§cИгрок " + name + " не найден среди привязанных (или его UUID ещё неизвестен).")));
                    return;
                }
                boolean removed = plugin.getDatabase().deletePassword(uuid);
                plugin.getAccountThrottle().reset(uuid);
                plugin.getSecurityLog().log(Level.WARNING, Type.PASSWORD_RESET, uuid, null, source,
                        removed ? "ok" : "no_password", "name=" + name);
                if (removed) {
                    plugin.notifyOwner(uuid, name, "dm-password-reset");
                }
                Bukkit.getScheduler().runTask(plugin, () -> {
                    Player online = Bukkit.getPlayer(uuid);
                    if (online != null) {
                        online.kick(Component.text("Твой пароль был сброшен администратором. Зайди на сервер заново."));
                    }
                    sender.sendMessage(Component.text(removed
                            ? "§aПароль игрока " + name + " сброшен. При следующем входе он зарегистрирует новый."
                            : "§eУ игрока " + name + " ещё не было пароля."));
                });
            } catch (Exception e) {
                plugin.logError("Error resetting a password", e);
                Bukkit.getScheduler().runTask(plugin, () -> sender.sendMessage(Component.text("§cОшибка, см. консоль.")));
            }
        });
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            String prefix = args[0].toLowerCase();
            return List.of("log", "resetpassword", "recovery", "premium").stream().filter(s -> s.startsWith(prefix)).toList();
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("resetpassword")) {
            String prefix = args[1].toLowerCase();
            return Bukkit.getOnlinePlayers().stream()
                    .map(Player::getName)
                    .filter(n -> n.toLowerCase().startsWith(prefix))
                    .toList();
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("resetpassword")) {
            return List.of("confirm");
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("premium")) {
            return List.of("off");
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("recovery")) {
            return List.of("list", "approve", "deny");
        }
        return List.of();
    }
}
