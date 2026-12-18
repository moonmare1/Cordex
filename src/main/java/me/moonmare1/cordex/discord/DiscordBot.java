package me.moonmare1.cordex.discord;

import net.dv8tion.jda.api.EmbedBuilder;
import net.dv8tion.jda.api.JDA;
import net.dv8tion.jda.api.JDABuilder;
import net.dv8tion.jda.api.Permission;
import net.dv8tion.jda.api.entities.Guild;
import net.dv8tion.jda.api.entities.Member;
import net.dv8tion.jda.api.entities.MessageEmbed;
import net.dv8tion.jda.api.entities.Role;
import net.dv8tion.jda.api.entities.User;
import net.dv8tion.jda.api.entities.channel.concrete.TextChannel;
import net.dv8tion.jda.api.events.interaction.command.SlashCommandInteractionEvent;
import net.dv8tion.jda.api.events.interaction.component.ButtonInteractionEvent;
import net.dv8tion.jda.api.events.message.MessageReceivedEvent;
import net.dv8tion.jda.api.hooks.ListenerAdapter;
import net.dv8tion.jda.api.interactions.commands.OptionType;
import net.dv8tion.jda.api.interactions.commands.build.Commands;
import net.dv8tion.jda.api.interactions.commands.build.SubcommandData;
import net.dv8tion.jda.api.interactions.components.ActionRow;
import net.dv8tion.jda.api.interactions.components.buttons.Button;
import net.dv8tion.jda.api.requests.GatewayIntent;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.db.DatabaseManager;
import me.moonmare1.cordex.recovery.RecoveryManager;
import me.moonmare1.cordex.security.AttemptLimiter;
import me.moonmare1.cordex.security.SecurityLog.Level;
import me.moonmare1.cordex.security.SecurityLog.Type;
import me.moonmare1.cordex.util.Text;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Pattern;

public class DiscordBot extends ListenerAdapter {

    private static final String UNLINK_PREFIX = "cxunlink";
    private static final String RECOVER_PREFIX = "cxrecover";
    private static final long CONFIRM_VALID_MS = 60_000L;

    private static final Map<String, String> HISTORY_LABELS = Map.ofEntries(
            Map.entry("LINK_SUCCESS", "Привязка аккаунта"),
            Map.entry("UNLINK", "Отвязка аккаунта"),
            Map.entry("REGISTER_SUCCESS", "Регистрация пароля"),
            Map.entry("LOGIN_SUCCESS", "Вход на сервер"),
            Map.entry("LOGIN_FAILED", "Неверный пароль при входе"),
            Map.entry("PASSWORD_CHANGED", "Смена пароля"),
            Map.entry("PASSWORD_RESET", "Сброс пароля администратором"),
            Map.entry("MANUAL_LINK", "Ручная привязка администратором"),
            Map.entry("DUPLICATE_LOGIN", "Повторный вход под твоим ником (отклонён)"),
            Map.entry("RECOVERY_REQUESTED", "Запрос на восстановление доступа"),
            Map.entry("RECOVERY_APPROVED", "Привязка перенесена на другой Discord"),
            Map.entry("RECOVERY_CANCELLED", "Заявка на восстановление отменена"));

    private final Cordex plugin;
    private final String verifyChannelId;
    private final String guildId;
    private final String verifiedRoleId;
    private final boolean listenChannelCodes;
    private final long commandCooldownMs;
    private final int maxRetries;
    private final Pattern codePattern;
    private final AttemptLimiter limiter;
    private final Map<String, Long> lastCommand = new ConcurrentHashMap<>();
    private volatile JDA jda;

    public DiscordBot(Cordex plugin) {
        this.plugin = plugin;
        this.verifyChannelId = plugin.getConfig().getString("discord.verify-channel-id");
        this.guildId = plugin.getConfig().getString("discord.guild-id");
        this.verifiedRoleId = plugin.getConfig().getString("discord.verified-role-id");
        this.listenChannelCodes = plugin.getConfig().getBoolean("discord.listen-channel-codes", true);
        this.commandCooldownMs = Math.max(0, plugin.getConfig().getLong("discord.command-cooldown-seconds", 3)) * 1000L;
        this.maxRetries = Math.max(0, plugin.getConfig().getInt("discord.connect-retries", 5));
        this.codePattern = Pattern.compile("[" + DatabaseManager.CODE_ALPHABET + "]{" + plugin.codeLength() + "}");
        this.limiter = new AttemptLimiter(
                plugin.getConfig().getInt("security.max-attempts", 5),
                plugin.getConfig().getLong("security.lockout-minutes", 10) * 60_000L);
    }

    public AttemptLimiter getLimiter() {
        return limiter;
    }

    public void cleanup() {
        limiter.cleanup();
        long now = System.currentTimeMillis();
        lastCommand.entrySet().removeIf(e -> now - e.getValue() > 60_000L);
    }

    // ------------------------------------------------------------ connection

    /** Call from an async thread. Retries on network errors with growing pauses. */
    public void startWithRetry() {
        attempt(1);
    }

    private void attempt(int n) {
        if (!plugin.isEnabled()) return;
        try {
            connect();
        } catch (Exception e) {
            String type = e.getClass().getSimpleName();
            if (type.equals("InvalidTokenException")) {
                plugin.getLogger().severe("Discord rejected the bot token. Check discord.token in config.yml. Not retrying.");
                return;
            }
            if (e instanceof IllegalStateException) {
                // e.g. disallowed intents: retrying won't help
                plugin.logError("Discord login was rejected (is Message Content Intent enabled for the bot? "
                        + "Or set discord.listen-channel-codes: false)", e);
                return;
            }
            if (n > maxRetries) {
                plugin.logError("Could not connect to Discord, giving up", e);
                return;
            }
            long delaySec = Math.min(60L, 5L << (n - 1));
            plugin.logError("Discord connection failed (attempt " + n + "/" + (maxRetries + 1)
                    + "), retrying in " + delaySec + "s", e);
            if (plugin.isEnabled()) {
                Bukkit.getScheduler().runTaskLaterAsynchronously(plugin, () -> attempt(n + 1), delaySec * 20L);
            }
        }
    }

    private void connect() throws Exception {
        String token = plugin.getConfig().getString("discord.token");
        JDABuilder builder = JDABuilder.createDefault(token)
                .enableIntents(GatewayIntent.GUILD_MESSAGES)
                .addEventListeners(this);
        if (listenChannelCodes) {
            builder.enableIntents(GatewayIntent.MESSAGE_CONTENT);
        }
        JDA built = builder.build();
        try {
            built.awaitReady();
        } catch (Exception e) {
            built.shutdownNow();
            throw e;
        }
        jda = built;
        plugin.getLogger().info("Discord bot connected as " + built.getSelfUser().getName());
        registerCommands(built);
    }

    private void registerCommands(JDA built) {
        Guild guild = built.getGuildById(guildId);
        if (guild == null) {
            plugin.getLogger().warning("Guild not found: " + guildId + " (slash commands were not registered)");
            return;
        }
        guild.updateCommands().addCommands(
                Commands.slash("link", "Привязать Minecraft-аккаунт по коду")
                        .addOption(OptionType.STRING, "code", "Код, который показал сервер", true),
                Commands.slash("account", "Информация о привязанном аккаунте"),
                Commands.slash("unlink", "Отвязать Minecraft-аккаунт"),
                Commands.slash("verify", "Повторно проверить роль и whitelist"),
                Commands.slash("history", "Последние события по твоему аккаунту"),
                Commands.slash("status", "Состояние Minecraft-сервера"),
                Commands.slash("recover", "Восстановить привязку, если потерян старый Discord")
                        .addSubcommands(
                                new SubcommandData("start", "Начать восстановление для ника")
                                        .addOption(OptionType.STRING, "nick", "Ник игрока", true),
                                new SubcommandData("confirm", "Подтвердить владение кодом из игры")
                                        .addOption(OptionType.STRING, "code", "Код, показанный в игре", true),
                                new SubcommandData("cancel", "Отменить свою заявку"))
        ).queue(
                ok -> plugin.getLogger().info("Slash commands registered."),
                err -> plugin.getLogger().warning("Could not register slash commands. Was the bot invited "
                        + "with the applications.commands scope?"));
    }

    public void shutdown() {
        JDA current = jda;
        if (current == null) return;
        current.shutdown();
        try {
            if (!current.awaitShutdown(5, TimeUnit.SECONDS)) {
                current.shutdownNow();
            }
        } catch (InterruptedException e) {
            current.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    // ------------------------------------------------- codes in the channel

    @Override
    public void onMessageReceived(MessageReceivedEvent event) {
        if (!listenChannelCodes) return;
        if (event.getAuthor().isBot()) return;
        if (!event.getChannel().getId().equals(verifyChannelId)) return;
        if (!plugin.isEnabled()) return;

        String code = event.getMessage().getContentRaw().trim().toUpperCase(Locale.ROOT);
        if (!codePattern.matcher(code).matches()) return;

        String discordId = event.getAuthor().getId();
        long lockMs = limiter.remainingLockMs(discordId);
        if (lockMs > 0) {
            event.getChannel().sendMessage(lockedMessage(lockMs)).queue(null, err -> { });
            return;
        }
        async(() -> processCode(code, discordId,
                text -> event.getChannel().sendMessage(text).queue(null, err -> { })));
    }

    // -------------------------------------------------------- slash commands

    @Override
    public void onSlashCommandInteraction(SlashCommandInteractionEvent event) {
        if (!plugin.isEnabled()) return;
        String discordId = event.getUser().getId();
        if (tooFast(discordId)) {
            event.reply(plugin.cfg("messages.discord-too-fast", "")).setEphemeral(true).queue();
            return;
        }
        switch (event.getName()) {
            case "link" -> handleLink(event, discordId);
            case "account" -> handleAccount(event, discordId);
            case "unlink" -> handleUnlink(event, discordId);
            case "verify" -> handleVerify(event, discordId);
            case "history" -> handleHistory(event, discordId);
            case "status" -> handleStatus(event);
            case "recover" -> handleRecover(event, discordId);
            default -> { }
        }
    }

    private boolean tooFast(String discordId) {
        if (commandCooldownMs <= 0) return false;
        long now = System.currentTimeMillis();
        Long last = lastCommand.put(discordId, now);
        return last != null && now - last < commandCooldownMs;
    }

    private void handleLink(SlashCommandInteractionEvent event, String discordId) {
        event.deferReply(true).queue();
        var option = event.getOption("code");
        String code = option == null ? "" : option.getAsString().trim().toUpperCase(Locale.ROOT);
        Consumer<String> reply = text -> event.getHook().sendMessage(text).queue(null, err -> { });

        long lockMs = limiter.remainingLockMs(discordId);
        if (lockMs > 0) {
            reply.accept(lockedMessage(lockMs));
            return;
        }
        if (!codePattern.matcher(code).matches()) {
            reply.accept(plugin.cfg("messages.discord-bad-code", "").replace("%length%", String.valueOf(plugin.codeLength())));
            return;
        }
        async(() -> processCode(code, discordId, reply));
    }

    private void handleAccount(SlashCommandInteractionEvent event, String discordId) {
        event.deferReply(true).queue();
        async(() -> {
            try {
                DatabaseManager.AccountInfo info = plugin.getDatabase().getAccountByDiscordId(discordId);
                if (info == null) {
                    event.getHook().sendMessage(plugin.cfg("messages.discord-not-linked", "")).queue();
                    return;
                }
                plugin.isWhitelisted(info.uuid()).thenAccept(whitelisted -> {
                    EmbedBuilder eb = new EmbedBuilder()
                            .setTitle(plugin.cfg("messages.discord-account-title", "Account"))
                            .setColor(0x57F287)
                            .addField(plugin.cfg("messages.discord-label-nick", ""), "`" + info.playerName() + "`", true)
                            .addField(plugin.cfg("messages.discord-label-uuid", ""),
                                    info.uuid() == null ? plugin.cfg("messages.discord-value-unknown", "") : "`" + info.uuid() + "`", false)
                            .addField(plugin.cfg("messages.discord-label-linked", ""), time(info.verifiedAt()), true)
                            .addField(plugin.cfg("messages.discord-label-last-login", ""),
                                    info.lastLoginAt() > 0 ? time(info.lastLoginAt()) : plugin.cfg("messages.discord-value-never", ""), true)
                            .addField(plugin.cfg("messages.discord-label-password", ""),
                                    !plugin.usesPasswords()
                                            ? plugin.cfg("messages.discord-value-password-not-required", "")
                                            : info.hasPassword()
                                            ? plugin.cfg("messages.discord-value-password-set", "").replace("%date%", time(info.passwordChangedAt()))
                                            : plugin.cfg("messages.discord-value-password-none", ""), false)
                            .addField(plugin.cfg("messages.discord-label-whitelist", ""),
                                    whitelisted == null ? plugin.cfg("messages.discord-value-unknown", "")
                                            : plugin.cfg(whitelisted ? "messages.discord-value-yes" : "messages.discord-value-no", ""), true);
                    event.getHook().sendMessageEmbeds(eb.build()).queue();
                });
            } catch (Exception e) {
                failed(event, "Error in /account", e);
            }
        });
    }

    private void handleUnlink(SlashCommandInteractionEvent event, String discordId) {
        event.deferReply(true).queue();
        if (!plugin.getConfig().getBoolean("link.allow-self-unlink", true)) {
            event.getHook().sendMessage(plugin.cfg("messages.discord-unlink-disabled", "")).queue();
            return;
        }
        async(() -> {
            try {
                DatabaseManager.AccountInfo info = plugin.getDatabase().getAccountByDiscordId(discordId);
                if (info == null) {
                    event.getHook().sendMessage(plugin.cfg("messages.discord-not-linked", "")).queue();
                    return;
                }
                long expiry = System.currentTimeMillis() + CONFIRM_VALID_MS;
                String yes = UNLINK_PREFIX + ":yes:" + discordId + ":" + expiry;
                String no = UNLINK_PREFIX + ":no:" + discordId + ":" + expiry;
                String text = plugin.cfg("messages.discord-unlink-confirm", "")
                        .replace("%player%", info.playerName())
                        .replace("%hours%", String.valueOf(plugin.getConfig().getLong("link.relink-cooldown-hours", 24)));
                event.getHook().sendMessage(text)
                        .setComponents(ActionRow.of(
                                Button.danger(yes, plugin.cfg("messages.discord-unlink-confirm-button", "OK")),
                                Button.secondary(no, plugin.cfg("messages.discord-unlink-cancel-button", "Cancel"))))
                        .queue();
            } catch (Exception e) {
                failed(event, "Error in /unlink", e);
            }
        });
    }

    private void handleVerify(SlashCommandInteractionEvent event, String discordId) {
        event.deferReply(true).queue();
        async(() -> {
            try {
                DatabaseManager.AccountInfo info = plugin.getDatabase().getAccountByDiscordId(discordId);
                if (info == null) {
                    event.getHook().sendMessage(plugin.cfg("messages.discord-not-linked", "")).queue();
                    return;
                }
                plugin.whitelistAdd(info.playerName());
                giveRole(discordId);
                event.getHook().sendMessage(plugin.cfg("messages.discord-verify-done", "")
                        .replace("%player%", info.playerName())).queue();
            } catch (Exception e) {
                failed(event, "Error in /verify", e);
            }
        });
    }

    private void handleHistory(SlashCommandInteractionEvent event, String discordId) {
        event.deferReply(true).queue();
        async(() -> {
            try {
                DatabaseManager.AccountInfo info = plugin.getDatabase().getAccountByDiscordId(discordId);
                if (info == null) {
                    event.getHook().sendMessage(plugin.cfg("messages.discord-not-linked", "")).queue();
                    return;
                }
                List<DatabaseManager.HistoryRow> rows = plugin.getDatabase().historyFor(info.uuid(), discordId, 10);
                if (rows.isEmpty()) {
                    event.getHook().sendMessage(plugin.cfg("messages.discord-history-empty", "")).queue();
                    return;
                }
                StringBuilder sb = new StringBuilder();
                for (DatabaseManager.HistoryRow r : rows) {
                    sb.append("<t:").append(r.ts() / 1000L).append(":R> — ")
                      .append(HISTORY_LABELS.getOrDefault(r.type(), r.type())).append('\n');
                }
                MessageEmbed embed = new EmbedBuilder()
                        .setTitle(plugin.cfg("messages.discord-history-title", "History"))
                        .setColor(0x5865F2)
                        .setDescription(sb.toString())
                        .build();
                event.getHook().sendMessageEmbeds(embed).queue();
            } catch (Exception e) {
                failed(event, "Error in /history", e);
            }
        });
    }

    private void handleStatus(SlashCommandInteractionEvent event) {
        event.deferReply(true).queue();
        // Server data must be read on the main thread
        Bukkit.getScheduler().runTask(plugin, () -> {
            try {
                double[] tps = Bukkit.getTPS();
                EmbedBuilder eb = new EmbedBuilder()
                        .setTitle(plugin.cfg("messages.discord-status-title", "Status"))
                        .setColor(0x57F287)
                        .addField("Игроки", Bukkit.getOnlinePlayers().size() + " / " + Bukkit.getMaxPlayers(), true)
                        .addField("TPS", String.format(Locale.ROOT, "%.1f", Math.min(20.0, tps.length > 0 ? tps[0] : 20.0)), true)
                        .addField("Версия", Bukkit.getMinecraftVersion(), true);
                event.getHook().sendMessageEmbeds(eb.build()).queue();
            } catch (Exception e) {
                failed(event, "Error in /status", e);
            }
        });
    }

    // ---------------------------------------------------------------- buttons

    @Override
    public void onButtonInteraction(ButtonInteractionEvent event) {
        if (!plugin.isEnabled()) return;
        String[] parts = event.getComponentId().split(":");
        if (parts.length == 4 && parts[0].equals(UNLINK_PREFIX)) {
            handleUnlinkButton(event, parts);
        } else if (parts.length == 3 && parts[0].equals(RECOVER_PREFIX)) {
            handleRecoverButton(event, parts);
        }
    }

    private void handleUnlinkButton(ButtonInteractionEvent event, String[] parts) {
        String ownerId = parts[2];
        if (!event.getUser().getId().equals(ownerId)) {
            event.reply(plugin.cfg("messages.discord-not-yours", "")).setEphemeral(true).queue();
            return;
        }
        long expiry;
        try {
            expiry = Long.parseLong(parts[3]);
        } catch (NumberFormatException e) {
            return;
        }
        event.deferEdit().queue();
        if (System.currentTimeMillis() > expiry) {
            event.getHook().editOriginal(plugin.cfg("messages.discord-unlink-expired", ""))
                    .setComponents(List.<ActionRow>of()).queue();
            return;
        }
        if (parts[1].equals("no")) {
            event.getHook().editOriginal(plugin.cfg("messages.discord-unlink-cancelled", ""))
                    .setComponents(List.<ActionRow>of()).queue();
            return;
        }
        if (!parts[1].equals("yes")) return;

        async(() -> {
            try {
                long cooldownMs = Math.max(0L, plugin.getConfig().getLong("link.relink-cooldown-hours", 24)) * 3_600_000L;
                DatabaseManager.UnlinkResult result = plugin.getDatabase().unlink(ownerId, cooldownMs);
                if (result == null) {
                    event.getHook().editOriginal(plugin.cfg("messages.discord-not-linked", ""))
                            .setComponents(List.<ActionRow>of()).queue();
                    return;
                }
                UUID uuid = parseUuid(result.uuid());
                plugin.getSecurityLog().log(Level.WARNING, Type.UNLINK, uuid, ownerId,
                        "discord", "ok", "name=" + result.playerName());
                removeRole(ownerId);
                String name = result.playerName();
                if (plugin.getPremium() != null) plugin.getPremium().forget(name);
                Bukkit.getScheduler().runTask(plugin, () -> {
                    if (Cordex.isValidName(name)) {
                        Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "whitelist remove " + name);
                    }
                    Player online = uuid != null ? Bukkit.getPlayer(uuid) : Bukkit.getPlayerExact(name);
                    if (online != null) {
                        online.kick(Text.colored(plugin.cfg("messages.unlink-kick", "")));
                    }
                });
                event.getHook().editOriginal(plugin.cfg("messages.discord-unlink-done", "").replace("%player%", name))
                        .setComponents(List.<ActionRow>of()).queue();
            } catch (Exception e) {
                plugin.logError("Error while unlinking", e);
                event.getHook().editOriginal(plugin.cfg("messages.internal-error", ""))
                        .setComponents(List.<ActionRow>of()).queue();
            }
        });
    }

    // -------------------------------------------------------------- recovery

    private void handleRecover(SlashCommandInteractionEvent event, String discordId) {
        event.deferReply(true).queue();
        Consumer<String> reply = text -> event.getHook().sendMessage(text).queue(null, err -> { });
        RecoveryManager manager = plugin.getRecovery();
        if (manager == null || !manager.enabled()) {
            reply.accept(plugin.cfg("messages.discord-recover-disabled", ""));
            return;
        }
        String sub = event.getSubcommandName();
        if (sub == null) return;
        switch (sub) {
            case "start" -> {
                var option = event.getOption("nick");
                String nick = option == null ? "" : option.getAsString().trim();
                if (!Cordex.isValidName(nick)) {
                    reply.accept(plugin.cfg("messages.discord-recover-bad-nick", ""));
                    return;
                }
                async(() -> {
                    try {
                        reply.accept(startMessage(discordId, manager.start(discordId, nick)));
                    } catch (Exception e) {
                        plugin.logError("Error in /recover start", e);
                        reply.accept(plugin.cfg("messages.internal-error", ""));
                    }
                });
            }
            case "confirm" -> {
                var option = event.getOption("code");
                String code = option == null ? "" : option.getAsString().trim().toUpperCase(Locale.ROOT);
                if (code.isEmpty() || code.length() > 32) {
                    reply.accept(plugin.cfg("messages.discord-recover-no-request", ""));
                    return;
                }
                async(() -> {
                    try {
                        reply.accept(confirmMessage(manager.confirm(discordId, code)));
                    } catch (Exception e) {
                        plugin.logError("Error in /recover confirm", e);
                        reply.accept(plugin.cfg("messages.internal-error", ""));
                    }
                });
            }
            case "cancel" -> async(() -> {
                try {
                    boolean cancelled = manager.cancelByRequester(discordId) != null;
                    reply.accept(plugin.cfg(cancelled ? "messages.discord-recover-cancelled"
                            : "messages.discord-recover-no-request", ""));
                } catch (Exception e) {
                    plugin.logError("Error in /recover cancel", e);
                    reply.accept(plugin.cfg("messages.internal-error", ""));
                }
            });
            default -> { }
        }
    }

    private String startMessage(String discordId, DatabaseManager.RecoveryStartResult result) throws Exception {
        switch (result.status()) {
            case OK -> {
                long minutes = Math.max(1L, plugin.getConfig().getLong("recovery.request-minutes", 30));
                return plugin.cfg(plugin.usesPasswords() ? "messages.discord-recover-started"
                                : "messages.discord-recover-started-licensed", "")
                        .replace("%player%", result.request().playerName())
                        .replace("%minutes%", String.valueOf(minutes));
            }
            case ALREADY_LINKED -> {
                String linked = plugin.getDatabase().getPlayerByDiscordId(discordId);
                return plugin.cfg("messages.discord-recover-already-linked", "")
                        .replace("%player%", linked == null ? "?" : linked);
            }
            case OWN_ACTIVE -> {
                return plugin.cfg("messages.discord-recover-own-active", "");
            }
            case COOLDOWN -> {
                long minutes = Math.max(1L, (result.waitMs() + 59_999L) / 60_000L);
                return plugin.cfg("messages.discord-recover-cooldown", "").replace("%minutes%", String.valueOf(minutes));
            }
            default -> {
                // not found / no password / somebody else's request is active: one generic answer on purpose
                return plugin.cfg("messages.discord-recover-unavailable", "");
            }
        }
    }

    private String confirmMessage(DatabaseManager.RecoveryConfirmResult result) {
        return switch (result.status()) {
            case OK -> plugin.cfg("messages.discord-recover-submitted", "")
                    .replace("%id%", String.valueOf(result.request().id()));
            case WRONG_CODE -> plugin.cfg("messages.discord-recover-wrong-code", "")
                    .replace("%left%", String.valueOf(result.attemptsLeft()));
            case TOO_MANY -> plugin.cfg("messages.discord-recover-too-many", "");
            case NO_REQUEST -> plugin.cfg("messages.discord-recover-no-request", "");
        };
    }

    private void handleRecoverButton(ButtonInteractionEvent event, String[] parts) {
        long id;
        try {
            id = Long.parseLong(parts[2]);
        } catch (NumberFormatException e) {
            return;
        }
        final long requestId = id;
        String action = parts[1];
        String userId = event.getUser().getId();
        RecoveryManager manager = plugin.getRecovery();
        if (manager == null) return;

        switch (action) {
            case "approve", "deny" -> {
                if (!isRecoveryAdmin(event)) {
                    event.reply(plugin.cfg("messages.discord-recover-no-permission", "")).setEphemeral(true).queue();
                    return;
                }
                event.deferEdit().queue();
                async(() -> {
                    try {
                        String text;
                        if (action.equals("approve")) {
                            DatabaseManager.RecoveryDecisionResult r = manager.approve(requestId, "discord:" + userId);
                            text = r.status() == DatabaseManager.RecoveryDecisionStatus.OK
                                    ? plugin.cfg("messages.discord-recover-approved-admin", "")
                                    : plugin.cfg("messages.discord-recover-decision-failed", "");
                        } else {
                            text = manager.deny(requestId, "discord:" + userId) != null
                                    ? plugin.cfg("messages.discord-recover-denied-admin", "")
                                    : plugin.cfg("messages.discord-recover-decision-failed", "");
                        }
                        event.getHook().editOriginal(text.replace("%id%", String.valueOf(requestId)).replace("%by%", userId))
                                .setComponents(List.<ActionRow>of()).queue();
                    } catch (Exception e) {
                        plugin.logError("Error deciding a recovery request", e);
                        event.getHook().editOriginal(plugin.cfg("messages.internal-error", ""))
                                .setComponents(List.<ActionRow>of()).queue();
                    }
                });
            }
            case "notme" -> {
                event.deferEdit().queue();
                async(() -> {
                    try {
                        boolean cancelled = manager.cancelByOldOwner(requestId, userId) != null;
                        event.getHook().editOriginal(plugin.cfg(cancelled ? "messages.dm-recovery-notme-done"
                                        : "messages.discord-recover-decision-failed", "").replace("%id%", String.valueOf(requestId)))
                                .setComponents(List.<ActionRow>of()).queue();
                    } catch (Exception e) {
                        plugin.logError("Error cancelling a recovery request", e);
                    }
                });
            }
            default -> { }
        }
    }

    private boolean isRecoveryAdmin(ButtonInteractionEvent event) {
        Guild guild = event.getGuild();
        Member member = event.getMember();
        if (guild == null || member == null || !guild.getId().equals(guildId)) return false;
        String roleId = plugin.cfg("recovery.admin-role-id", "");
        if (!roleId.isBlank()) {
            return member.getRoles().stream().anyMatch(role -> role.getId().equals(roleId));
        }
        return member.hasPermission(Permission.ADMINISTRATOR);
    }

    /** Warns the old owner about a recovery request, with a button to cancel it. */
    public void dmRecoveryWarning(DatabaseManager.RecoveryRequest r) {
        JDA current = jda;
        if (current == null) return;
        String text = plugin.cfg("messages.dm-recovery-requested", "")
                .replace("%player%", r.playerName())
                .replace("%new%", r.newDiscordId());
        Button notMe = Button.danger(RECOVER_PREFIX + ":notme:" + r.id(),
                plugin.cfg("messages.discord-recover-notme-button", "It was not me"));
        current.retrieveUserById(r.oldDiscordId())
                .flatMap(User::openPrivateChannel)
                .flatMap(channel -> channel.sendMessage(text).setComponents(ActionRow.of(notMe)))
                .queue(null, err -> { });
    }

    /** Posts the request to the administrators' channel with Approve / Deny buttons (if a channel is configured). */
    public void postRecoveryForReview(DatabaseManager.RecoveryRequest r) {
        JDA current = jda;
        String channelId = plugin.cfg("recovery.admin-channel-id", "");
        if (current == null || channelId.isBlank()) return;
        TextChannel channel = current.getTextChannelById(channelId);
        if (channel == null) {
            plugin.getLogger().warning("recovery.admin-channel-id: channel not found. Use /cordex recovery to decide requests.");
            return;
        }
        MessageEmbed embed = new EmbedBuilder()
                .setTitle(plugin.cfg("messages.discord-recover-admin-title", "Recovery").replace("%id%", String.valueOf(r.id())))
                .setColor(0xFEE75C)
                .addField("Ник", "`" + r.playerName() + "`", true)
                .addField("UUID", "`" + r.uuid() + "`", false)
                .addField("Старый Discord", "<@" + r.oldDiscordId() + "> (`" + r.oldDiscordId() + "`)", true)
                .addField("Новый Discord", "<@" + r.newDiscordId() + "> (`" + r.newDiscordId() + "`)", true)
                .addField("Владение ником подтверждено паролем и кодом. Решить до", time(r.expiresAt()), false)
                .build();
        channel.sendMessageEmbeds(embed)
                .setComponents(ActionRow.of(
                        Button.success(RECOVER_PREFIX + ":approve:" + r.id(), plugin.cfg("messages.discord-recover-approve-button", "Approve")),
                        Button.danger(RECOVER_PREFIX + ":deny:" + r.id(), plugin.cfg("messages.discord-recover-deny-button", "Deny"))))
                .queue(null, err -> plugin.getLogger().warning("Could not post the recovery request to the admin channel."));
    }

    // ------------------------------------------------------- code processing

    /** Checks a code and binds the account. Must be called from an async thread. */
    private void processCode(String code, String discordId, Consumer<String> reply) {
        try {
            String existing = plugin.getDatabase().getPlayerByDiscordId(discordId);
            if (existing != null) {
                plugin.getSecurityLog().log(Level.INFO, Type.LINK_FAILED, null, discordId,
                        "discord", "discord_already_linked", null);
                reply.accept(plugin.cfg("messages.already-verified", "").replace("%player%", existing));
                return;
            }

            // Note: the code itself is never written to the security log.
            DatabaseManager.ConsumeResult result = plugin.getDatabase().consumeCode(code, discordId);
            UUID uuid = parseUuid(result.uuid());
            switch (result.status()) {
                case INVALID_CODE -> {
                    plugin.getSecurityLog().log(Level.INFO, Type.LINK_FAILED, null, discordId,
                            "discord", "invalid_code", null);
                    if (limiter.registerFailure(discordId)) {
                        plugin.getSecurityLog().log(Level.HIGH, Type.ACCOUNT_LOCKED, null, discordId,
                                "discord", "locked", "too many wrong codes");
                        reply.accept(lockedMessage(limiter.remainingLockMs(discordId)));
                    } else {
                        reply.accept(plugin.cfg("messages.invalid-code", ""));
                    }
                }
                case DISCORD_ALREADY_LINKED -> {
                    plugin.getSecurityLog().log(Level.WARNING, Type.LINK_CONFLICT, uuid, discordId,
                            "discord", "discord_already_linked", null);
                    reply.accept(plugin.cfg("messages.already-verified", "").replace("%player%", result.playerName()));
                }
                case PLAYER_ALREADY_LINKED -> {
                    plugin.getSecurityLog().log(Level.WARNING, Type.LINK_CONFLICT, uuid, discordId,
                            "discord", "player_already_linked", null);
                    reply.accept(plugin.cfg("messages.player-already-linked", ""));
                }
                case RELINK_BLOCKED -> {
                    long until = plugin.getDatabase().blockedUntil(discordId, result.uuid());
                    long minutes = Math.max(1, (until - System.currentTimeMillis() + 59_999L) / 60_000L);
                    plugin.getSecurityLog().log(Level.INFO, Type.LINK_FAILED, uuid, discordId,
                            "discord", "relink_blocked", null);
                    reply.accept(plugin.cfg("messages.discord-link-blocked", "").replace("%minutes%", String.valueOf(minutes)));
                }
                case SUCCESS -> {
                    limiter.registerSuccess(discordId);
                    String playerName = result.playerName();
                    plugin.getSecurityLog().log(Level.INFO, Type.LINK_SUCCESS, uuid, discordId,
                            "discord", "ok", "name=" + playerName);
                    plugin.whitelistAdd(playerName);
                    giveRole(discordId);
                    reply.accept(plugin.cfg("messages.verified-discord", "").replace("%player%", playerName));
                }
            }
        } catch (Exception e) {
            plugin.logError("Verification error", e);
            plugin.getSecurityLog().log(Level.WARNING, Type.ERROR, null, discordId,
                    "discord", "internal_error", e.getClass().getSimpleName());
            reply.accept(plugin.cfg("messages.internal-error", ""));
        }
    }

    // ----------------------------------------------------------------- roles

    public void giveRole(String discordId) {
        changeRole(discordId, true);
    }

    public void removeRole(String discordId) {
        changeRole(discordId, false);
    }

    private void changeRole(String discordId, boolean give) {
        JDA current = jda;
        if (current == null) return;
        Guild guild = current.getGuildById(guildId);
        if (guild == null) {
            plugin.getLogger().warning("Guild not found: " + guildId);
            return;
        }
        Role role = guild.getRoleById(verifiedRoleId);
        if (role == null) {
            plugin.getLogger().warning("Role not found: " + verifiedRoleId);
            return;
        }
        guild.retrieveMemberById(discordId).queue(
                member -> (give ? guild.addRoleToMember(member, role) : guild.removeRoleFromMember(member, role)).queue(
                        null, err -> plugin.getLogger().warning("Could not change the role (check bot permissions and role order).")),
                err -> plugin.getLogger().warning("Could not find Discord member " + discordId));
    }

    // --------------------------------------------------------- notifications

    /** Sends a private message to a Discord user (best effort: closed DMs are ignored). */
    public void dm(String discordId, String text) {
        JDA current = jda;
        if (current == null) return;
        current.retrieveUserById(discordId)
                .flatMap(User::openPrivateChannel)
                .flatMap(channel -> channel.sendMessage(text))
                .queue(null, err -> { });
    }

    /** Posts a line into the configured log channel (nothing happens if no channel is configured). */
    public void sendLogEvent(String text) {
        sendToChannel(plugin.cfg("notifications.log-channel-id", ""), text);
    }

    /** Posts a line into the given channel; does nothing if the bot is offline or the channel is not set/found. */
    public void sendToChannel(String channelId, String text) {
        JDA current = jda;
        if (current == null || channelId == null || channelId.isBlank()) return;
        TextChannel channel = current.getTextChannelById(channelId);
        if (channel == null) return;
        channel.sendMessage(text).queue(null, err -> { });
    }

    // ---------------------------------------------------------------- helpers

    private void async(Runnable task) {
        if (!plugin.isEnabled()) return;
        Bukkit.getScheduler().runTaskAsynchronously(plugin, task);
    }

    private void failed(SlashCommandInteractionEvent event, String context, Exception e) {
        plugin.logError(context, e);
        event.getHook().sendMessage(plugin.cfg("messages.internal-error", "")).queue(null, err -> { });
    }

    private String lockedMessage(long lockMs) {
        long minutes = Math.max(1, (lockMs + 59_999L) / 60_000L);
        return plugin.cfg("messages.locked", "").replace("%minutes%", String.valueOf(minutes));
    }

    /** Discord timestamp markup: shown in each user's own time zone. */
    private static String time(long millis) {
        return "<t:" + (millis / 1000L) + ":f>";
    }

    private static UUID parseUuid(String s) {
        if (s == null) return null;
        try {
            return UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
