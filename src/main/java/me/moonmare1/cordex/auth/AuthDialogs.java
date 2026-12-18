package me.moonmare1.cordex.auth;

import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import me.moonmare1.cordex.Cordex;
import me.moonmare1.cordex.util.Text;

import java.util.ArrayList;
import java.util.List;

/** Builds the password dialogs (registration, login, change). Texts come from config.yml. */
public final class AuthDialogs {

    public static final Key REGISTER = Key.key("cordex", "register");
    public static final Key LOGIN = Key.key("cordex", "login");
    public static final Key CHANGE = Key.key("cordex", "change_password");

    private final Cordex plugin;

    public AuthDialogs(Cordex plugin) {
        this.plugin = plugin;
    }

    public Dialog registration(String error) {
        PasswordPolicy policy = plugin.getPasswordPolicy();
        String body = plugin.cfg("messages.auth-register-body", "")
                .replace("%min%", String.valueOf(policy.getMinLength()))
                .replace("%max%", String.valueOf(policy.getMaxLength()));
        List<DialogInput> inputs = List.of(
                DialogInput.text("password", label("auth-register-password")).build(),
                DialogInput.text("confirm", label("auth-register-confirm")).build());
        return build(label("auth-register-title"), body, error, inputs, label("auth-register-button"), REGISTER);
    }

    public Dialog login(String playerName, String error) {
        String body = plugin.cfg("messages.auth-login-body", "").replace("%player%", playerName);
        List<DialogInput> inputs = List.of(
                DialogInput.text("password", label("auth-login-password")).build());
        return build(label("auth-login-title"), body, error, inputs, label("auth-login-button"), LOGIN);
    }

    public Dialog changePassword(String error) {
        PasswordPolicy policy = plugin.getPasswordPolicy();
        String body = plugin.cfg("messages.password-change-body", "")
                .replace("%min%", String.valueOf(policy.getMinLength()))
                .replace("%max%", String.valueOf(policy.getMaxLength()));
        List<DialogInput> inputs = List.of(
                DialogInput.text("old", label("password-change-old")).build(),
                DialogInput.text("new", label("password-change-new")).build(),
                DialogInput.text("confirm", label("password-change-confirm")).build());
        return build(label("password-change-title"), body, error, inputs, label("password-change-button"), CHANGE);
    }

    private Component label(String key) {
        return Text.colored(plugin.cfg("messages." + key, ""));
    }

    private Dialog build(Component title, String bodyText, String error,
                         List<DialogInput> inputs, Component buttonLabel, Key actionKey) {
        List<DialogBody> body = new ArrayList<>();
        body.add(DialogBody.plainMessage(Text.colored(bodyText)));
        if (error != null && !error.isEmpty()) {
            body.add(DialogBody.plainMessage(Text.colored(error)));
        }
        ActionButton button = ActionButton.create(
                buttonLabel, buttonLabel, 200, DialogAction.customClick(actionKey, null));
        return Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(title)
                        .canCloseWithEscape(false)
                        .body(body)
                        .inputs(inputs)
                        .build())
                .type(DialogType.notice(button)));
    }
}
