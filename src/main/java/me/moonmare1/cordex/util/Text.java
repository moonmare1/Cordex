package me.moonmare1.cordex.util;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;

/** Converts config strings with § or &amp; color codes into Adventure components. */
public final class Text {

    private Text() {}

    public static Component colored(String raw) {
        String s = raw.replaceAll("&([0-9a-fk-orA-FK-OR])", "§$1");
        return LegacyComponentSerializer.legacySection().deserialize(s);
    }
}
