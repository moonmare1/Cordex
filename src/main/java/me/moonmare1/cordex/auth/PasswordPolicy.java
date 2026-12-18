package me.moonmare1.cordex.auth;

import java.util.List;
import java.util.Locale;

/** Password requirements: length, character variety, not the nickname, not a well-known weak password. */
public final class PasswordPolicy {

    public enum Result { OK, TOO_SHORT, TOO_LONG, CONTAINS_NAME, WEAK, TOO_FEW_CLASSES }

    private static final List<String> WEAK_WORDS = List.of(
            "password", "passw0rd", "qwertyuiop", "qwerty", "1234567890", "123456789", "12345678",
            "0987654321", "1q2w3e4r5t", "1qaz2wsx", "zaq12wsx", "qazwsxedc", "asdfghjkl", "zxcvbnm",
            "iloveyou", "minecraft", "admin", "administrator", "letmein", "welcome", "monkey", "dragon",
            "football", "abc123", "master", "login", "server", "secret", "changeme",
            "пароль", "привет", "йцукенгшщз", "майнкрафт");

    private final int minLength;
    private final int maxLength;
    private final int minClasses;

    public PasswordPolicy(int minLength, int maxLength, int minClasses) {
        this.minLength = Math.max(8, minLength);
        this.maxLength = Math.max(this.minLength, maxLength);
        this.minClasses = Math.max(1, Math.min(4, minClasses));
    }

    public int getMinLength() { return minLength; }

    public int getMaxLength() { return maxLength; }

    public int getMinClasses() { return minClasses; }

    public Result validate(String password, String playerName) {
        if (password == null || password.length() < minLength) return Result.TOO_SHORT;
        if (password.length() > maxLength) return Result.TOO_LONG;

        String lower = password.toLowerCase(Locale.ROOT);
        if (playerName != null && playerName.length() >= 3 && lower.contains(playerName.toLowerCase(Locale.ROOT))) {
            return Result.CONTAINS_NAME;
        }
        if (isWeak(lower)) return Result.WEAK;

        boolean lowerCase = false;
        boolean upperCase = false;
        boolean digit = false;
        boolean other = false;
        for (int i = 0; i < password.length(); i++) {
            char c = password.charAt(i);
            if (Character.isLowerCase(c)) lowerCase = true;
            else if (Character.isUpperCase(c)) upperCase = true;
            else if (Character.isDigit(c)) digit = true;
            else other = true;
        }
        int classes = (lowerCase ? 1 : 0) + (upperCase ? 1 : 0) + (digit ? 1 : 0) + (other ? 1 : 0);
        return classes < minClasses ? Result.TOO_FEW_CLASSES : Result.OK;
    }

    private static boolean isWeak(String lower) {
        // the same character repeated
        boolean same = true;
        for (int i = 1; i < lower.length(); i++) {
            if (lower.charAt(i) != lower.charAt(0)) {
                same = false;
                break;
            }
        }
        if (same) return true;
        // a well-known word, optionally followed by a few characters ("password123")
        for (String word : WEAK_WORDS) {
            if (lower.equals(word) || (lower.startsWith(word) && lower.length() - word.length() <= 4)) {
                return true;
            }
        }
        return false;
    }
}
