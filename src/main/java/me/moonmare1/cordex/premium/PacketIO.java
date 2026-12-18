package me.moonmare1.cordex.premium;

import io.netty.buffer.ByteBuf;

import java.nio.charset.StandardCharsets;

/** Minimal Minecraft protocol primitives (VarInt, strings, byte arrays) for the login handshake. */
final class PacketIO {

    private PacketIO() {}

    static int readVarInt(ByteBuf in) {
        int value = 0;
        int position = 0;
        byte current;
        do {
            if (!in.isReadable()) {
                throw new IllegalArgumentException("Truncated VarInt");
            }
            current = in.readByte();
            value |= (current & 0x7F) << (7 * position);
            position++;
            if (position > 5) {
                throw new IllegalArgumentException("VarInt is too long");
            }
        } while ((current & 0x80) != 0);
        return value;
    }

    static void writeVarInt(ByteBuf out, int value) {
        while ((value & ~0x7F) != 0) {
            out.writeByte((value & 0x7F) | 0x80);
            value >>>= 7;
        }
        out.writeByte(value);
    }

    /** maxBytes limits the UTF-8 length that is accepted. */
    static String readString(ByteBuf in, int maxBytes) {
        int length = readVarInt(in);
        if (length < 0 || length > maxBytes || length > in.readableBytes()) {
            throw new IllegalArgumentException("Bad string length: " + length);
        }
        byte[] bytes = new byte[length];
        in.readBytes(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    static void writeString(ByteBuf out, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        writeVarInt(out, bytes.length);
        out.writeBytes(bytes);
    }

    static byte[] readByteArray(ByteBuf in, int maxBytes) {
        int length = readVarInt(in);
        if (length < 0 || length > maxBytes || length > in.readableBytes()) {
            throw new IllegalArgumentException("Bad array length: " + length);
        }
        byte[] bytes = new byte[length];
        in.readBytes(bytes);
        return bytes;
    }

    static void writeByteArray(ByteBuf out, byte[] value) {
        writeVarInt(out, value.length);
        out.writeBytes(value);
    }
}
