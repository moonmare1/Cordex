package me.moonmare1.cordex.premium;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.MessageToByteEncoder;

import javax.crypto.Cipher;

/** Encrypts outgoing bytes with the AES/CFB8 stream cipher negotiated in the login handshake. */
final class CipherEncoder extends MessageToByteEncoder<ByteBuf> {

    private final Cipher cipher;

    CipherEncoder(Cipher cipher) {
        this.cipher = cipher;
    }

    @Override
    protected void encode(ChannelHandlerContext ctx, ByteBuf in, ByteBuf out) {
        byte[] bytes = new byte[in.readableBytes()];
        in.readBytes(bytes);
        byte[] encrypted = cipher.update(bytes);
        if (encrypted != null) {
            out.writeBytes(encrypted);
        }
    }
}
