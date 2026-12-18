package me.moonmare1.cordex.premium;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.MessageToMessageDecoder;

import javax.crypto.Cipher;
import java.util.List;

/** Decrypts incoming bytes with the AES/CFB8 stream cipher negotiated in the login handshake. */
final class CipherDecoder extends MessageToMessageDecoder<ByteBuf> {

    private final Cipher cipher;

    CipherDecoder(Cipher cipher) {
        this.cipher = cipher;
    }

    @Override
    protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) {
        byte[] bytes = new byte[in.readableBytes()];
        in.readBytes(bytes);
        byte[] plain = cipher.update(bytes);
        out.add(Unpooled.wrappedBuffer(plain == null ? new byte[0] : plain));
    }
}
