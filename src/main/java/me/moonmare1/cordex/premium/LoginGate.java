package me.moonmare1.cordex.premium;

import com.google.gson.JsonObject;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.security.MessageDigest;

/**
 * Sits in front of the server's packet decoder of ONE connection and watches the first two packets
 * (handshake, login start).
 *
 * - If the nickname did not switch on licensed login, the packets are passed on untouched and the gate removes itself.
 * - Otherwise the gate performs the same key exchange an online-mode server would, asks Mojang whether the client
 *   really owns the licensed account, enables encryption and then hands the original "login start" to the server,
 *   which continues the login normally (offline mode). The server never notices.
 *
 * Any parsing problem makes the gate step aside; no frame is ever lost or changed.
 */
final class LoginGate extends ChannelInboundHandlerAdapter {

    private enum State { HANDSHAKE, LOGIN_START, AWAIT_RESPONSE, VERIFYING, DONE }

    /** First protocol version whose Encryption Request carries the "should authenticate" flag (1.20.5). */
    private static final int PROTOCOL_WITH_AUTH_FLAG = 766;

    private final PremiumService service;
    private final String ip;
    private State state = State.HANDSHAKE;
    private int protocol;
    private String name;
    private byte[] token;
    private ByteBuf savedStart;

    LoginGate(PremiumService service, String ip) {
        this.service = service;
        this.ip = ip;
    }

    // ------------------------------------------------------------------ reads

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (!(msg instanceof ByteBuf frame) || state == State.DONE) {
            ctx.fireChannelRead(msg);
            return;
        }
        switch (state) {
            case HANDSHAKE -> onHandshake(ctx, frame);
            case LOGIN_START -> onLoginStart(ctx, frame);
            case AWAIT_RESPONSE -> onResponse(ctx, frame);
            default -> frame.release(); // VERIFYING: the client must stay silent until we answer
        }
    }

    private void onHandshake(ChannelHandlerContext ctx, ByteBuf frame) {
        int proto;
        int intent;
        try {
            ByteBuf in = frame.duplicate();
            if (PacketIO.readVarInt(in) != 0) {
                passAndDetach(ctx, frame);
                return;
            }
            proto = PacketIO.readVarInt(in);
            PacketIO.readString(in, 98_304);
            in.readUnsignedShort();
            intent = PacketIO.readVarInt(in);
        } catch (RuntimeException e) {
            passAndDetach(ctx, frame);
            return;
        }
        protocol = proto;
        ctx.fireChannelRead(frame); // the handshake always goes to the server
        if (intent == 2 || intent == 3) {   // login or transfer
            state = State.LOGIN_START;
        } else {
            detach(ctx);                    // status ping: nothing for us to do
        }
    }

    private void onLoginStart(ChannelHandlerContext ctx, ByteBuf frame) {
        String playerName;
        try {
            ByteBuf in = frame.duplicate();
            if (PacketIO.readVarInt(in) != 0) {
                passAndDetach(ctx, frame);
                return;
            }
            playerName = PacketIO.readString(in, 64);
        } catch (RuntimeException e) {
            passAndDetach(ctx, frame);
            return;
        }
        if (!service.shouldChallenge(playerName, ip)) {
            passAndDetach(ctx, frame);
            return;
        }
        name = playerName;
        savedStart = frame; // we own it now until it is passed on or released
        service.onChallengeStarted(name, ip);
        try {
            token = service.newToken();
            ByteBuf payload = ctx.alloc().buffer();
            PacketIO.writeVarInt(payload, 0x01);                       // Encryption Request
            PacketIO.writeString(payload, "");                          // server id (empty, as in vanilla)
            PacketIO.writeByteArray(payload, service.keyPair().getPublic().getEncoded());
            PacketIO.writeByteArray(payload, token);
            if (protocol >= PROTOCOL_WITH_AUTH_FLAG) {
                payload.writeBoolean(true);                             // the client must authenticate with Mojang
            }
            rawWrite(ctx, payload, false);
            state = State.AWAIT_RESPONSE;
        } catch (Throwable t) {
            // could not start the check: continue the normal login
            ByteBuf start = savedStart;
            savedStart = null;
            state = State.DONE;
            ctx.fireChannelRead(start);
            detach(ctx);
        }
    }

    private void onResponse(ChannelHandlerContext ctx, ByteBuf frame) {
        byte[] encryptedSecret;
        byte[] encryptedToken;
        try {
            ByteBuf in = frame.duplicate();
            if (PacketIO.readVarInt(in) != 0x01) {
                throw new IllegalArgumentException("unexpected packet");
            }
            encryptedSecret = PacketIO.readByteArray(in, 512);
            encryptedToken = PacketIO.readByteArray(in, 512);
        } catch (RuntimeException e) {
            frame.release();
            failAndClose(ctx, "unexpected_login_packet", false);
            return;
        }
        frame.release();

        byte[] secret;
        String serverHash;
        try {
            Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            rsa.init(Cipher.DECRYPT_MODE, service.keyPair().getPrivate());
            byte[] clientToken = rsa.doFinal(encryptedToken);
            secret = rsa.doFinal(encryptedSecret);
            if (!MessageDigest.isEqual(clientToken, token) || secret.length != 16) {
                throw new IllegalStateException("wrong token or secret");
            }
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(secret);
            sha1.update(service.keyPair().getPublic().getEncoded());
            serverHash = new BigInteger(sha1.digest()).toString(16); // Minecraft's signed hex
        } catch (Exception e) {
            failAndClose(ctx, "bad_key_exchange", false);
            return;
        }

        state = State.VERIFYING;
        String ipForMojang = service.verifyIp() ? ip : null;
        final byte[] sharedSecret = secret;
        service.mojang().hasJoined(name, serverHash, ipForMojang)
                .whenComplete((profile, error) ->
                        ctx.channel().eventLoop().execute(() -> finish(ctx, sharedSecret, profile, error)));
    }

    // ---------------------------------------------------------------- result

    private void finish(ChannelHandlerContext ctx, byte[] secret, MojangApi.VerifiedProfile profile, Throwable error) {
        if (state != State.VERIFYING || !ctx.channel().isActive()) {
            return; // the client has gone away meanwhile
        }
        boolean mojangProblem = error != null;
        boolean accepted = !mojangProblem && service.acceptProfile(name, profile);

        // The client has switched to encrypted mode already, so we need it as well to be understood.
        try {
            enableEncryption(ctx, secret);
        } catch (Throwable t) {
            service.onFailed(name, ip, "encryption_setup_failed", false);
            state = State.DONE;
            releaseStart();
            ctx.close();
            return;
        }

        if (!accepted) {
            String reason = mojangProblem ? "mojang_unavailable"
                    : profile == null ? "not_verified_by_mojang" : "different_account";
            service.onFailed(name, ip, reason, mojangProblem);
            state = State.DONE;
            releaseStart();
            JsonObject json = new JsonObject();
            json.addProperty("text", service.failureMessage());
            ByteBuf payload = ctx.alloc().buffer();
            PacketIO.writeVarInt(payload, 0x00);                       // Login Disconnect
            PacketIO.writeString(payload, json.toString());
            rawWrite(ctx, payload, true);
            return;
        }

        service.onVerified(name, ip);
        ByteBuf start = savedStart;
        savedStart = null;
        state = State.DONE;
        ctx.fireChannelRead(start); // the server continues the login (offline mode) as if nothing happened
        detach(ctx);
    }

    private void enableEncryption(ChannelHandlerContext ctx, byte[] secret) throws Exception {
        SecretKeySpec key = new SecretKeySpec(secret, "AES");
        IvParameterSpec iv = new IvParameterSpec(secret);
        Cipher decrypt = Cipher.getInstance("AES/CFB8/NoPadding");
        decrypt.init(Cipher.DECRYPT_MODE, key, iv);
        Cipher encrypt = Cipher.getInstance("AES/CFB8/NoPadding");
        encrypt.init(Cipher.ENCRYPT_MODE, key, iv);
        ctx.pipeline().addBefore("splitter", "cordex_decrypt", new CipherDecoder(decrypt));
        ctx.pipeline().addBefore("prepender", "cordex_encrypt", new CipherEncoder(encrypt));
    }

    // ---------------------------------------------------------------- helpers

    /**
     * Writes a finished packet (id + fields) with its length prefix straight to the connection. It is written from the
     * context of "prepender", so the encryption handler (once added) sits in the path and encrypts it.
     */
    private void rawWrite(ChannelHandlerContext ctx, ByteBuf payload, boolean closeAfter) {
        ByteBuf framed = ctx.alloc().buffer(payload.readableBytes() + 5);
        PacketIO.writeVarInt(framed, payload.readableBytes());
        framed.writeBytes(payload);
        payload.release();
        ChannelHandlerContext out = ctx.pipeline().context("prepender");
        ChannelFuture future = (out != null ? out : ctx).writeAndFlush(framed);
        if (closeAfter) {
            future.addListener(ChannelFutureListener.CLOSE);
        }
    }

    private void passAndDetach(ChannelHandlerContext ctx, ByteBuf frame) {
        ctx.fireChannelRead(frame);
        detach(ctx);
    }

    private void detach(ChannelHandlerContext ctx) {
        state = State.DONE;
        if (!ctx.isRemoved()) {
            ctx.pipeline().remove(this);
        }
    }

    private void failAndClose(ChannelHandlerContext ctx, String reason, boolean mojangProblem) {
        service.onFailed(name, ip, reason, mojangProblem);
        state = State.DONE;
        releaseStart();
        ctx.close();
    }

    private void releaseStart() {
        if (savedStart != null) {
            savedStart.release();
            savedStart = null;
        }
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        if (state == State.AWAIT_RESPONSE) {
            service.onAborted(name, ip); // the client refused to authenticate: it is not a licensed client
        }
        state = State.DONE;
        releaseStart();
        ctx.fireChannelInactive();
    }

    @Override
    public void handlerRemoved(ChannelHandlerContext ctx) {
        releaseStart();
    }
}
