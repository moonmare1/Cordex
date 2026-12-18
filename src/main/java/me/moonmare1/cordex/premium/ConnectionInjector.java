package me.moonmare1.cordex.premium;

import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelPipeline;
import org.bukkit.Bukkit;

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Puts a small gate into the pipeline of every new connection (before the server reads the login packets).
 * The server's internals are found by TYPE, not by field names, so the code does not depend on obfuscated names.
 * If anything looks different from what is expected, nothing is installed and the module stays off.
 */
final class ConnectionInjector {

    private static final String HOOK_NAME = "cordex_hook";

    private final PremiumService service;
    private final List<Channel> serverChannels = new ArrayList<>();

    ConnectionInjector(PremiumService service) {
        this.service = service;
    }

    void install() throws Exception {
        Object craftServer = Bukkit.getServer();
        Object minecraftServer = craftServer.getClass().getMethod("getServer").invoke(craftServer);
        Object connectionListener = findFieldValueByTypeName(minecraftServer, "ServerConnectionListener");
        List<?> futures = findChannelFutures(connectionListener);
        if (futures.isEmpty()) {
            throw new IllegalStateException("The server is not listening yet");
        }
        for (Object future : futures) {
            Channel channel = ((ChannelFuture) future).channel();
            channel.pipeline().addFirst(HOOK_NAME, new ServerChannelHook(service));
            serverChannels.add(channel);
        }
    }

    void uninstall() {
        for (Channel channel : serverChannels) {
            try {
                if (channel.pipeline().get(HOOK_NAME) != null) {
                    channel.pipeline().remove(HOOK_NAME);
                }
            } catch (Exception ignored) {
                // shutting down
            }
        }
        serverChannels.clear();
    }

    private static Object findFieldValueByTypeName(Object owner, String simpleTypeName) throws Exception {
        for (Class<?> c = owner.getClass(); c != null; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                if (field.getType().getSimpleName().equals(simpleTypeName)) {
                    field.setAccessible(true);
                    Object value = field.get(owner);
                    if (value != null) return value;
                }
            }
        }
        throw new IllegalStateException("Could not find " + simpleTypeName + " in the server");
    }

    private static List<?> findChannelFutures(Object connectionListener) throws Exception {
        for (Class<?> c = connectionListener.getClass(); c != null; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                if (!List.class.isAssignableFrom(field.getType())) continue;
                field.setAccessible(true);
                Object value = field.get(connectionListener);
                if (!(value instanceof List<?> list)) continue;
                synchronized (list) {
                    if (!list.isEmpty() && list.get(0) instanceof ChannelFuture) {
                        return new ArrayList<>(list);
                    }
                }
            }
        }
        throw new IllegalStateException("Could not find the list of listening channels");
    }

    /** Sits on the listening socket and sees every accepted connection before the server initializes it. */
    private static final class ServerChannelHook extends ChannelInboundHandlerAdapter {

        private final PremiumService service;

        ServerChannelHook(PremiumService service) {
            this.service = service;
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (msg instanceof Channel child) {
                try {
                    child.pipeline().addLast(new ChildInitializer(service));
                } catch (Throwable ignored) {
                    // never break the connection because of us
                }
            }
            ctx.fireChannelRead(msg);
        }
    }

    /** Runs when the new connection is registered; the server's own initializer has finished one task later. */
    private static final class ChildInitializer extends ChannelInitializer<Channel> {

        private final PremiumService service;

        ChildInitializer(PremiumService service) {
            this.service = service;
        }

        @Override
        protected void initChannel(Channel channel) {
            channel.eventLoop().execute(() -> {
                try {
                    ChannelPipeline pipeline = channel.pipeline();
                    if (!channel.isActive()
                            || pipeline.get("splitter") == null
                            || pipeline.get("decoder") == null
                            || pipeline.get("prepender") == null) {
                        return; // not a pipeline we understand: leave the connection alone
                    }
                    if (!(channel.remoteAddress() instanceof InetSocketAddress address) || address.getAddress() == null) {
                        return;
                    }
                    pipeline.addBefore("decoder", "cordex_login",
                            new LoginGate(service, address.getAddress().getHostAddress()));
                } catch (Throwable ignored) {
                    // never break the connection because of us
                }
            });
        }
    }
}
