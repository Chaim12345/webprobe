// WsSocket.java: a WebSocket the extension opened (WebSockets.createWebSocket).
// The connection itself is WebProbe's (ext_ws.rs, which describes the
// frames); this is the end the extension holds. Messages wait here until its
// handlers have dealt with the ones before, and a send waits while too much of
// what was sent before has not gone out.

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;

final class WsSocket {
    /** What the socket's owner is told. Called on the socket's own thread. */
    interface Listener {
        void text(String payload);
        void binary(byte[] payload);
        void closed();
    }

    /** How a connection attempt ended: WebProbe's word for it, the server's
     *  response to the handshake (null when none came) and the open socket. */
    record Result(String status, byte[] response, WsSocket socket) {}

    // As in ext_ws.rs.
    private static final int WINDOW = 1024 * 1024, PER_MESSAGE = 128, REPORT = WINDOW / 4;
    /** The most one message may hold on its way out (a bridge line's limit). */
    private static final int MAX_MESSAGE = 64 * 1024 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final AtomicInteger NEXT = new AtomicInteger(1);
    private static final Map<Integer, WsSocket> SOCKETS = new ConcurrentHashMap<>();

    private final int id = NEXT.getAndIncrement();
    private final BlockingQueue<Map<String, Object>> inbox = new LinkedBlockingQueue<>();
    /** Bytes sent and not yet written; guarded by this, as is closed. */
    private long unwritten;
    private boolean closed;

    /** Connects and runs the opening handshake; request is the handshake to
     *  send (the extension's, or one built for the path). */
    @SuppressWarnings("unchecked")
    static Result connect(String host, int port, boolean secure, byte[] request) {
        WsSocket s = new WsSocket();
        SOCKETS.put(s.id, s);
        Map<String, Object> r;
        try {
            r = (Map<String, Object>) Wire.call("ws.create", "{\"socket\":" + s.id + ",\"host\":" + Wire.Json.esc(host)
                    + ",\"port\":" + port + ",\"secure\":" + secure + ",\"handshake\":\"" + Wire.b64(request) + "\"}");
        } catch (RuntimeException e) {
            // It may still open: nobody would use it.
            SOCKETS.remove(s.id);
            s.ask("close", "");
            Logs.error("createWebSocket: " + e.getMessage());
            return new Result("FAILED", null, null);
        }
        String status = Wire.str(r, "status", "FAILED");
        byte[] response = r.get("response") instanceof String b ? Wire.unb64(b) : null;
        if (status.equals("OPEN")) return new Result(status, response, s);
        SOCKETS.remove(s.id);
        return new Result(status, response, null);
    }

    /** A "ws.client-*" line from WebProbe, on the thread that reads them. */
    static void frame(String type, Map<String, Object> m) {
        WsSocket s = SOCKETS.get((int) Wire.num(m.get("socket")));
        if (s == null) return;
        if (type.equals("ws.client-written")) {
            synchronized (s) { s.unwritten -= (long) Wire.num(m.get("bytes")); s.notifyAll(); }
            return;
        }
        if (type.equals("ws.client-closed")) {
            SOCKETS.remove(s.id);
            s.shut();
        }
        s.inbox.add(m);
    }

    void start(Listener l) {
        MontoyaBridge.daemon(() -> deliver(l), "webprobe-websocket").start();
    }

    private void deliver(Listener l) {
        long handled = 0;
        while (true) {
            Map<String, Object> m;
            try { m = inbox.take(); } catch (InterruptedException e) { continue; }
            if ("ws.client-closed".equals(m.get("type"))) {
                l.closed();
                return;
            }
            byte[] payload = Wire.unb64(Wire.str(m, "payload", ""));
            try {
                if (Boolean.TRUE.equals(m.get("binary"))) l.binary(payload);
                else l.text(new String(payload, StandardCharsets.UTF_8));
            } catch (Throwable t) {
                Logs.error("WebSocket message handler failed: " + Logs.trace(t));
            }
            handled += payload.length + PER_MESSAGE;
            if (handled >= REPORT) {
                ask("ack", ",\"bytes\":" + handled);
                handled = 0;
            }
        }
    }

    void send(byte[] payload, boolean binary) throws IOException {
        if (payload.length > MAX_MESSAGE) throw new IOException("WebSocket message is over 64 MiB");
        synchronized (this) {
            while (!closed && unwritten >= WINDOW) {
                try { wait(); } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while sending");
                }
            }
            if (closed) throw new IOException("WebSocket is closed");
            unwritten += payload.length + PER_MESSAGE;
        }
        ask("send", ",\"binary\":" + binary + ",\"payload\":\"" + Wire.b64(payload) + "\"");
    }

    /** A normal closure (1000); the socket ends when the server answers it,
     *  or after 5 s. */
    void close() {
        if (shut()) ask("close", "");
    }

    /** No more sends; false when that was so already. */
    private synchronized boolean shut() {
        boolean first = !closed;
        closed = true;
        notifyAll();
        return first;
    }

    private void ask(String what, String fields) {
        Wire.send("{\"type\":\"ws.client-" + what + "\",\"socket\":" + id + fields + "}");
    }

    /** The handshake for createWebSocket(service, path), as Burp 2026.7.1
     *  writes it (burp.Ze_r, its format string read from the running build):
     *  the path as given, Host without the port, Burp's browser User-Agent
     *  and an Origin of the scheme and host. */
    static byte[] handshake(String host, boolean secure, String path) {
        byte[] key = new byte[16];
        RANDOM.nextBytes(key);
        return ("GET " + path + " HTTP/1.1\r\n"
                + "Host: " + host + "\r\n"
                + "User-Agent: " + Messages.DEFAULT_HEADERS[5][1] + "\r\n"
                + "Accept: */*\r\n"
                + "Accept-Language: en-US,en-GB;q=0.9,en;q=0.8\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Origin: " + (secure ? "https" : "http") + "://" + host + "\r\n"
                + "Sec-WebSocket-Key: " + Base64.getEncoder().encodeToString(key) + "\r\n"
                + "Connection: Upgrade\r\n"
                + "Upgrade: websocket\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }
}
