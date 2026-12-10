// WsClient.java: the WebSocket client behind WebSockets.createWebSocket
// (RFC 6455, client side). It keeps the handshake's response bytes, which
// Burp hands the extension as upgradeResponse() whenever the server answered
// (burp.Zeeo: a 101 and a refusal alike), and which the JDK client does not
// expose. Through WebProbe's proxy listener it tunnels with CONNECT, as the
// JDK client did, so the proxy sees the handshake and the messages.

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

final class WsClient {
    /** What the socket's owner is told. Called on the reader thread. */
    interface Listener {
        void text(String payload);
        void binary(byte[] payload);
        void closed();
    }

    /** How a connection attempt ended. */
    enum Outcome { OPEN, NOT_UPGRADED, UNKNOWN_HOST, FAILED, PROXY_REFUSED, TIMED_OUT }

    /** The attempt: its outcome, the server's response to the handshake
     *  (null when none came) and the open socket. */
    record Result(Outcome outcome, byte[] response, WsClient socket, String proxyMarker) {}

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int MAX_HEAD = 64 * 1024;
    private static final int MAX_BODY = 1024 * 1024;
    private static final int MAX_MESSAGE = 64 * 1024 * 1024;

    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;
    private final AtomicBoolean closeSent = new AtomicBoolean();
    private final AtomicBoolean closedTold = new AtomicBoolean();
    private volatile Listener listener;

    private WsClient(Socket socket, InputStream in) throws IOException {
        this.socket = socket;
        this.in = in;
        this.out = socket.getOutputStream();
    }

    /** Connects and runs the opening handshake within timeoutMillis.
     *  request is the handshake to send (the extension's, or one built for
     *  the path); headers the server needs and the request lacks are added. */
    static Result connect(String host, int port, boolean secure, byte[] request, int proxyPort,
                          javax.net.ssl.SSLContext proxyTls, long timeoutMillis) {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        Socket s = null;
        try {
            s = new Socket();
            try {
                if (proxyPort > 0) s.connect(new InetSocketAddress("127.0.0.1", proxyPort), 10_000);
                else s.connect(new InetSocketAddress(host, port), (int) Math.min(10_000, left(deadline)));
            } catch (java.net.UnknownHostException e) {
                close(s);
                return new Result(Outcome.UNKNOWN_HOST, null, null, null);
            } catch (java.net.ConnectException e) {
                close(s);
                return new Result(proxyPort > 0 ? Outcome.PROXY_REFUSED : Outcome.FAILED, null, null, null);
            }
            if (proxyPort > 0) {
                s.setSoTimeout((int) left(deadline));
                String authority = (host.contains(":") ? "[" + host + "]" : host) + ":" + port;
                s.getOutputStream().write(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                s.getOutputStream().flush();
                byte[] head = readHead(s.getInputStream());
                if (head == null) { close(s); return new Result(Outcome.FAILED, null, null, null); }
                if (status(head) != 200) {
                    String marker = header(head, "X-WebProbe-Error");
                    byte[] whole = withBody(head, s.getInputStream(), deadline);
                    close(s);
                    if ("unknown-host".equals(marker)) return new Result(Outcome.UNKNOWN_HOST, null, null, marker);
                    if (marker != null) return new Result(Outcome.FAILED, null, null, marker);
                    return new Result(Outcome.NOT_UPGRADED, whole, null, null);
                }
            }
            if (secure) {
                javax.net.ssl.SSLSocketFactory f = proxyPort > 0 && proxyTls != null ? proxyTls.getSocketFactory()
                        : (javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault();
                javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) f.createSocket(s, host, port, true);
                javax.net.ssl.SSLParameters p = tls.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                p.setApplicationProtocols(new String[] { "http/1.1" });
                tls.setSSLParameters(p);
                tls.setSoTimeout((int) left(deadline));
                tls.startHandshake();
                s = tls;
            }
            s.setSoTimeout((int) left(deadline));
            String key = header(request, "Sec-WebSocket-Key");
            s.getOutputStream().write(request);
            s.getOutputStream().flush();
            InputStream in = s.getInputStream();
            byte[] head = readHead(in);
            if (head == null) { close(s); return new Result(Outcome.FAILED, null, null, null); }
            String marker = proxyPort > 0 ? header(head, "X-WebProbe-Error") : null;
            if (marker != null) {
                close(s);
                return new Result("unknown-host".equals(marker) ? Outcome.UNKNOWN_HOST : Outcome.FAILED, null, null, marker);
            }
            boolean upgraded = status(head) == 101
                    && "websocket".equalsIgnoreCase(String.valueOf(header(head, "Upgrade")).trim())
                    && (key == null || accept(key).equals(String.valueOf(header(head, "Sec-WebSocket-Accept")).trim()));
            if (!upgraded) {
                byte[] whole = withBody(head, in, deadline);
                close(s);
                return new Result(Outcome.NOT_UPGRADED, whole, null, null);
            }
            s.setSoTimeout(0);
            return new Result(Outcome.OPEN, head, new WsClient(s, in), null);
        } catch (SocketTimeoutException e) {
            close(s);
            return new Result(Outcome.TIMED_OUT, null, null, null);
        } catch (java.net.UnknownHostException e) {
            close(s);
            return new Result(Outcome.UNKNOWN_HOST, null, null, null);
        } catch (IOException | RuntimeException e) {
            close(s);
            return new Result(Outcome.FAILED, null, null, null);
        }
    }

    /** The handshake for createWebSocket(service, path), as Burp 2026.7.1
     *  writes it (burp.Ze_r, its format string read from the running build):
     *  the path as given, Host without the port, Burp's browser User-Agent
     *  and an Origin of the scheme and host. */
    static byte[] handshake(String host, boolean secure, String path) {
        return ("GET " + path + " HTTP/1.1\r\n"
                + "Host: " + host + "\r\n"
                + "User-Agent: " + Messages.DEFAULT_HEADERS[5][1] + "\r\n"
                + "Accept: */*\r\n"
                + "Accept-Language: en-US,en-GB;q=0.9,en;q=0.8\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Origin: " + (secure ? "https" : "http") + "://" + host + "\r\n"
                + "Sec-WebSocket-Key: " + newKey() + "\r\n"
                + "Connection: Upgrade\r\n"
                + "Upgrade: websocket\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    void start(Listener l) {
        this.listener = l;
        Thread t = new Thread(this::readLoop, "webprobe-websocket");
        t.setDaemon(true);
        t.start();
    }

    void sendText(String payload) throws IOException {
        frame(0x1, payload.getBytes(StandardCharsets.UTF_8));
    }

    void sendBinary(byte[] payload) throws IOException {
        frame(0x2, payload);
    }

    /** A normal closure (1000); the socket ends when the server answers it,
     *  or after 5 s. */
    void close() {
        if (closeSent.compareAndSet(false, true)) {
            try { frameRaw(0x8, new byte[] { 0x03, (byte) 0xE8 }); } catch (IOException ignored) { }
            Thread t = new Thread(() -> {
                try { Thread.sleep(5_000); } catch (InterruptedException ignored) { }
                close(socket);
            }, "webprobe-websocket-close");
            t.setDaemon(true);
            t.start();
        }
    }

    void abort() {
        close(socket);
    }

    private void frame(int opcode, byte[] payload) throws IOException {
        if (closeSent.get()) throw new IOException("WebSocket is closed");
        frameRaw(opcode, payload);
    }

    private synchronized void frameRaw(int opcode, byte[] payload) throws IOException {
        int n = payload.length;
        ByteArrayOutputStream f = new ByteArrayOutputStream(n + 14);
        f.write(0x80 | opcode);
        if (n < 126) f.write(0x80 | n);
        else if (n < 65536) { f.write(0x80 | 126); f.write(n >>> 8); f.write(n); }
        else { f.write(0x80 | 127); for (int i = 7; i >= 0; i--) f.write((int) ((long) n >>> (8 * i))); }
        byte[] mask = new byte[4];
        RANDOM.nextBytes(mask);
        f.write(mask, 0, 4);
        byte[] masked = new byte[n];
        for (int i = 0; i < n; i++) masked[i] = (byte) (payload[i] ^ mask[i & 3]);
        f.write(masked, 0, n);
        out.write(f.toByteArray());
        out.flush();
    }

    private void readLoop() {
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        int messageOpcode = 0;
        try {
            while (true) {
                int b0 = in.read();
                int b1 = in.read();
                if (b0 < 0 || b1 < 0) break;
                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                long len = b1 & 0x7F;
                if (len == 126) len = (readByte() << 8) | readByte();
                else if (len == 127) { len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | readByte(); }
                byte[] mask = (b1 & 0x80) != 0 ? readN(4) : null;
                if (len < 0 || len > MAX_MESSAGE) break;
                byte[] payload = readN((int) len);
                if (mask != null) for (int i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
                if (opcode == 0x8) {
                    if (closeSent.compareAndSet(false, true)) {
                        try { frameRaw(0x8, payload.length >= 2 ? new byte[] { payload[0], payload[1] } : new byte[0]); } catch (IOException ignored) { }
                    }
                    break;
                }
                if (opcode == 0x9) { try { frameRaw(0xA, payload); } catch (IOException ignored) { } continue; }
                if (opcode == 0xA) continue;
                if (opcode == 0x1 || opcode == 0x2) { messageOpcode = opcode; message.reset(); }
                else if (opcode != 0x0) break;
                if (message.size() + payload.length > MAX_MESSAGE) break;
                message.write(payload, 0, payload.length);
                if (!fin) continue;
                byte[] whole = message.toByteArray();
                message.reset();
                Listener l = listener;
                if (l == null) continue;
                try {
                    if (messageOpcode == 0x1) l.text(new String(whole, StandardCharsets.UTF_8));
                    else l.binary(whole);
                } catch (Throwable t) {
                    Logs.error("WebSocket message handler failed: " + Logs.trace(t));
                }
            }
        } catch (IOException ignored) {
            // the connection ended
        } finally {
            close(socket);
            tellClosed();
        }
    }

    private void tellClosed() {
        Listener l = listener;
        if (l != null && closedTold.compareAndSet(false, true)) {
            try { l.closed(); } catch (Throwable t) { Logs.error("WebSocket close handler failed: " + Logs.trace(t)); }
        }
    }

    private long readByte() throws IOException {
        int b = in.read();
        if (b < 0) throw new IOException("end of stream");
        return b;
    }

    private byte[] readN(int n) throws IOException {
        byte[] b = in.readNBytes(n);
        if (b.length != n) throw new IOException("end of stream");
        return b;
    }

    // ------------------------------------------------------------ helpers

    private static long left(long deadline) throws SocketTimeoutException {
        long l = deadline - System.currentTimeMillis();
        if (l <= 0) throw new SocketTimeoutException("handshake timed out");
        return l;
    }

    private static void close(Socket s) {
        if (s != null) try { s.close(); } catch (IOException ignored) { }
    }

    static String newKey() {
        byte[] k = new byte[16];
        RANDOM.nextBytes(k);
        return Base64.getEncoder().encodeToString(k);
    }

    static String accept(String key) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] d = sha1.digest((key.trim() + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.ISO_8859_1));
            return Base64.getEncoder().encodeToString(d);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The response head through its blank line, or null if the stream
     *  ended first. */
    static byte[] readHead(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int last = 0;
        while (b.size() < MAX_HEAD) {
            int c = in.read();
            if (c < 0) return null;
            b.write(c);
            last = (last << 8) | c;
            if (last == 0x0D0A0D0A) return b.toByteArray();
        }
        throw new IOException("response head too long");
    }

    /** The head with its body when the server said how long it is (a
     *  Content-Length body, read up to 1 MiB, within the deadline). */
    private static byte[] withBody(byte[] head, InputStream in, long deadline) {
        String cl = header(head, "Content-Length");
        if (cl == null) return head;
        try {
            int n = Integer.parseInt(cl.trim());
            if (n <= 0) return head;
            byte[] body = in.readNBytes(Math.min(n, MAX_BODY));
            byte[] all = java.util.Arrays.copyOf(head, head.length + body.length);
            System.arraycopy(body, 0, all, head.length, body.length);
            return all;
        } catch (IOException | NumberFormatException e) {
            return head;
        }
    }

    static int status(byte[] head) {
        String s = new String(head, StandardCharsets.ISO_8859_1);
        int sp = s.indexOf(' ');
        if (sp < 0 || s.length() < sp + 4) return -1;
        try { return Integer.parseInt(s.substring(sp + 1, sp + 4)); } catch (NumberFormatException e) { return -1; }
    }

    /** A header's value in a request or response head (first one, any case). */
    static String header(byte[] message, String name) {
        String s = new String(message, StandardCharsets.ISO_8859_1);
        int end = s.indexOf("\r\n\r\n");
        if (end >= 0) s = s.substring(0, end);
        String want = name.toLowerCase(Locale.ROOT) + ":";
        String[] lines = s.split("\r\n");
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].toLowerCase(Locale.ROOT).startsWith(want)) return lines[i].substring(want.length()).trim();
        }
        return null;
    }
}
