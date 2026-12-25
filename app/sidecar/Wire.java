// Wire.java: the JSON-lines protocol between the bridge and WebProbe.
// stdout carries only protocol lines (replies, sendRequest calls, events);
// a reader thread takes WebProbe's lines from stdin, hands sendRequest
// replies and the frames of the extension's own WebSockets over directly and
// queues everything else for the main loop.

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

final class Wire {
    private Wire() {}

    static PrintStream out;
    /** Lines for the main loop (requests, responses, ping, shutdown). */
    static final BlockingQueue<Map<String, Object>> INBOX = new LinkedBlockingQueue<>();
    private static final Map<Integer, CompletableFuture<Map<String, Object>>> PENDING = new ConcurrentHashMap<>();
    private static final AtomicInteger NEXT_SID = new AtomicInteger(1);
    /** Marker queued when stdin closes. */
    static final Map<String, Object> EOF = Map.of("type", "shutdown");

    private static volatile boolean gone;
    /** Set by the latency test only: replies say when their message was read,
     *  parsed, started on its lane and answered (System.nanoTime). */
    static final boolean TRACE = Boolean.getBoolean("webprobe.bridge.trace");

    /** Messages in INBOX the main loop has not dealt with. */
    static final AtomicInteger QUEUED = new AtomicInteger();
    /** The main loop runs, so lanes may be used from here. */
    static volatile boolean lanes;

    /** WebProbe closed the bridge. */
    static boolean gone() { return gone; }

    static void start() {
        out = new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true, StandardCharsets.UTF_8);
        // Extensions printing with System.out must not reach the protocol;
        // their lines are standard output ("[out]"), not errors (#1002).
        Logs.captureSink();
        System.setOut(Logs.OUT);
        Thread t = new Thread(() -> {
            try (Lines in = new Lines(new java.io.FileInputStream(java.io.FileDescriptor.in))) {
                String line;
                while ((line = in.next()) != null) {
                    if (line.isBlank()) continue;
                    // One line that cannot be handled costs that line only.
                    try {
                        take(line);
                    } catch (Throwable e) {
                        skipped(line, e);
                    }
                }
            } catch (Throwable e) {
                Logs.error("[bridge] stdin reader: " + e);
            }
            // Nothing will be answered any more: whoever waits hears it now.
            gone = true;
            for (CompletableFuture<Map<String, Object>> f : PENDING.values()) f.completeExceptionally(new java.io.EOFException("WebProbe is gone"));
            INBOX.add(EOF);
        }, "bridge-stdin");
        t.setDaemon(true);
        t.start();
    }

    /** One line from WebProbe. */
    private static void take(String line) {
        long read = TRACE ? System.nanoTime() : 0;
        @SuppressWarnings("unchecked")
        Map<String, Object> msg = (Map<String, Object>) Json.parse(line);
        if (TRACE) msg.put("stamps", read + "," + System.nanoTime());
        String type = str(msg, "type", "");
        if (type.equals("sent")) {
            CompletableFuture<Map<String, Object>> f = PENDING.remove((int) num(msg.get("sid")));
            if (f != null) f.complete(msg);
        } else if (type.startsWith("engine.")) {
            EngineRun.frame(type, msg);
        } else if (type.startsWith("ws.client-")) {
            // Taken here, not by the main loop: a handler may be waiting for
            // one of these.
            WsSocket.frame(type, msg);
        } else if (lanes && QUEUED.get() == 0 && MontoyaBridge.lane(type) != null) {
            // Straight to its lane, which saves the hop through the main
            // loop; never past a message that waits there.
            MontoyaBridge.dispatch(type, msg);
        } else {
            QUEUED.incrementAndGet();
            INBOX.add(msg);
        }
    }

    /** The number of a reply; inside a string its quotes would be escaped. */
    private static final java.util.regex.Pattern SID = java.util.regex.Pattern.compile("\"sid\":(\\d{1,9})\\b");

    /** Says that a line was left out, and why. When it was a reply (too
     *  large for the memory, say), its call hears that now. */
    private static void skipped(String line, Throwable why) {
        Logs.error("[bridge] a message of " + line.length() + " characters from WebProbe was skipped: " + why);
        if (!line.contains("\"type\":\"sent\"")) return;
        java.util.regex.Matcher m = SID.matcher(line);
        CompletableFuture<Map<String, Object>> f = m.find() ? PENDING.remove(Integer.parseInt(m.group(1))) : null;
        if (f != null) f.completeExceptionally(new java.io.IOException("its answer could not be read: " + why));
    }

    /** How long a send may take: the usual wait, and on top of it the time
     *  the extension gives the server to answer (at most a day). */
    static long waitMs(Long timeoutMs) {
        return 120_000 + (timeoutMs == null ? 0 : Math.max(0, Math.min(timeoutMs, 86_400_000L)));
    }

    /** The lines of a stream. A line is decoded once and whole, however
     *  long: a BufferedReader builds a long one up from pieces of 8 KB. */
    static final class Lines implements java.io.Closeable {
        private static final int USUAL = 1 << 16;
        private final java.io.InputStream in;
        private byte[] buf = new byte[USUAL];
        /** Bytes from..to are read and not given out; to scanned there is no newline. */
        private int from, scanned, to;
        Lines(java.io.InputStream in) { this.in = in; }

        /** The next line without its newline; null at the end. */
        String next() throws java.io.IOException {
            while (true) {
                while (scanned < to && buf[scanned] != '\n') scanned++;
                if (scanned < to) {
                    String line = new String(buf, from, scanned - from, StandardCharsets.UTF_8);
                    from = ++scanned;
                    return line;
                }
                int held = to - from;
                if (from > 0 || held == buf.length) {
                    // Make room; a buffer that one long line needed goes again.
                    byte[] next = held == buf.length ? new byte[2 * held] : buf.length > USUAL && held < USUAL ? new byte[USUAL] : buf;
                    System.arraycopy(buf, from, next, 0, held);
                    buf = next;
                    scanned -= from;
                    from = 0;
                    to = held;
                }
                int n = in.read(buf, to, buf.length - to);
                if (n < 0) return null;
                to += n;
            }
        }

        @Override public void close() throws java.io.IOException { in.close(); }
    }

    static synchronized void send(String line) {
        out.println(line);
    }

    /** Ask WebProbe to send `raw` to the service; the response bytes, or
     *  null with `error[0]` set. */
    static byte[] sendRequest(byte[] raw, String host, int port, boolean secure, String[] error) {
        return sendRequest(raw, host, port, secure, error, null, null, null, null);
    }

    /** The message whose handler this thread runs. WebProbe is told with each
     *  call, and does not count the time of the call as the handler's. */
    static final ThreadLocal<Integer> HANDLED = new ThreadLocal<>();

    /** The session handling action that this thread runs, or that started it.
     *  A request such a thread sends must not wait for that action, which may
     *  wait for the thread (#2158). WebProbe no longer knows the id once the
     *  action has returned, so a thread that lives on is a free one then. */
    static final InheritableThreadLocal<Integer> SESSION_ACTION = new InheritableThreadLocal<>();

    /** The field that says so; empty on a thread without a message. */
    private static String handled() {
        Integer id = HANDLED.get();
        if (id == null) id = SESSION_ACTION.get();
        return id == null ? "" : ",\"for\":" + id;
    }

    static byte[] sendRequest(byte[] raw, String host, int port, boolean secure, String[] error,
                              String httpMode, String sni, Long timeoutMs, String redirectMode) {
        return sendRequest(raw, host, port, secure, error, httpMode, sni, timeoutMs, redirectMode, null, false);
    }

    /** As above; `timing`, when given, receives the host's timing of the
     *  exchange (when the request went out, nanoseconds to the response's
     *  first and last byte), or null where it was not measured; `verify`
     *  asks for the server's certificate to be checked. */
    static byte[] sendRequest(byte[] raw, String host, int port, boolean secure, String[] error,
                              String httpMode, String sni, Long timeoutMs, String redirectMode, Object[] timing, boolean verify) {
        int sid = NEXT_SID.getAndIncrement();
        CompletableFuture<Map<String, Object>> f = new CompletableFuture<>();
        PENDING.put(sid, f);
        if (gone) f.completeExceptionally(new java.io.EOFException("WebProbe is gone"));
        String extra = handled() + (Thread.currentThread().getName().equals("main") ? ",\"initializing\":true" : ""); // which runs initialize()
        if (httpMode != null) extra += ",\"httpMode\":" + Json.esc(httpMode);
        if (sni != null) extra += ",\"sni\":" + Json.esc(sni);
        if (timeoutMs != null) extra += ",\"responseTimeoutMs\":" + timeoutMs;
        if (verify) extra += ",\"verifyUpstreamTls\":true";
        if (redirectMode != null) extra += ",\"redirectMode\":" + Json.esc(redirectMode);
        send("{\"type\":\"send\",\"sid\":" + sid + ",\"raw\":" + Json.esc(b64(raw)) + ",\"host\":" + Json.esc(host)
                + ",\"port\":" + port + ",\"secure\":" + secure + extra + "}");
        try {
            Map<String, Object> r = f.get(waitMs(timeoutMs), TimeUnit.MILLISECONDS);
            Object resp = r.get("raw");
            if (timing != null) {
                timing[0] = r.get("timing");
                // A second slot takes the whole reply: the request the HTTP
                // handlers sent and the annotations they left.
                if (timing.length > 1) timing[1] = r;
            }
            if (resp instanceof String s) return unb64(s);
            error[0] = String.valueOf(r.getOrDefault("error", "no response"));
            return null;
        } catch (Exception e) {
            PENDING.remove(sid);
            // The host may still hold the send in its queue: take it back,
            // so a request nobody waits for never reaches the target. A
            // send already on the wire cannot be interrupted (the pooled
            // connection has no abort handle); its late answer is
            // discarded with the unknown sid (#713 q).
            send("{\"type\":\"abort\",\"sid\":" + sid + "}");
            error[0] = "WebProbe did not answer: " + e;
            return null;
        }
    }

    /** Ask WebProbe's engine for something (`op` with JSON `args`); the
     *  result value, or IllegalStateException with WebProbe's message. */
    static Object call(String op, String args) {
        return call(op, args, -1);
    }

    /** {@link #call(String, String)} for a scan check: `scan` is the id of
     *  the scan-active message it runs for (WebProbe answers the call on
     *  that scan's thread), -1 for none. */
    static Object call(String op, String args, int scan) {
        int sid = NEXT_SID.getAndIncrement();
        CompletableFuture<Map<String, Object>> f = new CompletableFuture<>();
        PENDING.put(sid, f);
        if (gone) f.completeExceptionally(new java.io.EOFException("WebProbe is gone"));
        send("{\"type\":\"call\",\"sid\":" + sid + (scan >= 0 ? ",\"scan\":" + scan : "") + handled() + ",\"op\":" + Json.esc(op)
                + ",\"args\":" + (args == null ? "{}" : args) + "}");
        Map<String, Object> r;
        try {
            r = f.get(120, TimeUnit.SECONDS);
        } catch (Exception e) {
            PENDING.remove(sid);
            throw new IllegalStateException("WebProbe did not answer " + op + ": " + e);
        }
        if (r.get("error") != null) throw new IllegalStateException(String.valueOf(r.get("error")));
        return r.get("result");
    }

    static void event(String level, String message) {
        send("{\"type\":\"event\",\"level\":" + Json.esc(level) + ",\"message\":" + Json.esc(message) + "}");
    }

    static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
    static byte[] unb64(String s) { return Base64.getDecoder().decode(s); }

    static double num(Object o) { return o instanceof Number n ? n.doubleValue() : 0; }

    static String str(Map<String, Object> m, String k, String dflt) {
        Object v = m.get(k);
        return v == null ? dflt : String.valueOf(v);
    }

    /** Minimal JSON reader / string escaper. */
    static final class Json {
        final String s;
        int i;
        /** The first backslash at or after i once looked for; past the end for none. */
        private int escape = -1;
        Json(String s) { this.s = s; }
        static Object parse(String text) { Json j = new Json(text); j.ws(); return j.value(); }
        /** Numbers come back as a {@link Literal}, not a double. */
        boolean exact;
        /** {@link #parse} for text whose numbers must keep every digit: a
         *  double holds whole numbers up to 2^53 only. */
        static Object parseExact(String text) { Json j = new Json(text); j.exact = true; j.ws(); return j.value(); }
        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        char peek() { return s.charAt(i); }
        Object value() {
            ws();
            switch (peek()) {
                case '{': return obj();
                case '[': return arr();
                case '"': return str();
                case 't': return word("true", Boolean.TRUE);
                case 'f': return word("false", Boolean.FALSE);
                case 'n': return word("null", null);
                default: return num();
            }
        }
        private Object word(String word, Object value) {
            if (!s.startsWith(word, i)) throw new IllegalArgumentException("expected " + word + " at " + i);
            i += word.length();
            return value;
        }
        Map<String, Object> obj() {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            i++; ws();
            if (peek() == '}') { i++; return m; }
            while (true) {
                ws();
                String k = str();
                ws(); expect(':');
                m.put(k, value());
                ws();
                char c = s.charAt(i++);
                if (c == '}') return m;
                if (c != ',') throw new IllegalArgumentException("bad object at " + i);
            }
        }
        List<Object> arr() {
            List<Object> l = new ArrayList<>();
            i++; ws();
            if (peek() == ']') { i++; return l; }
            while (true) {
                l.add(value());
                ws();
                char c = s.charAt(i++);
                if (c == ']') return l;
                if (c != ',') throw new IllegalArgumentException("bad array at " + i);
            }
        }
        String str() {
            expect('"');
            // A string without an escape, as every body is, is one piece.
            int end = s.indexOf('"', i);
            if (escape < i) { int e = s.indexOf('\\', i); escape = e < 0 ? Integer.MAX_VALUE : e; }
            if (end >= 0 && end < escape) { String v = s.substring(i, end); i = end + 1; return v; }
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n': b.append('\n'); break;
                        case 't': b.append('\t'); break;
                        case 'r': b.append('\r'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                        default: b.append(e);
                    }
                } else b.append(c);
            }
        }
        Number num() {
            int start = i;
            while (i < s.length() && "-+.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
            String text = s.substring(start, i);
            double d = Double.parseDouble(text);
            return exact ? new Literal(text, d) : (Number) d;
        }
        /** A number as it was written. */
        static final class Literal extends Number {
            private final String text;
            private final double d;
            Literal(String text, double d) { this.text = text; this.d = d; }
            @Override public double doubleValue() { return d; }
            @Override public float floatValue() { return Float.parseFloat(text); }
            @Override public int intValue() { return (int) longValue(); }
            @Override public long longValue() {
                // A whole number that a long holds; the rest as a double gives it.
                try { return Long.parseLong(text); } catch (NumberFormatException e) { return (long) d; }
            }
            @Override public String toString() { return text; }
        }
        void expect(char c) {
            if (i >= s.length() || s.charAt(i) != c) throw new IllegalArgumentException("expected '" + c + "' at " + i);
            i++;
        }
        static String esc(String v) {
            if (v == null) return "null";
            StringBuilder b = new StringBuilder("\"");
            for (int k = 0; k < v.length(); k++) {
                char c = v.charAt(k);
                switch (c) {
                    case '"': b.append("\\\""); break;
                    case '\\': b.append("\\\\"); break;
                    case '\n': b.append("\\n"); break;
                    case '\r': b.append("\\r"); break;
                    case '\t': b.append("\\t"); break;
                    default:
                        if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                        else b.append(c);
                }
            }
            return b.append('"').toString();
        }
    }
}
